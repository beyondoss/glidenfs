//! Local disposable fixtures, backing file observations and private artifacts.
#[cfg(test)]
mod backchannel;
#[cfg(test)]
mod sqlite;
#[cfg(test)]
mod utf8;
#[cfg(test)]
mod writeback;
use crate::compare::{self, Evidence};
use crate::wire;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MARKER: &[u8] = &[b'x'; 31];

// Cargo runs tests in the crate directory. Run the CLI from the repo root.
fn workspace() -> PathBuf {
    if cfg!(test) {
        // The recorder compiles in temporary storage. Persistent trials need
        // the checkout's ext4 target so the disk evidence survives the build.
        std::env::var_os("GLIDENFS_FIXTURE_ROOT").map_or_else(
            || Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
            PathBuf::from,
        )
    } else {
        PathBuf::from(".")
    }
}

fn random() -> Result<u64> {
    let mut buf = [0; 8];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(u64::from_ne_bytes(buf))
}

fn digest(path: &Path) -> Result<String> {
    let sum = Command::new("sha256sum")
        .stdin(File::open(path)?)
        .output()?;
    if !sum.status.success() {
        return Err("sha256sum failed".into());
    }
    let text = String::from_utf8(sum.stdout)?;
    let hex = text.split_whitespace().next().ok_or("missing hash")?;
    if hex.len() != 64 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("bad hash".into());
    }
    Ok(hex.to_owned())
}

struct Service {
    child: Child,
    log: PathBuf,
    addr: SocketAddr,
}
impl Service {
    fn start(dir: &Path, command: Command, addr: SocketAddr, ready: &str) -> Result<Self> {
        let mut service = Self::spawn(dir, command, addr)?;
        service.wait_for(ready, 0)?;
        Ok(service)
    }
    fn spawn(dir: &Path, mut command: Command, addr: SocketAddr) -> Result<Self> {
        let log = dir.join("stdout");
        let child = command
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(File::create_new(&log)?)
            .stderr(File::create_new(dir.join("stderr"))?)
            .spawn()?;
        Ok(Self { child, log, addr })
    }
    fn signal(&self, signal: &str) -> Result<()> {
        let result = Command::new("kill")
            .args([signal, &self.child.id().to_string()])
            .status()?;
        if !result.success() {
            return Err(format!("signal {signal} failed").into());
        }
        Ok(())
    }
    fn clean_stop(&mut self, signal: &str, log: &mut File) -> Result<()> {
        self.signal(signal)?;
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait()? {
                if !status.success() {
                    return Err(format!("unclean shutdown: {status}").into());
                }
                break;
            }
            if start.elapsed() >= Duration::from_secs(5) {
                return Err("shutdown exceeded five seconds".into());
            }
            sleep(Duration::from_millis(10));
        }

        writeln!(
            log,
            "shutdown_signal={signal} shutdown_ms={}",
            start.elapsed().as_millis()
        )?;
        Ok(())
    }
    fn wait_for(&mut self, expected: &str, offset: u64) -> Result<()> {
        self.wait_with_timeout(expected, offset, Duration::from_secs(40))
    }
    fn wait_with_timeout(&mut self, expected: &str, offset: u64, timeout: Duration) -> Result<()> {
        self.wait_line(expected, offset, timeout, |line| line == expected)
            .map(drop)
    }
    fn wait_line(
        &mut self,
        expected: &str,
        offset: u64,
        timeout: Duration,
        matches: impl Fn(&str) -> bool,
    ) -> Result<String> {
        use std::io::{Seek, SeekFrom};
        let start = Instant::now();
        let mut output = File::open(&self.log)?;
        while start.elapsed() < timeout {
            if let Some(status) = self.child.try_wait()? {
                return Err(format!("fixture exited {status}, see {}", self.log.display()).into());
            }
            output.seek(SeekFrom::Start(offset))?;
            let mut text = String::new();
            Read::by_ref(&mut output)
                .take(65536)
                .read_to_string(&mut text)?;
            for line in text.split_inclusive('\n').filter(|s| s.ends_with('\n')) {
                let line = line.trim_end();
                if matches(line) {
                    return Ok(line.to_owned());
                }
                if line.starts_with("MOUNT FAIL") {
                    return Err(line.into());
                }
                if line.starts_with("FAULT ") || line.starts_with("OBSERVED ") {
                    return Err(format!("backing mismatch: expected {expected}, got {line}").into());
                }
            }
            sleep(Duration::from_millis(25));
        }
        Err(format!("timeout waiting for {expected}, see {}", self.log.display()).into())
    }
    fn observe(&mut self, expected: &str) -> Result<()> {
        let offset = fs::metadata(&self.log)?.len();
        self.signal("-USR1")?;
        self.wait_for(expected, offset)
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.signal("-TERM");
            for _ in 0..100 {
                if let Ok(Some(_)) = self.child.try_wait() {
                    return;
                }
                sleep(Duration::from_millis(30));
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn seed(root: &Path) -> Result<()> {
    let dir = root.join("v000/d000");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    fs::write(dir.join("item"), MARKER)?;
    File::create_new(dir.join("data"))?.set_len(1 << 20)?;
    Ok(())
}

fn local_observation(root: &Path, created: Option<&str>) -> Result<String> {
    let dir = root.join("v000/d000");
    for p in [root, &root.join("v000"), &dir] {
        if !fs::symlink_metadata(p)?.is_dir() {
            return Err("expected real directory".into());
        }
    }
    let mut entries = fs::read_dir(&dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    if entries.len() != 2 + usize::from(created.is_some()) {
        return Err("extra or missing directory entries".into());
    }
    for (entry, (name, size)) in entries.iter().zip(
        [("data", 1 << 20), ("item", 31)]
            .into_iter()
            .chain(created.map(|name| (name, 4096))),
    ) {
        let st = fs::symlink_metadata(entry.path())?;
        if entry.file_name() != name || !st.is_file() || st.nlink() != 1 || st.len() != size {
            return Err(format!("unexpected directory entry {}", entry.path().display()).into());
        }
    }
    let mut observation = format!(
        "OBSERVED data={} item={}",
        digest(&dir.join("data"))?,
        digest(&dir.join("item"))?
    );
    if let Some(name) = created {
        observation.push_str(&format!(" {name}={}", digest(&dir.join(name))?));
    }
    Ok(observation)
}

fn witness(
    server: &mut Service,
    root: Option<&Path>,
    model: &Path,
    log: &mut File,
    created: Option<&str>,
) -> Result<()> {
    let expected = local_observation(model, created)?;
    if let Some(root) = root {
        if server.child.try_wait()?.is_some() {
            return Err("candidate exited unexpectedly".into());
        }
        let actual = local_observation(root, created)?;
        if actual != expected {
            return Err(format!("expected {expected}, got {actual}").into());
        }
    } else {
        server.observe(&expected)?;
    }
    writeln!(log, "{expected}")?;
    Ok(())
}

fn with_server<T>(
    parent: &Path,
    label: &str,
    candidate: Option<&Path>,
    scenario: impl FnOnce(&Path, &mut Service, &Path, &mut File) -> Result<T>,
) -> Result<T> {
    println!("Running {label}");
    let dir = parent.join(label);
    fs::create_dir(&dir)?;
    let mut log = File::create_new(dir.join("manifest"))?;
    let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
    let port = addr.port().to_string();
    let root = dir.join("volume");
    let model = dir.join("model");
    seed(&model)?;
    let mut command;
    if let Some(bin) = candidate {
        seed(&root)?;
        writeln!(log, "candidate_sha256={}", digest(bin)?)?;
        command = Command::new(bin);
        command
            .args(["127.0.0.1", &port])
            .arg(&root)
            .arg("127.0.0.1");
    } else {
        let script = Path::new("verify/linux.sh").canonicalize()?;
        writeln!(log, "fixture_sha256={}", digest(&script)?)?;
        writeln!(
            log,
            "init_sha256={}",
            digest(Path::new("verify/linux/init"))?
        )?;
        command = Command::new("bash");
        command.arg(script).arg(port).env_remove("SUITE_DIR");
    }
    let mut service = Service::start(&dir, command, addr, "READY")?;
    let backing = candidate.map(|_| root.as_path());
    witness(&mut service, backing, &model, &mut log, None)?;
    let evidence = scenario(&dir, &mut service, &model, &mut log)?;
    witness(&mut service, backing, &model, &mut log, None)?;
    Ok(evidence)
}

fn exercise(
    parent: &Path,
    label: &str,
    candidate: Option<&Path>,
    iterations: u32,
) -> Result<Evidence> {
    with_server(parent, label, candidate, |dir, service, model, log| {
        let timeout = Duration::from_secs(10);
        let mut stream = TcpStream::connect_timeout(&service.addr, timeout)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let path = dir.join("rpc.wire");
        let mut capture = File::create_new(&path)?;
        let nonce = random()?;
        writeln!(log, "iterations={iterations} owner={nonce}")?;
        let volume = dir.join("volume");
        let backing = candidate.map(|_| volume.as_path());
        let mut inspect = |snapshot: wire::Checkpoint<'_>| -> Result<()> {
            let files = model.join("v000/d000");
            fs::write(files.join("data"), snapshot.data)?;
            let name = snapshot.created.map(|(name, _)| name);
            if let Some((name, image)) = snapshot.created {
                fs::write(files.join(name), image)?;
            }
            witness(service, backing, model, log, name)?;
            if let Some(name) = name {
                fs::remove_file(files.join(name))?;
            }
            Ok(())
        };
        let live = wire::live(
            &mut stream,
            &mut capture,
            nonce,
            "case",
            iterations,
            |snapshot| inspect(snapshot).map_err(|e| format!("backing check: {e}")),
        )?;
        drop(stream);
        capture.sync_all()?;
        let evidence = compare::read(&path, iterations)?;
        let replay = &evidence.report;
        if replay.nonce != nonce
            || replay.prefix != "case"
            || live.events != replay.events
            || live.differences != replay.differences
            || live.data != replay.data
        {
            return Err("live run differs from its replay".into());
        }
        fs::write(model.join("v000/d000/data"), &replay.data)?;
        writeln!(log, "trace_sha256={}", digest(&path)?)?;
        fs::write(dir.join("events"), replay.events.join("\n"))?;
        fs::write(dir.join("fields"), replay.differences.join("\n"))?;
        Ok(evidence)
    })
}

fn compare_pair(dir: &Path, label: &str, reference: &Evidence, other: &Evidence) -> Result<()> {
    let mut report = String::new();
    // The launcher knows which executable ran. A candidate advertising
    // Linux capabilities must never turn its own run into a control.
    if label == "candidate" {
        compare::check_local_capabilities(&other.report.differences)?;
    }
    let result = compare::judge(reference, other, &mut report);
    let path = dir.join(format!("{label}.diff"));
    fs::write(&path, &report)?;
    for line in report.lines().take(12) {
        println!("{line}");
    }
    result.map_err(|e| format!("{label}: {e}, see {}", path.display()))?;
    Ok(())
}

fn campaign(dir: &Path, candidate: Option<&Path>, iterations: u32) -> Result<()> {
    let reference = exercise(dir, "linux", None, iterations)?;
    compare::controls(&reference, iterations)?;
    println!("Rejected eight altered traces and duplicate evidence");
    let control = exercise(dir, "repeat", None, iterations)?;
    compare_pair(dir, "repeat", &reference, &control)?;
    if let Some(bin) = candidate {
        let evidence = exercise(dir, "candidate", Some(bin), iterations)?;
        compare_pair(dir, "candidate", &reference, &evidence)?;
        compare::grant_controls(&reference, &evidence, iterations)?;
        println!("Rejected two altered grants");
    }
    Ok(())
}

fn isolation(dir: &Path, bin: &Path) -> Result<()> {
    let mut cmd = Command::new(bin);
    let mut log = File::create_new(dir.join("manifest"))?;
    writeln!(log, "candidate_sha256={}", digest(bin)?)?;
    let setup = |name: &str, cmd: &mut Command| -> Result<_> {
        let root = dir.join(name);
        seed(&root)?;
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        cmd.arg("127.0.0.1")
            .arg(port.local_addr()?.port().to_string())
            .arg(&root)
            .arg("127.0.0.1");
        Ok((
            port,
            root,
            File::create_new(dir.join(format!("{name}.wire")))?,
        ))
    };
    let (pa, ra, mut a) = setup("left", &mut cmd)?;
    let (pb, rb, mut b) = setup("right", &mut cmd)?;
    let (addr, peer) = (pa.local_addr()?, pb.local_addr()?);
    drop((pa, pb));
    let mut service = Service::start(dir, cmd, addr, "READY")?;
    let connect = |address| -> Result<_> {
        let t = Duration::from_secs(5);
        let stream = TcpStream::connect_timeout(&address, t)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(t))?;
        stream.set_write_timeout(Some(t))?;
        Ok(stream)
    };
    let (mut left, mut right) = (connect(addr)?, connect(peer)?);
    let expected = wire::isolate([&mut left, &mut right], [&mut a, &mut b], random()?)?;
    let model = dir.join("model");
    seed(&model)?;
    for (root, image) in [ra, rb].iter().zip(expected) {
        fs::write(model.join("v000/d000/data"), image)?;
        witness(&mut service, Some(root), &model, &mut log, None)?;
    }
    // Leave one partial record and one idle reader. A normal, successful
    // exit must not depend on the client closing either connection first.
    left.write_all(&[0x80, 0])?;
    service.clean_stop("-TERM", &mut log)?;
    for stream in [&mut left, &mut right] {
        match stream.read(&mut [0]) {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            _ => return Err("expected closed stream after shutdown".into()),
        }
    }
    println!("SIGTERM exited cleanly with an idle client and a partial record.");
    println!(
        "One process, two volumes. Independent writes, replays and reads passed. Foreign sessions, file handles and state IDs rejected in both directions."
    );
    Ok(())
}

fn launch(candidate: Option<&str>, profile: Profile) -> Result<()> {
    let candidate = candidate.map(fs::canonicalize).transpose()?;
    let base = Path::new("target/verification");
    fs::create_dir_all(base)?;
    let dir = base.canonicalize()?.join(format!("{:016x}", random()?));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    println!("Private artifacts: {}", dir.display());
    let mut reference_failure = None;
    let result = match profile {
        Profile::Load(workload) => load::run(
            &dir,
            candidate.as_deref().ok_or("missing binary")?,
            workload,
        ),
        Profile::Wire(iterations) => campaign(&dir, candidate.as_deref(), iterations),
        Profile::Isolation => isolation(&dir, candidate.as_deref().ok_or("missing binary")?),
        Profile::Rpc | Profile::Conformance => {
            let probe = |peer| {
                move |dir: &Path,
                      server: &mut Service,
                      _: &Path,
                      log: &mut File|
                      -> Result<Option<String>> {
                    let connect = || -> Result<TcpStream> {
                        let timeout = Duration::from_secs(5);
                        let stream = TcpStream::connect_timeout(&server.addr, timeout)?;
                        stream.set_nodelay(true)?;
                        stream.set_read_timeout(Some(timeout))?;
                        stream.set_write_timeout(Some(timeout))?;
                        Ok(stream)
                    };
                    if matches!(profile, Profile::Conformance) {
                        let client = |name: &str| -> Result<_> {
                            Ok((connect()?, File::create_new(dir.join(name))?))
                        };
                        wire::delegation::check(
                            [
                                client("delegation-holder.wire")?,
                                client("delegation-peer.wire")?,
                            ],
                            random()?,
                            peer,
                            log,
                        )?;
                        wire::lock_retirement::check(
                            [
                                client("holder.wire")?,
                                client("waiter.wire")?,
                                client("observer.wire")?,
                            ],
                            random()?,
                            log,
                        )?;
                        let backing =
                            (peer == wire::Peer::GlideNfs).then(|| dir.join("volume/v000/d000"));
                        let streams = [client("conformance.wire")?, client("guard-observer.wire")?];
                        let mut observe =
                            |expected: &str| server.observe(expected).map_err(|e| e.to_string());
                        return Ok(wire::conformance(
                            streams,
                            random()?,
                            peer,
                            match backing.as_deref() {
                                Some(path) => wire::Backing::Local(path),
                                None => wire::Backing::Guest(&mut observe),
                            },
                            log,
                        )?);
                    }
                    wire::procedures(&mut connect()?, log)?;
                    Ok(None)
                }
            };
            with_server(&dir, "linux", None, probe(wire::Peer::Linux)).and_then(|finding| {
                reference_failure = finding;
                if let Some(bin) = candidate.as_deref()
                    && let Some(issue) =
                        with_server(&dir, "candidate", Some(bin), probe(wire::Peer::GlideNfs))?
                {
                    return Err(issue.into());
                }
                Ok(())
            })
        }
        Profile::Mount => mounted::campaign(&dir, candidate.as_deref()),
    };
    let status = match (&result, reference_failure.as_deref()) {
        (Err(e), Some(issue)) => format!("FAIL {e}. {issue}"),
        (Err(e), None) => format!("FAIL {e}"),
        (Ok(()), Some(issue)) => {
            if candidate.is_none() {
                format!("CONTROL ONLY: {issue}")
            } else {
                format!("GlideNFS passed scripted operations. {issue}")
            }
        }
        (Ok(()), None) if matches!(profile, Profile::Load(_)) => {
            format!(
                "LOCAL ONLY: verified {profile:?} data. No Linux comparison or performance verdict."
            )
        }
        (Ok(()), None) if candidate.is_none() => {
            format!("CONTROL ONLY: Linux reference passed {profile:?}, no candidate tested")
        }
        (Ok(()), None) if matches!(profile, Profile::Conformance) => {
            concat!(
                "PASS Linux and GlideNFS met separate expectations. Roles, unsigned SP4_SSV rejection, attribute handling and optional operations differ. ",
                "Linux responses outside the RFC 8881 error table include STALE_CLIENTID for RENEW, ",
                "RESTOREFH for a missing saved handle, SYMLINK for SECINFO_NO_NAME and ",
                "LAYOUTUNAVAILABLE for LAYOUTCOMMIT and LAYOUTRETURN."
            ).to_string()
        }
        (Ok(()), None) => format!("MATCH: candidate passed the scripted NFSv4.1 {profile:?} profile only"),
    };
    fs::write(dir.join("verdict"), &status)?;
    result?;
    println!("{status}");
    Ok(())
}

mod paired;
mod recovery;
pub(crate) use paired::paired;
pub(crate) use recovery::recovery;
mod load;
pub(crate) use load::Workload;
mod mounted;
#[derive(Debug, Clone, Copy)]
pub(crate) enum Profile {
    Rpc,
    Conformance,
    Isolation,
    Wire(u32),
    Load(Workload),
    Mount,
}

pub(crate) fn run(candidate: Option<&str>, profile: Profile) -> std::result::Result<(), String> {
    launch(candidate, profile).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn backing_observation_detects_shortcuts() -> Result<()> {
        let root = std::env::temp_dir().join(format!("glidenfs-test-{:016x}", random()?));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        seed(&root)?;
        let dir = root.join("v000/d000");
        let clean = local_observation(&root, None)?;
        let data = dir.join("data");
        File::options().write(true).open(&data)?.write_all(b"x")?;
        assert_ne!(local_observation(&root, None)?, clean);

        let extra = dir.join("newcase00000000000");
        assert!(local_observation(&root, Some("newcase00000000000")).is_err());
        File::create_new(&extra)?.set_len(4096)?;
        assert!(local_observation(&root, None).is_err());
        assert!(local_observation(&root, Some("newcase00000000001")).is_err());
        assert!(
            local_observation(&root, Some("newcase00000000000"))?.contains(" newcase00000000000=")
        );
        fs::remove_file(extra)?;

        let alias = root.join("alias");
        fs::hard_link(&data, &alias)?;
        assert!(local_observation(&root, None).is_err());
        fs::remove_file(&data)?;
        symlink(&alias, data)?;
        assert!(local_observation(&root, None).is_err());
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
