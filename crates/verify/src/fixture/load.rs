//! Local multi-export exercise. Real RPC traffic, disposable host filesystem.
//! The client and server share a host. Never compare the rates with a VM.
use super::*;
use std::os::unix::fs::OpenOptionsExt;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Workload {
    pub sessions: usize,
    pub traffic: wire::Traffic,
    pub recovery: bool,
}

fn cpu_ticks(stat: &str) -> Result<u64> {
    let (_, tail) = stat.rsplit_once(')').ok_or("missing process name")?;
    // /proc/pid/stat after the comm field starts at field 3.
    let mut fields = tail.split_whitespace().skip(11);
    let user: u64 = fields.next().ok_or("missing utime")?.parse()?;
    let system: u64 = fields.next().ok_or("missing stime")?.parse()?;
    user.checked_add(system)
        .ok_or_else(|| "CPU tick overflow".into())
}

pub(super) fn observe_process(proc: &Path, label: &str, log: &mut File) -> Result<u64> {
    let ticks = cpu_ticks(&fs::read_to_string(proc.join("stat"))?)?;
    let status = fs::read_to_string(proc.join("status"))?;
    let descriptors = fs::read_dir(proc.join("fd"))?
        .collect::<std::io::Result<Vec<_>>>()?
        .len();
    writeln!(log, "{label} ticks={ticks} descriptors={descriptors}")?;
    for field in ["VmRSS:", "VmHWM:", "Threads:"] {
        let value = status
            .lines()
            .find(|s| s.starts_with(field))
            .ok_or("missing process accounting")?;
        writeln!(log, "{label} {value}")?;
    }
    Ok(ticks)
}

fn launch_exports(
    dir: &Path,
    bin: &Path,
    volumes: usize,
    recovery: bool,
    auth: wire::Auth,
) -> Result<(Service, Vec<SocketAddr>, Vec<PathBuf>)> {
    let mut cmd = Command::new(bin);
    if recovery {
        cmd.arg("--recovery");
    }
    let peer = match auth {
        wire::Auth::Sys => "127.0.0.1",
        #[cfg(feature = "krb5i")]
        wire::Auth::Krb5i => {
            wire::integrity::check_realm()?;
            cmd.args(["--krb5i", wire::integrity::SERVICE]);
            wire::integrity::PRINCIPAL
        }
    };
    let mut ports = Vec::new();
    let mut addresses = Vec::new();
    let mut roots = Vec::new();
    for index in 0..volumes {
        let root = dir.join(format!("export-{index}"));
        seed(&root)?;
        if recovery {
            let mut key = [0; 32];
            File::open("/dev/urandom")?.read_exact(&mut key)?;
            for (name, contents) in [
                (".glidenfs-key", key.as_slice()),
                (".glidenfs-epoch", b"GNFSNEW1"),
            ] {
                let mut file = File::options()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(root.join(name))?;
                file.write_all(contents)?;
                file.sync_all()?;
            }
            File::open(&root)?.sync_all()?;
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        cmd.arg("127.0.0.1")
            .arg(addr.port().to_string())
            .arg(&root)
            .arg(peer);
        ports.push(listener);
        addresses.push(addr);
        roots.push(root);
    }
    drop(ports);
    let server = Service::start(dir, cmd, *addresses.first().ok_or("no volumes")?, "READY")?;
    Ok((server, addresses, roots))
}

pub(super) fn run(dir: &Path, binary: &Path, workload: Workload) -> Result<()> {
    let Workload {
        sessions,
        traffic,
        recovery,
    } = workload;
    let wire::Traffic {
        volumes,
        rate,
        cycles,
        hot,
        auth,
    } = traffic;
    wire::validate_load(sessions, volumes, rate, cycles, hot)?;
    let mut manifest = File::create_new(dir.join("manifest"))?;
    let mut metrics = File::create_new(dir.join("measurements"))?;
    let bin = dir.join("server");
    fs::copy(binary, &bin)?;
    let expected_hash = digest(&bin)?;
    let nonce = random()?;
    writeln!(
        manifest,
        "candidate_sha256={expected_hash} nonce={nonce} sessions={sessions} volumes={volumes} rate={rate} cycles={cycles} volume_zero_multiplier={hot} recovery={recovery}"
    )?;
    writeln!(
        manifest,
        "auth={auth:?} verifier_sha256={}",
        digest(Path::new("/proc/self/exe"))?
    )?;
    let (mut server, addresses, roots) = launch_exports(dir, &bin, volumes, recovery, auth)?;
    let proc = PathBuf::from(format!("/proc/{}", server.child.id()));
    let hz = Command::new("getconf").arg("CLK_TCK").output()?;
    if !hz.status.success() {
        return Err("getconf CLK_TCK failed".into());
    }
    writeln!(
        manifest,
        "ticks_per_second={}",
        std::str::from_utf8(&hz.stdout)?.trim()
    )?;
    let before = observe_process(&proc, "ready", &mut manifest)?;
    let client = Path::new("/proc/self");
    let client_before = observe_process(client, "client_ready", &mut manifest)?;
    let start = Instant::now();
    let mut streams = Vec::with_capacity(sessions);
    for address in addresses.iter().cycle().take(sessions) {
        let timeout = Duration::from_secs(10);
        let stream = TcpStream::connect_timeout(address, timeout)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        streams.push(stream);
    }
    let outcome = wire::load(streams, nonce, traffic, &mut metrics);
    let elapsed = start.elapsed();
    let after = observe_process(&proc, "after", &mut manifest)?;
    let client_after = observe_process(client, "client_after", &mut manifest)?;
    writeln!(
        manifest,
        "client_cpu_ticks={}",
        client_after
            .checked_sub(client_before)
            .ok_or("client CPU ticks decreased")?
    )?;
    writeln!(
        manifest,
        "including_setup_elapsed_ns={} server_cpu_ticks={}",
        elapsed.as_nanos(),
        after.checked_sub(before).ok_or("CPU ticks decreased")?
    )?;
    let images = outcome?;
    if images.len() != roots.len() {
        return Err("incomplete volume model".into());
    }
    for (i, (root, image)) in roots.iter().zip(images).enumerate() {
        if recovery {
            // Every client completed DESTROY_CLIENTID. An empty V3
            // snapshot is the header, an 8-byte epoch stamp and the 32-byte tag.
            let snapshot = fs::read(root.join(".glidenfs-clients"))?;
            if snapshot.len() != 48
                || !snapshot.starts_with(b"GNFSCL03")
                || root.join(".glidenfs-clients.tmp").try_exists()?
            {
                return Err(
                    format!("export {i} has unexpected recovery state after teardown").into(),
                );
            }
        }
        let obs = local_observation(root, None)?;
        let path = root.join("v000/d000");
        if fs::read(path.join("data"))? != image || fs::read(path.join("item"))? != MARKER {
            return Err(format!("export {i} backing image disagrees with the client model").into());
        }
        writeln!(manifest, "export={i} {obs}")?;
    }
    if server.child.try_wait()?.is_some() || digest(&bin)? != expected_hash {
        return Err("server exited or binary changed".into());
    }
    server.clean_stop("-INT", &mut manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_linux_stat_with_complex_command_name() -> Result<()> {
        assert_eq!(
            cpu_ticks("1 (odd ) process) S 4 5 6 7 8 9 10 11 12 13 14 15 16")?,
            29
        );
        assert!(cpu_ticks("1 (truncated) S 4").is_err());
        Ok(())
    }

    fn live_fixture() -> Result<(PathBuf, PathBuf, File, String)> {
        let bin = fs::canonicalize(std::env::var_os("CANDIDATE").ok_or("missing CANDIDATE")?)?;
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/verification");
        fs::create_dir_all(&base)?;
        let base = base.canonicalize()?.join(format!("{:016x}", random()?));
        fs::DirBuilder::new().mode(0o700).create(&base)?;
        eprintln!("Private artifacts: {}", base.display());
        let mut log = File::create_new(base.join("manifest"))?;
        let hash = digest(&bin)?;
        writeln!(log, "candidate_sha256={hash}")?;
        Ok((bin, base, log, hash))
    }

    fn connect(addr: &SocketAddr) -> Result<TcpStream> {
        let timeout = Duration::from_secs(3);
        let socket = TcpStream::connect_timeout(addr, timeout)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        socket.set_nodelay(true)?;
        Ok(socket)
    }

    #[test]
    #[ignore = "needs CANDIDATE, python3 and Linux file leases"]
    fn live_anonymous_progress() -> Result<()> {
        let (bin, dir, mut log, hash) = live_fixture()?;
        let (mut server, addresses, roots) = launch_exports(&dir, &bin, 1, false, wire::Auth::Sys)?;
        let ([addr], [root]) = (addresses.as_slice(), roots.as_slice()) else {
            return Err("expected a single export".into());
        };
        let data = root.join("v000/d000/data");
        // A kernel read lease blocks the server's writable reopen. SIGIO
        // confirms the server has reached it before we start the neighbor.
        let path = dir.join("holder");
        fs::create_dir(&path)?;
        let mut cmd = Command::new("python3");
        cmd.args([
            "-I",
            "-u",
            "-c",
            r#"
import fcntl, signal, sys
signal.alarm(20)
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGIO})
with open(sys.argv[1], 'rb') as f:
    fcntl.fcntl(f, fcntl.F_SETLEASE, fcntl.F_RDLCK)
    print('READY')
    signal.sigwait({signal.SIGIO})
    print('BLOCKED')
    if sys.stdin.readline() != 'release\n':
        sys.exit(1)
    fcntl.fcntl(f, fcntl.F_SETLEASE, fcntl.F_UNLCK)
"#,
        ])
        .arg(&data);
        let mut holder = Service::start(&path, cmd, *addr, "READY")?;
        let nonce = random()?;
        writeln!(log, "nonce={nonce}")?;
        let mut writer = connect(addr)?;
        writer.set_read_timeout(Some(Duration::from_secs(15)))?;
        let mut capture = File::create_new(dir.join("writer.wire"))?;
        let mut other = File::create_new(dir.join("neighbor.wire"))?;
        std::thread::scope(|scope| -> Result<()> {
            let task =
                scope.spawn(|| wire::writeback::anonymous_write(&mut writer, &mut capture, nonce));
            holder.wait_for("BLOCKED", 0)?;
            let start = Instant::now();
            let progress = wire::writeback::neighbor(&mut connect(addr)?, &mut other, nonce ^ 1);
            writeln!(
                log,
                "neighbor={progress:?} elapsed_us={}",
                start.elapsed().as_micros()
            )?;
            let pending = !task.is_finished();
            writeln!(
                holder.child.stdin.as_mut().ok_or("no lease control")?,
                "release"
            )?;
            assert!(holder.child.wait()?.success());
            task.join().map_err(|_| "writer panicked")??;
            assert!(pending, "writer was not blocked");
            progress.map_err(Into::into)
        })?;
        let mut expected = vec![0; 1 << 20];
        expected.get_mut(..4096).ok_or("short model")?.fill(0x74);
        assert_eq!(fs::read(data)?, expected);
        assert_eq!(fs::read(root.join("v000/d000/item"))?, MARKER);
        assert_eq!(digest(&bin)?, hash);
        server.clean_stop("-INT", &mut log)
    }

    #[test]
    #[ignore = "needs CANDIDATE, prlimit and Linux procfs"]
    fn live_cold_directory_moves() -> Result<()> {
        use wire::moves::Pins;

        let (bin, dir, mut log, hash) = live_fixture()?;
        let root = dir.join("volume");
        seed(&root)?;
        let base = root.join("v000/d000");
        let original = local_observation(&root, None)?;
        let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
        let mut cmd = Command::new("prlimit");
        cmd.args(["--nofile=100:100", "--"])
            .arg(&bin)
            .arg("127.0.0.1")
            .arg(addr.port().to_string())
            .arg(&root)
            .arg("127.0.0.1");
        let mut server = Service::start(&dir, cmd, addr, "READY")?;
        let descriptors = PathBuf::from(format!("/proc/{}/fd", server.child.id()));
        let clients = [
            (connect(&addr)?, File::create_new(dir.join("reader.wire"))?),
            (connect(&addr)?, File::create_new(dir.join("writer.wire"))?),
            (connect(&addr)?, File::create_new(dir.join("churn.wire"))?),
        ];
        let mut identity = None;
        let mut observations = File::create_new(dir.join("inodes"))?;
        let nonce = random()?;
        writeln!(log, "owner={nonce} nofile=100")?;
        let mut inspect = |name: &str| -> Result<Pins> {
            let parent = base.join(name);
            let child = parent.join("kid");
            let leaf = child.join("leaf");
            let read = |p: &Path| -> std::io::Result<u64> {
                let st = fs::symlink_metadata(p)?;
                assert!(st.is_dir());
                Ok(st.ino())
            };

            let targets = fs::read_dir(&descriptors)?
                .map(|fd| fs::read_link(fd?.path()))
                .collect::<std::io::Result<Vec<_>>>()?;
            let inodes = (read(&child)?, read(&leaf)?);
            if identity.is_some() {
                let old = if name == "left" { "right" } else { "left" };
                assert!(!base.join(old).join("kid").try_exists()?);
            }
            let pins = [&parent, &child, &leaf].map(|p| targets.contains(p));

            assert_eq!(*identity.get_or_insert(inodes), inodes);
            writeln!(observations, "{name} {inodes:?} pinned={pins:?}")?;
            Ok(match pins {
                [true, true, true] => Pins::Hot,
                [false, false, false] => Pins::Cold,
                [false, true, true] => Pins::ParentEvicted,
                [_, _, false] => Pins::LeafEvicted,
                _ => Pins::Other,
            })
        };
        wire::moves::check(
            clients,
            nonce,
            &mut log,
            Some(&mut |name| inspect(name).map_err(|e| e.to_string())),
        )?;
        server.clean_stop("-TERM", &mut log)?;
        assert_eq!(digest(&bin)?, hash);
        assert_eq!(local_observation(&root, None)?, original);
        Ok(())
    }

    #[test]
    #[ignore = "needs CANDIDATE and a local 1002-entry directory"]
    fn live_readdir_pagination() -> Result<()> {
        let (bin, dir, mut log, hash) = live_fixture()?;
        let root = dir.join("volume");
        seed(&root)?;
        let entries = root.join("v000/d000");
        for i in 0..999 {
            File::create_new(entries.join(format!("entry-{i:04}")))?;
        }
        let pins = entries.join("pin-check");
        fs::create_dir(&pins)?;
        for name in ["pin-a", "pin-b"] {
            File::create_new(pins.join(name))?;
        }
        let names = || -> Result<std::collections::HashSet<String>> {
            fs::read_dir(&entries)?
                .map(|entry| {
                    entry?
                        .file_name()
                        .into_string()
                        .map_err(|_| "non-UTF8 fixture name".into())
                })
                .collect()
        };
        let mut expected = names()?;
        assert_eq!(expected.len(), 1002);
        let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
        let mut cmd = Command::new(&bin);
        cmd.arg("127.0.0.1")
            .arg(addr.port().to_string())
            .arg(&root)
            .arg("127.0.0.1");
        let mut server = Service::start(&dir, cmd, addr, "READY")?;
        let descriptors = PathBuf::from(format!("/proc/{}/fd", server.child.id()));
        wire::pagination::check(
            [&mut connect(&addr)?, &mut connect(&addr)?],
            [
                &mut File::create_new(dir.join("small.wire"))?,
                &mut File::create_new(dir.join("large.wire"))?,
            ],
            random()?,
            &mut expected,
            &mut log,
            || {
                let targets = fs::read_dir(&descriptors)
                    .and_then(|fds| {
                        fds.map(|fd| fs::read_link(fd?.path()))
                            .collect::<std::io::Result<Vec<_>>>()
                    })
                    .map_err(|e| e.to_string())?;
                let pinned = targets
                    .iter()
                    .filter(|target| target.parent() == Some(pins.as_path()))
                    .filter_map(|target| target.file_name())
                    .map(|name| name.to_string_lossy().into_owned())
                    .collect();
                Ok((targets.len(), pinned))
            },
        )?;
        assert_eq!(names()?, expected);
        assert_eq!(fs::read(entries.join("moved"))?, MARKER);
        server.clean_stop("-TERM", &mut log)?;
        assert_eq!(digest(&bin)?, hash);
        writeln!(log, "PASS READDIR pagination")?;
        Ok(())
    }

    #[test]
    #[ignore = "needs CANDIDATE and room for 64 MiB of live replay data"]
    fn live_replay_payload_occupancy() -> Result<()> {
        let (bin, dir, mut log, hash) = live_fixture()?;
        let (mut server, addresses, roots) = launch_exports(&dir, &bin, 2, false, wire::Auth::Sys)?;
        let proc = PathBuf::from(format!("/proc/{}", server.child.id()));
        let ([first, second], [left, right]) = (addresses.as_slice(), roots.as_slice()) else {
            return Err("missing replay exports".into());
        };
        let nonce = random()?;
        writeln!(log, "nonce={nonce}")?;
        observe_process(&proc, "ready", &mut log)?;
        let summary = wire::capacity::occupancy::check(
            &mut connect(first)?,
            &mut connect(second)?,
            nonce,
            |phase, image| {
                observe_process(&proc, phase, &mut log).map_err(|e| e.to_string())?;
                let data = fs::read(left.join("v000/d000/data")).map_err(|e| e.to_string())?;
                if data != image {
                    return Err(format!("backing data differs at {phase}"));
                }
                Ok(())
            },
        )?;
        assert_eq!(fs::read(right.join("v000/d000/data"))?, vec![0; 1 << 20]);
        observe_process(&proc, "released", &mut log)?;
        server.clean_stop("-TERM", &mut log)?;
        assert_eq!(digest(&bin)?, hash);
        writeln!(log, "PASS {summary}")?;
        Ok(())
    }

    #[test]
    #[ignore = "needs CANDIDATE with the local replay budget policy"]
    fn live_replay_capacity_is_scoped_and_reusable() -> Result<()> {
        let (bin, base, mut log, hash) = live_fixture()?;
        for volumes in [2, 16] {
            let dir = base.join(format!("exports-{volumes}"));
            fs::create_dir(&dir)?;
            let (mut server, addresses, _) =
                launch_exports(&dir, &bin, volumes, false, wire::Auth::Sys)?;
            let proc = PathBuf::from(format!("/proc/{}", server.child.id()));
            let [first, second, ..] = addresses.as_slice() else {
                return Err("missing listeners".into());
            };
            observe_process(&proc, "ready", &mut log)?;
            wire::capacity::check(
                [
                    &mut connect(first)?,
                    &mut connect(first)?,
                    &mut connect(second)?,
                ],
                [
                    &mut File::create_new(dir.join("client.wire"))?,
                    &mut File::create_new(dir.join("peer.wire"))?,
                    &mut File::create_new(dir.join("neighbor.wire"))?,
                ],
                random()?,
                u32::try_from(volumes)?,
                &mut log,
            )?;
            observe_process(&proc, "after", &mut log)?;
            server.clean_stop("-TERM", &mut log)?;
            assert_eq!(digest(&bin)?, hash);
        }
        Ok(())
    }

    // Local-only deliberate occupancy of the configured admission budget.
    // Start our own disposable process and only use its four listeners.
    #[test]
    #[ignore = "needs CANDIDATE, four exports and room for 512 worker threads"]
    fn live_admission_releases_and_reserves_slots() -> Result<()> {
        let (bin, dir, mut log, hash) = live_fixture()?;
        let (mut server, addresses, _) = launch_exports(&dir, &bin, 4, false, wire::Auth::Sys)?;
        let [a, b, c, d] = addresses.as_slice() else {
            return Err("bad export count".into());
        };
        let proc = PathBuf::from(format!("/proc/{}", server.child.id()));
        let admit = |addr| -> Result<TcpStream> {
            let mut socket = connect(addr)?;
            wire::procedures(&mut socket, &mut std::io::sink())?;
            Ok(socket)
        };
        let rejected = |addr| -> Result<()> {
            let mut socket = connect(addr)?;
            if socket.read(&mut [0_u8; 1])? != 0 {
                return Err("expected close".into());
            }
            Ok(())
        };
        let first = admit(a)?;
        let mut held = Vec::new();
        for _ in 1..256 {
            held.push(admit(a)?);
        }
        rejected(a)?;
        for _ in 0..254 {
            held.push(admit(b)?);
        }
        rejected(b)?;
        held.push(admit(c)?);
        held.push(admit(d)?);
        observe_process(&proc, "full", &mut log)?;
        drop(first);
        // Wait for the disconnected worker to leave without assuming its
        // scheduling latency. Admission permits drop before thread exit.
        let deadline = Instant::now() + Duration::from_secs(5);
        while fs::read_dir(proc.join("task"))?.count() > 516 {
            if Instant::now() >= deadline {
                return Err("worker did not retire".into());
            }
            sleep(Duration::from_millis(10));
        }
        held.push(admit(b)?);
        for stream in &mut held {
            wire::procedures(stream, &mut std::io::sink())?;
        }
        assert_eq!(held.len(), 512);
        observe_process(&proc, "reused", &mut log)?;
        server.clean_stop("-TERM", &mut log)?;
        assert_eq!(digest(&bin)?, hash);
        writeln!(
            log,
            "PASS 512 admitted, 2 refused, 1 transferred, 512 responsive"
        )?;
        Ok(())
    }
}
