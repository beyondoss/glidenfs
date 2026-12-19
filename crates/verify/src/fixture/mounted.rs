//! Two different Linux kernels observe one shared directory. Each step
//! is a barrier. The next operation requires the previous client's success.

use super::{Result, Service, digest, with_server};
use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;

pub(super) fn client(
    dir: &Path,
    addr: SocketAddr,
    name: &str,
    probe: &Path,
    profile: &str,
) -> Result<Service> {
    let path = dir.join(name);
    fs::create_dir(&path)?;
    let mut cmd = Command::new("bash");
    cmd.env("CACHE_PROFILE", profile)
        .arg(super::workspace().join("verify/client.sh").canonicalize()?)
        .arg(addr.port().to_string())
        .arg(name)
        .arg(probe);
    Service::start(&path, cmd, addr, "MOUNT READY")
}

const STEPS: [(&str, &str); 15] = [
    ("A", "create"),
    ("B", "read-exclusive"),
    ("A", "hold-lock"),
    ("B", "conflict"),
    ("A", "unlock"),
    ("B", "acquire-write"),
    ("A", "reopen"),
    ("B", "links-rename"),
    ("A", "check-rename"),
    ("B", "create-timed"),
    ("A", "share-timed"),
    ("B", "set-times"),
    ("A", "check-times"),
    ("A", "unlink"),
    ("B", "cleanup"),
];
pub(super) fn clients(
    dir: &Path,
    server: &Service,
    log: &mut File,
    profile: &str,
) -> Result<[Service; 2]> {
    let probe = std::env::current_exe()?.with_file_name("mount-probe");
    if !probe.is_file() {
        return Err("build both binaries with cargo build --locked -p glidenfs-verify".into());
    }
    writeln!(log, "probe_sha256={}", digest(&probe)?)?;
    Ok([
        client(dir, server.addr, "client-a", &probe, profile)?,
        client(dir, server.addr, "client-b", &probe, profile)?,
    ])
}

pub(super) fn perform(
    [a, b]: &mut [Service; 2],
    log: &mut File,
    steps: &[(&str, &str)],
) -> Result<()> {
    for &(side, op) in steps {
        let guest = if side == "A" { &mut *a } else { &mut *b };
        let offset = fs::metadata(&guest.log)?.len();
        writeln!(log, "BEGIN {side} {op}")?;
        writeln!(
            guest.child.stdin.as_mut().ok_or("missing serial input")?,
            "{op}"
        )?;
        guest
            .wait_for(&format!("MOUNT OK {op}"), offset)
            .map_err(|e| format!("client {side} {op}: {e}"))?;
        writeln!(log, "PASS {side} {op}")?;
    }

    Ok(())
}

pub(super) fn through_rename(pair: &mut [Service; 2], log: &mut File) -> Result<()> {
    perform(pair, log, STEPS.get(..9).ok_or("short mounted program")?)?;
    let [a, _] = pair;
    let text = fs::read_to_string(&a.log)?;
    if text
        .lines()
        .filter(|s| s.starts_with("FIRST LOOKUP "))
        .ne(["FIRST LOOKUP absent"])
    {
        return Err("forced revalidation did not observe rename".into());
    }
    Ok(())
}

pub(super) fn session(
    dir: &Path,
    server: &Service,
    log: &mut File,
    profile: &str,
) -> Result<String> {
    let mut pair = clients(dir, server, log, profile)?;
    perform(&mut pair, log, &STEPS)?;
    unmount(&mut pair)?;
    let [a, _] = pair;
    println!(
        "{} ordered steps passed across two guest kernels",
        STEPS.len()
    );
    let text = fs::read_to_string(&a.log)?;
    let first = text
        .lines()
        .find(|line| line.starts_with("FIRST LOOKUP "))
        .ok_or("missing first lookup")?;
    let visibility = text
        .lines()
        .find(|line| line.starts_with("ENOENT after "))
        .ok_or("missing rename convergence")?;
    println!("{first}, {visibility}");
    Ok(first.to_owned())
}

pub(super) fn unmount(pair: &mut [Service; 2]) -> Result<()> {
    for guest in pair {
        writeln!(guest.child.stdin.as_mut().ok_or("no guest stdin")?, "quit")?;
        let start = std::time::Instant::now();
        loop {
            if let Some(status) = guest.child.try_wait()? {
                if !status.success() {
                    return Err(format!("guest shutdown failed {status}").into());
                }
                break;
            }
            if start.elapsed() > std::time::Duration::from_secs(12) {
                return Err("guest unmount timed out".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
    Ok(())
}

pub(super) fn campaign(dir: &Path, candidate: Option<&Path>) -> Result<()> {
    for profile in ["revalidate", "normal"] {
        let test = |dir: &Path, server: &mut Service, _model: &Path, log: &mut File| {
            session(dir, server, log, profile)
        };
        let linux = with_server(dir, &format!("linux-{profile}"), None, test)?;
        if let Some(bin) = candidate {
            let other = with_server(dir, &format!("candidate-{profile}"), Some(bin), test)?;
            if linux != other {
                return Err(format!(
                    "first lookup differs under {profile}: linux={linux}, candidate={other}"
                )
                .into());
            }
        }
    }
    Ok(())
}
