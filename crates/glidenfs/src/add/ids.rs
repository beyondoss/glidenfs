//! The server's host ids must be nobody else's: not a user's or group's of the
//! host and not an entry of `/etc/subuid` or `/etc/subgid`. Decided by
//! [`range_free`].
use glidenfs_kernels::claim::{HostIds, range_free};
use std::{
    fs, io,
    path::Path,
    process::{Command, Stdio},
};

const GETENT: &str = "/usr/bin/getent";

fn invalid(what: &str) -> io::Error {
    io::Error::other(format!("{what}: not as expected"))
}

/// Refuse to use host ids `base ..= base + count` if the host has one of them.
pub(super) fn require_free(base: u32, count: u32) -> io::Result<()> {
    if range_free(&host()?, base, count) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "host ids {base}..={} are not free",
            u64::from(base).saturating_add(u64::from(count))
        )))
    }
}

/// The host's users and groups, and its subordinate id ranges.
fn host() -> io::Result<Vec<HostIds>> {
    let mut held = Vec::new();
    for database in ["passwd", "group"] {
        let output = Command::new(GETENT)
            .arg(database)
            .env_clear()
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(invalid(database));
        }
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let id = line.split(':').nth(2).and_then(|id| id.parse().ok());
            held.push(HostIds {
                base: id.ok_or_else(|| invalid(database))?,
                len: 1,
            });
        }
    }
    for path in ["/etc/subuid", "/etc/subgid"] {
        let text = match fs::read_to_string(Path::new(path)) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for line in text.lines().filter(|l| !l.is_empty()) {
            let mut fields = line.split(':').skip(1).map(|n| n.parse::<u32>().ok());
            let (Some(Some(base)), Some(Some(len))) = (fields.next(), fields.next()) else {
                return Err(invalid(path));
            };
            held.push(HostIds { base, len });
        }
    }
    Ok(held)
}
