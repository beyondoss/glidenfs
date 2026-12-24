//! The command line, which only the launcher writes.
use crate::ranges;
use std::{ffi::OsString, io, net::Ipv4Addr, os::unix::ffi::OsStrExt, path::PathBuf};

/// PROTOTYPE: one block of host ids for every export, from 1,048,576 to the
/// last id Linux takes: `u32::MAX` is "no change" and `u32::MAX - 1` is the
/// private id's host id.
const WINDOW: u32 = u32::MAX - 1 - (1 << 20);
/// Where the claims on host id ranges are kept.
const CLAIMS: &str = "/var/lib/glidenfs/ranges";
const USAGE: &str = "expected --user UID:GID [--claims DIR] [--window IDS] --cgroup DIR \
    (--export ADDRESS PORT VOLUME_ROOT GRANT BASE [--root-squash] [--any-port] \
    [--identity UID:GID[:GID,...]])... -- /PATH/glidenfs [SERVER FLAGS]\n\
    or, to add to a running `glidenfs --launcher` whose socket is stdin: --add ... \
    (--export ... [--restored] [--resume TOKEN])...";

/// One export to prepare.
pub(crate) struct Request {
    pub(crate) address: Ipv4Addr,
    pub(crate) port: u16,
    pub(crate) root: PathBuf,
    pub(crate) grant: OsString,
    /// The first host id of its range.
    pub(crate) base: u32,
    /// Its identity settings, as the server reads them.
    pub(crate) settings: Vec<String>,
    /// Under `--add`: the folder is a restored copy.
    pub(crate) restored: bool,
    /// Under `--add`: the token `STOPPED ... clean` said.
    pub(crate) resume: Option<String>,
}

pub(crate) struct Arguments {
    pub(crate) user: u32,
    pub(crate) group: u32,
    pub(crate) claims: PathBuf,
    pub(crate) window: u32,
    /// The server's `--cgroup`: each export's claim records its own below it.
    pub(crate) cgroup: PathBuf,
    pub(crate) exports: Vec<Request>,
    pub(crate) then: Then,
}

/// What the prepared exports are for.
pub(crate) enum Then {
    /// Become the supervisor of them.
    Serve {
        server: PathBuf,
        args: Vec<OsString>,
    },
    /// Hand them to the running server whose socket is stdin.
    Add,
}

fn usage() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, USAGE)
}

pub(crate) fn word<T: std::str::FromStr>(word: &OsString) -> io::Result<T> {
    word.to_str().and_then(|w| w.parse().ok()).ok_or_else(usage)
}

fn setting(exports: &mut [Request], word: String) -> io::Result<()> {
    exports.last_mut().ok_or_else(usage)?.settings.push(word);
    Ok(())
}

impl Arguments {
    pub(crate) fn parse(mut args: &[OsString]) -> io::Result<Self> {
        let (mut user, mut claims, mut window, mut cgroup) =
            (None, PathBuf::from(CLAIMS), WINDOW, None);
        let mut exports = Vec::new();
        let mut add = false;
        loop {
            args = match args {
                [] if add => {
                    return Self::checked(user, claims, window, cgroup, exports, Then::Add);
                }
                [flag, rest @ ..] if flag == "--add" => {
                    add = true;
                    rest
                }
                [flag, rest @ ..] if flag == "--restored" && add => {
                    exports.last_mut().ok_or_else(usage)?.restored = true;
                    rest
                }
                [flag, value, rest @ ..] if flag == "--resume" && add => {
                    exports.last_mut().ok_or_else(usage)?.resume = Some(word(value)?);
                    rest
                }
                [flag, value, rest @ ..] if flag == "--user" => {
                    let (uid, gid) = value
                        .to_str()
                        .and_then(|v| v.split_once(':'))
                        .ok_or_else(usage)?;
                    let ids: (u32, u32) = (
                        uid.parse().map_err(io::Error::other)?,
                        gid.parse().map_err(io::Error::other)?,
                    );
                    // Never root, and never the "no change" id.
                    if [ids.0, ids.1].iter().any(|&id| id == 0 || id == u32::MAX) {
                        return Err(usage());
                    }
                    user = Some(ids);
                    rest
                }
                [flag, value, rest @ ..] if flag == "--claims" => {
                    claims = value.into();
                    rest
                }
                [flag, value, rest @ ..] if flag == "--window" => {
                    window = word(value)?;
                    rest
                }
                [flag, value, rest @ ..] if flag == "--cgroup" => {
                    cgroup = Some(value.into());
                    rest
                }
                [flag, address, port, root, grant, base, rest @ ..] if flag == "--export" => {
                    exports.push(Request {
                        address: word(address)?,
                        port: word(port)?,
                        root: root.into(),
                        grant: grant.clone(),
                        base: word(base)?,
                        settings: Vec::new(),
                        restored: false,
                        resume: None,
                    });
                    rest
                }
                // Of the export before it. The server parses them.
                [flag, rest @ ..] if flag == "--root-squash" => {
                    setting(&mut exports, "squash".into())?;
                    rest
                }
                [flag, rest @ ..] if flag == "--any-port" => {
                    setting(&mut exports, "any-port".into())?;
                    rest
                }
                [flag, value, rest @ ..] if flag == "--identity" => {
                    let value = value
                        .to_str()
                        .filter(|v| v.bytes().all(|b| b.is_ascii_digit() || b":,".contains(&b)))
                        .ok_or_else(usage)?;
                    setting(&mut exports, format!("identity={value}"))?;
                    rest
                }
                [flag, server, rest @ ..] if flag == "--" && !add => {
                    let server = PathBuf::from(server);
                    if !server.is_absolute() {
                        return Err(usage());
                    }
                    let then = Then::Serve {
                        server,
                        args: rest.to_vec(),
                    };
                    return Self::checked(user, claims, window, cgroup, exports, then);
                }
                _ => return Err(usage()),
            };
        }
    }

    /// Every command line names a user and at least one export.
    fn checked(
        user: Option<(u32, u32)>,
        claims: PathBuf,
        window: u32,
        cgroup: Option<PathBuf>,
        exports: Vec<Request>,
        then: Then,
    ) -> io::Result<Self> {
        let (user, group) = user.ok_or_else(usage)?;
        let cgroup = cgroup.ok_or_else(usage)?;
        let below =
            cgroup.starts_with(ranges::CGROUPS) && !cgroup.as_os_str().as_bytes().contains(&b'\n');
        if !below {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--cgroup is not below /sys/fs/cgroup",
            ));
        }
        if exports.is_empty() {
            return Err(usage());
        }
        Ok(Self {
            user,
            group,
            claims,
            window,
            cgroup,
            exports,
            then,
        })
    }
}
