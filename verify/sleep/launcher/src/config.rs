//! What the launcher is told: its arguments, and `STATE/volumes`, one line a
//! volume, read again before each use (what the launcher says at each `ADD` is
//! the truth about who is allowed):
//!
//! `NAME PORT BASE ROOT POOL INC GENERATION GRANT [prepare words...]`
//!
//! `POOL`, `INC` and `GENERATION` are the control plane's facts of the disk:
//! GlideFS refuses an attach whose placement generation is older than one it has
//! seen, which is what keeps the server a volume left from serving it again.

use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
};

pub(crate) struct Args {
    pub(crate) state: PathBuf,
    pub(crate) address: String,
    pub(crate) api: String,
    pub(crate) glidenfs: PathBuf,
    pub(crate) prepare: PathBuf,
    pub(crate) cgroup: PathBuf,
    pub(crate) user: u32,
    pub(crate) hold_ms: u64,
    pub(crate) slots: usize,
    /// The server's flags, after `--`.
    pub(crate) flags: Vec<OsString>,
}

fn missing(what: &str) -> io::Error {
    io::Error::other(format!("needs {what}"))
}

impl Args {
    pub(crate) fn parse(mut args: impl Iterator<Item = OsString>) -> io::Result<Self> {
        let mut given = std::collections::HashMap::new();
        let mut flags = Vec::new();
        while let Some(flag) = args.next() {
            if flag == "--" {
                flags.extend(args.by_ref());
                break;
            }
            let value = args.next().ok_or_else(|| missing("a value"))?;
            given.insert(flag, value);
        }
        let take = |name: &str| {
            given
                .get(std::ffi::OsStr::new(name))
                .cloned()
                .ok_or_else(|| missing(name))
        };
        let number = |name: &str| -> io::Result<u64> {
            take(name)?
                .to_str()
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| missing(name))
        };
        let text = |name: &str| -> io::Result<String> {
            take(name)?.into_string().map_err(|_| missing(name))
        };
        Ok(Self {
            state: take("--state")?.into(),
            address: text("--address")?,
            api: text("--api")?,
            glidenfs: take("--glidenfs")?.into(),
            prepare: take("--prepare")?.into(),
            cgroup: take("--cgroup")?.into(),
            user: u32::try_from(number("--user")?).map_err(io::Error::other)?,
            hold_ms: number("--hold-ms")?,
            slots: usize::try_from(number("--slots")?).map_err(io::Error::other)?,
            flags,
        })
    }
}

#[derive(Clone)]
pub(crate) struct Spec {
    pub(crate) name: String,
    pub(crate) port: u16,
    pub(crate) base: u64,
    pub(crate) root: PathBuf,
    pub(crate) pool: String,
    pub(crate) inc: String,
    pub(crate) generation: u64,
    pub(crate) grant: String,
    /// Passed to `glidenfs-prepare --add` with the export.
    pub(crate) words: Vec<String>,
}

pub(crate) struct Volumes(pub(crate) Vec<Spec>);

impl Volumes {
    pub(crate) fn read(state: &Path) -> io::Result<Self> {
        let text = std::fs::read_to_string(state.join("volumes"))?;
        text.lines()
            .filter(|l| !l.is_empty())
            .map(|line| {
                let mut words = line.split(' ').map(str::to_owned);
                let mut next = || words.next().ok_or_else(|| missing("a volume's word"));
                Ok(Spec {
                    name: next()?,
                    port: next()?.parse().map_err(io::Error::other)?,
                    base: next()?.parse().map_err(io::Error::other)?,
                    root: next()?.into(),
                    pool: next()?,
                    inc: next()?,
                    generation: next()?.parse().map_err(io::Error::other)?,
                    grant: next()?,
                    words: words.collect(),
                })
            })
            .collect::<io::Result<_>>()
            .map(Self)
    }

    pub(crate) fn get(self, name: &str) -> io::Result<Spec> {
        self.0
            .into_iter()
            .find(|s| s.name == name)
            .ok_or_else(|| missing(name))
    }
}
