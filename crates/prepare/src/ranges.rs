//! The host id range of each export: free of the host's users, its
//! subordinate ids and every other export's claim, and then claimed, by a
//! file only root can write. Whether a range is free is decided by
//! [`range_claim`].
use glidenfs_kernels::claim::{Claim, Holder, range_claim};
use rustix::fs::{FlockOperation, flock};
use std::{
    fs::{self, DirBuilder, File},
    io::{self, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt},
    },
    path::{Path, PathBuf},
    process::Command,
};

const GETENT: &str = "/usr/bin/getent";
/// A claim being written; never read.
const TEMP: &str = ".claim.tmp";

fn invalid(what: &Path) -> io::Error {
    io::Error::other(format!("{}: not as expected", what.display()))
}

/// The claims directory, locked against every other preparation until dropped.
pub(crate) struct Claims {
    path: PathBuf,
    directory: File,
}

impl Claims {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        let directory = File::open(path)?;
        let metadata = directory.metadata()?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(invalid(path));
        }
        flock(&directory, FlockOperation::LockExclusive)?;
        Ok(Self {
            path: path.into(),
            directory,
        })
    }

    /// Claim host ids `base ..= base + window` for the export at `root`.
    pub(crate) fn claim(&self, root: &Path, base: u32, window: u32) -> io::Result<()> {
        let mut claims = host()?;
        self.exports(&mut claims)?;
        let root = root.as_os_str().as_bytes();
        if !range_claim(&claims, root, base, window) {
            return Err(io::Error::other(format!(
                "host ids {base}..={} are not free",
                u64::from(base) + u64::from(window)
            )));
        }
        let len = window.checked_add(1).ok_or(io::ErrorKind::InvalidInput)?;
        let temp = self.path.join(TEMP);
        let mut file = File::create(&temp)?;
        file.write_all(format!("{len}\n").as_bytes())?;
        file.write_all(root)?;
        file.sync_all()?;
        fs::rename(&temp, self.path.join(base.to_string()))?;
        self.directory.sync_all()
    }

    /// Every export's claim: a file named by its base, holding its length and
    /// its volume root.
    fn exports(&self, claims: &mut Vec<Claim>) -> io::Result<()> {
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            if entry.file_name() == TEMP {
                continue;
            }
            let path = entry.path();
            let base = entry.file_name().to_str().and_then(|n| n.parse().ok());
            let bytes = fs::read(&path)?;
            let split = bytes.iter().position(|&b| b == b'\n');
            let (len, root) = split
                .and_then(|at| bytes.split_at_checked(at))
                .ok_or_else(|| invalid(&path))?;
            let len = std::str::from_utf8(len).ok().and_then(|n| n.parse().ok());
            let (Some(base), Some(len), Some(root)) = (base, len, root.get(1..)) else {
                return Err(invalid(&path));
            };
            claims.push(Claim {
                base,
                len,
                holder: Holder::Export(root.to_vec()),
            });
        }
        Ok(())
    }
}

fn one(id: u32) -> Claim {
    Claim {
        base: id,
        len: 1,
        holder: Holder::Host,
    }
}

/// The host's users and groups, and its subordinate id ranges.
fn host() -> io::Result<Vec<Claim>> {
    let mut claims = Vec::new();
    for database in ["passwd", "group"] {
        let output = Command::new(GETENT).arg(database).env_clear().output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!("getent {database} failed")));
        }
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let id = line.split(':').nth(2).and_then(|id| id.parse().ok());
            claims.push(one(id.ok_or_else(|| invalid(Path::new(database)))?));
        }
    }
    for path in ["/etc/subuid", "/etc/subgid"].map(Path::new) {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for line in text.lines().filter(|l| !l.is_empty()) {
            let mut fields = line.split(':').skip(1).map(|n| n.parse::<u32>().ok());
            let (Some(Some(base)), Some(Some(len))) = (fields.next(), fields.next()) else {
                return Err(invalid(path));
            };
            claims.push(Claim {
                base,
                len,
                holder: Holder::Host,
            });
        }
    }
    Ok(claims)
}
