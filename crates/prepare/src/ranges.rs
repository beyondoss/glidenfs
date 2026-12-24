//! The host id range of each export: free of the host's users, its
//! subordinate ids and every other export's claim, and then claimed, by a
//! file only root can write. Whether a range is free is decided by
//! [`range_claim`].
//!
//! A claim is held while its file is locked (by a preparation or the
//! supervisor it was handed to, never by an export's process) or the cgroup it
//! records holds a process. Otherwise [`claim_free`] gives it up, and the next
//! preparation removes it.
use crate::handover;
use glidenfs_kernels::claim::{Claim, Holder, claim_free, range_claim};
use rustix::{
    fs::{FlockOperation, FsWord, flock, statfs},
    io::Errno,
};
use std::{
    ffi::OsStr,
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
/// Where the cgroups are.
pub(crate) const CGROUPS: &str = "/sys/fs/cgroup";
/// `statfs` of a cgroup v2 mount (linux/magic.h).
const CGROUP2_MAGIC: FsWord = 0x6367_7270;

fn invalid(what: &Path) -> io::Error {
    io::Error::other(format!("{}: not as expected", what.display()))
}

/// What one export asks to claim.
pub(crate) struct Wanted<'a> {
    pub(crate) root: &'a Path,
    /// Where its processes will run.
    pub(crate) cgroup: &'a Path,
    pub(crate) base: u32,
    pub(crate) window: u32,
    /// The supervisor's own ids.
    pub(crate) user: u32,
    pub(crate) group: u32,
}

/// The claims directory, locked against every other preparation until dropped.
pub(crate) struct Claims {
    path: PathBuf,
    directory: File,
}

impl Claims {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        // A cgroup that is not there counts as empty: only where they would be.
        if statfs(CGROUPS)?.f_type != CGROUP2_MAGIC {
            return Err(invalid(Path::new(CGROUPS)));
        }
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

    /// Claim host ids `wanted.base ..= wanted.base + wanted.window` for one
    /// export. The claim is held while the returned file, or a copy of it, is
    /// open, and while its cgroup holds a process.
    pub(crate) fn claim(&self, wanted: &Wanted<'_>) -> io::Result<File> {
        let &Wanted {
            root,
            cgroup,
            base,
            window,
            user,
            group,
        } = wanted;
        let mut claims = host()?;
        // Ids of the supervisor's own would let an export write its cgroups.
        claims.extend([user, group].map(one));
        self.exports(&mut claims)?;
        let own_cgroup = cgroup.as_os_str().as_bytes();
        // PROTOTYPE: another export on the very same block is meant to be.
        claims.retain(|c| {
            !(c.base == base
                && Some(c.len) == window.checked_add(1)
                && matches!(&c.holder, Holder::Export { cgroup, .. } if cgroup != own_cgroup))
        });
        let root = root.as_os_str().as_bytes();
        let cgroup = cgroup.as_os_str().as_bytes();
        if !range_claim(&claims, root, cgroup, base, window) {
            return Err(io::Error::other(format!(
                "host ids {base}..={} are not free",
                u64::from(base) + u64::from(window)
            )));
        }
        // PROTOTYPE: one claim a cgroup, its name `export-BASE-PORT`.
        let name = cgroup_name(wanted.cgroup)?;
        let path = self.path.join(name);
        // A claim still here at this base is this export's own, as any other
        // would share an id. Its file stays: the holders' locks are on it.
        if !path.try_exists()? {
            let len = window.checked_add(1).ok_or(io::ErrorKind::InvalidInput)?;
            let temp = self.path.join(TEMP);
            let mut file = File::create(&temp)?;
            file.write_all(format!("{len}\n").as_bytes())?;
            file.write_all(cgroup)?;
            file.write_all(b"\n")?;
            file.write_all(root)?;
            file.sync_all()?;
            fs::rename(&temp, &path)?;
            self.directory.sync_all()?;
        }
        // Read only: the supervisor that gets it changes nothing.
        let held = File::open(&path)?;
        // Shared, as a restart overlaps what is left of the last one.
        flock(&held, FlockOperation::NonBlockingLockShared)?;
        Ok(held)
    }

    /// Every claim still held, removing those that are not: a file named by
    /// its base, holding its length, its cgroup and its volume root.
    fn exports(&self, claims: &mut Vec<Claim>) -> io::Result<()> {
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            if entry.file_name() == TEMP {
                continue;
            }
            let path = entry.path();
            let base = entry
                .file_name()
                .to_str()
                .and_then(|n| n.split('-').nth(1)?.parse().ok());
            let bytes = fs::read(&path)?;
            let (len, cgroup, root) =
                handover::claim_fields(&bytes).ok_or_else(|| invalid(&path))?;
            let len = std::str::from_utf8(len).ok().and_then(|n| n.parse().ok());
            let (Some(base), Some(len)) = (base, len) else {
                return Err(invalid(&path));
            };
            // The lock first: only its holder can start a process in the
            // cgroup, so an empty one stays empty once the lock is free.
            let file = File::open(&path)?;
            let locked = match flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => false,
                Err(Errno::WOULDBLOCK) => true,
                Err(e) => return Err(e.into()),
            };
            let claim = Claim {
                base,
                len,
                holder: Holder::Export {
                    root: root.to_vec(),
                    cgroup: cgroup.to_vec(),
                    locked,
                    populated: populated(Path::new(OsStr::from_bytes(cgroup)))?,
                },
            };
            if claim_free(&claim) {
                // Not synced: one a crash brings back is free again, and the
                // sync of a new claim takes the removal with it.
                fs::remove_file(&path)?;
            } else {
                claims.push(claim);
            }
        }
        Ok(())
    }
}

fn cgroup_name(cgroup: &Path) -> io::Result<&OsStr> {
    cgroup.file_name().ok_or_else(|| invalid(cgroup))
}

/// Whether any process is in `cgroup`: the kernel's own count, so one that
/// forks faster than `/proc` can be read is seen too.
fn populated(cgroup: &Path) -> io::Result<bool> {
    let path = cgroup.join("cgroup.events");
    let events = match fs::read_to_string(&path) {
        Ok(events) => events,
        // Removed, which the kernel allows only once it is empty.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) if Errno::from_io_error(&e) == Some(Errno::NODEV) => return Ok(false),
        Err(e) => return Err(e),
    };
    match events.lines().find_map(|l| l.strip_prefix("populated ")) {
        Some("0") => Ok(false),
        Some("1") => Ok(true),
        _ => Err(invalid(&path)),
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
