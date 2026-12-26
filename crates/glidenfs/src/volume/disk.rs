//! Every call that resolves a name or asks the file system for permission
//! (design: real file owners, steps 2 and 7). `clippy.toml` bans them
//! elsewhere in this crate. Each takes the authority it runs under
//! ([`crate::identity`]):
//!
//! - [`caller`], with [`AsCaller`]: work a request's user asked for, which
//!   the file system checks against that user. Only [`Credentials`] make one,
//!   so startup, shutdown and recovery cannot call it.
//! - [`server`], with [`AsServer`]: what the server opens and does for itself
//!   (flushes, the writeback witness, cold handles, undo, staged names, the
//!   create verifier). A caller's authority does not fit these.
//! - [`durable`], [`recovery`] and [`revocation`], with [`AsPrivate`]: the
//!   server's own files.
//!
//! [`held`] has the calls on held descriptors that ask no permission. The
//! primitives that open an existing object are private to this module.
#![allow(clippy::disallowed_methods, reason = "this is the disk module")]
use super::*;
use std::{cell::Cell, fs::File};

pub(super) mod caller;
pub(crate) mod durable;
pub(super) mod entry;
pub(super) mod held;
pub(crate) mod recovery;
pub(crate) mod revocation;
pub(super) mod root;
pub(super) mod server;
pub(super) mod staging;

pub(crate) use crate::identity::{self, AsCaller, AsPrivate, AsServer};
use glidenfs_kernels::identity::NOBODY;

/// In a confined process every file in the export belongs to ids of its window:
/// no other id can be a caller's, and the dropped groups of a request can then
/// own nothing here. An id the namespace does not map shows as 65534, like a
/// real one, but even the server may not write its file.
pub(super) fn owned_ids(pin: &File, m: &Metadata) -> io::Result<()> {
    let Some(owned) = identity::owned() else {
        return Ok(());
    };
    let inside = |id: u32| id < owned.policy.window;
    // Asked as the server, whoever the thread last was: a user who may not
    // write a file of the real 65534 is refused by its mode, not by its ids.
    let unmapped = (m.uid() == NOBODY || m.gid() == NOBODY)
        && AsServer::server()
            .run(|| {
                fs::accessat(
                    fs::CWD,
                    proc_path(pin).as_str(),
                    fs::Access::WRITE_OK,
                    AtFlags::EACCESS,
                )
            })
            .is_err();
    if inside(m.uid()) && inside(m.gid()) && !unmapped {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "inode {} is owned by {}:{}, outside the export's ids",
        m.ino(),
        m.uid(),
        m.gid()
    )))
}

/// How `..` is followed: never across a mount or through a link.
const PARENT: ResolveFlags = ResolveFlags::NO_XDEV.union(ResolveFlags::NO_SYMLINKS);

/// `openat2`, or with `uncached` only from what the kernel holds: a walk
/// that would read the disk marks `uncached` and answers DELAY, which the
/// caller discards.
fn open_at(
    dir: &File,
    path: impl rustix::path::Arg,
    flags: OFlags,
    resolve: ResolveFlags,
    uncached: Option<&Cell<bool>>,
) -> Result<File> {
    let cached = uncached.map_or(ResolveFlags::empty(), |_| ResolveFlags::CACHED);
    match fs::openat2(dir, path, flags, Mode::empty(), resolve | cached) {
        Ok(fd) => Ok(fd.into()),
        // EAGAIN: it would have had to wait. EINVAL: a kernel without
        // RESOLVE_CACHED; a worker reports any other cause.
        Err(e) => match uncached {
            Some(waited) if matches!(e, Errno::AGAIN | Errno::INVAL) => {
                waited.set(true);
                Err(DELAY)
            }
            _ => Err(Volume::not_across_mounts(Status::from(e))),
        },
    }
}

/// Pin what `name` shows in `dir`: no access to its data.
fn pin_child(dir: &File, name: &[u8], uncached: Option<&Cell<bool>>) -> Result<File> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    open_at(dir, name, flags, RESOLVE, uncached)
}

/// Pin the directory `..` of `dir` names, on the same mount.
fn pin_parent(dir: &File, uncached: Option<&Cell<bool>>) -> Result<File> {
    open_at(
        dir,
        c"..",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        PARENT,
        uncached,
    )
}

/// The path of a held descriptor. Reopening it preserves identity across
/// renames.
fn proc_path(file: &File) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

/// Open the object behind a descriptor again, with `access` (1 reads, 2
/// writes).
fn reopen(file: &File, access: u32) -> Result<File> {
    Ok(OpenOptions::new()
        .read(access & 1 != 0)
        .write(access & 2 != 0)
        .open(proc_path(file))?)
}

/// As [`reopen`], of a regular file only: a FIFO or device open can block or
/// act.
fn regular(pin: &File, access: u32) -> Result<File> {
    require_regular(&pin.metadata()?)?;
    reopen(pin, access)
}

/// Only a regular file has data: the status for anything else.
pub(super) fn require_regular(metadata: &std::fs::Metadata) -> Result<()> {
    match fs::FileType::from_raw_mode(metadata.mode()) {
        fs::FileType::RegularFile => Ok(()),
        fs::FileType::Directory => Err(ISDIR),
        fs::FileType::Symlink => Err(SYMLINK),
        _ => Err(WRONG_TYPE),
    }
}

/// A directory opened for reading: a pin can be neither listed nor flushed.
fn open_dir(dir: &File) -> Result<File> {
    Ok(File::from(fs::openat2(
        dir,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )?))
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "a test makes its own files")]
mod tests {
    use super::*;
    use crate::identity::{Owned, act_as_owners};
    use glidenfs_kernels::{
        claim::PortPolicy,
        identity::{Credentials, Policy},
    };
    use std::{io, os::unix::fs::PermissionsExt, process::Command};

    /// Marks the child process: root, and confined as a server is.
    const CHILD: &str = "GLIDENFS_NOBODY_CHILD";
    const NAME: &str =
        "volume::disk::tests::a_file_of_nobody_is_known_to_a_user_who_may_not_write_it";

    /// 65534 is a user like any other: what it owns is found by callers its
    /// mode refuses, itself among them (chmod of a mode 0 file, stat by
    /// another user).
    #[test]
    fn a_file_of_nobody_is_known_to_a_user_who_may_not_write_it() -> io::Result<()> {
        if std::env::var_os(CHILD).is_none() {
            let status = Command::new("sudo")
                .args(["-n", "env", &format!("{CHILD}=1")])
                .arg(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture"])
                .status()?;
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!("child: {status}")))
            };
        }
        let at = std::env::temp_dir().join(format!("glidenfs-nobody-{}", std::process::id()));
        std::fs::write(&at, b"")?;
        std::os::unix::fs::chown(&at, Some(NOBODY), Some(NOBODY))?;
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o444))?;
        act_as_owners(Owned {
            policy: Policy {
                window: u32::MAX,
                root_squash: false,
                forced: None,
            },
            ports: PortPolicy::Privileged,
        })?;
        let path = at.clone();
        // Not this thread: the main one may not switch.
        let found = std::thread::spawn(move || -> io::Result<()> {
            let pin = File::open(&path)?;
            let metadata = pin.metadata()?;
            for uid in [NOBODY, NOBODY - 1] {
                let who = Credentials {
                    uid,
                    gid: uid,
                    groups: Vec::new(),
                };
                AsCaller::caller(&who).run(|| ());
                owned_ids(&pin, &metadata)?;
            }
            Ok(())
        })
        .join()
        .map_err(|_| io::Error::other("panicked"))?;
        std::fs::remove_file(&at)?;
        found
    }
}
