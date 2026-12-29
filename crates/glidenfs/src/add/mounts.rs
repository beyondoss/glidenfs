//! Idmapped clones of a volume's two directories, detached from every mount
//! table. rustix cannot set a mount's id map, so util-linux does, on a thread
//! with a mount namespace of its own: nothing reaches the host's mount table,
//! and what the thread leaves when it ends, however it ends, is only the two
//! descriptors.
use glidenfs_kernels::identity::PRIVATE;
use nix::sched::{CloneFlags, unshare};
use rustix::mount::{
    MountFlags, MountPropagationFlags, OpenTreeFlags, mount_change, mount_remount, open_tree,
};
use std::{
    ffi::OsStr,
    io,
    os::fd::OwnedFd,
    path::Path,
    process::{Command, Stdio},
};

const MOUNT: &str = "/usr/bin/mount";
/// The first util-linux that takes `X-mount.idmap`.
const OLDEST: (u32, u32) = (2, 39);

/// Refuse a `mount` that cannot map ids, before any volume is asked for.
pub(super) fn require_util_linux() -> io::Result<()> {
    let output = Command::new(MOUNT).arg("--version").env_clear().output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let found = text
        .split_once("util-linux ")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .and_then(|version| {
            let mut parts = version.split('.');
            Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
        });
    if output.status.success() && found.is_some_and(|v: (u32, u32)| v >= OLDEST) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{MOUNT} must be util-linux {}.{} or later",
            OLDEST.0, OLDEST.1
        )))
    }
}

/// The map of both mounts: disk ids `0..count` appear as `base..base + count`,
/// and the private id as `base + count`.
fn map(base: u32, count: u32) -> io::Result<String> {
    let private = base
        .checked_add(count)
        .ok_or(io::ErrorKind::InvalidInput)?;
    Ok(format!(
        "X-mount.idmap=b:{base}:0:{count} b:{private}:{PRIVATE}:1"
    ))
}

/// Detached mounts of `sources`, mapped from `base`.
pub(super) fn idmapped(base: u32, count: u32, sources: [&Path; 2]) -> io::Result<[OwnedFd; 2]> {
    let option = map(base, count)?;
    std::thread::scope(|scope| {
        let mounting = std::thread::Builder::new()
            .spawn_scoped(scope, || alone(OsStr::new(&option), sources))?;
        crate::report::joined("mount", mounting.join())?
    })
}

/// [`idmapped`], on a thread that ends here: its mount namespace goes with it.
fn alone(option: &OsStr, sources: [&Path; 2]) -> io::Result<[OwnedFd; 2]> {
    // Of this thread alone, and of what it starts.
    unshare(CloneFlags::CLONE_NEWNS)?;
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )?;
    let clone = |source: &Path| -> io::Result<OwnedFd> {
        // Over itself, so there is no mount point to make or remove.
        let mounted = Command::new(MOUNT)
            .args(["--no-mtab", "--bind", "-o"])
            .arg(option)
            .args([source, source])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .output()?;
        if !mounted.status.success() {
            return Err(io::Error::other(format!(
                "{MOUNT} {}: {} {}",
                source.display(),
                mounted.status,
                String::from_utf8_lossy(&mounted.stderr).trim()
            )));
        }
        // No device file of a volume opens a device, and no program in it
        // gains an id: the server refuses a mount without both.
        mount_remount(
            source,
            MountFlags::BIND | MountFlags::NODEV | MountFlags::NOSUID,
            "",
        )?;
        let flags = OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC;
        Ok(open_tree(rustix::fs::CWD, source, flags)?)
    };
    let [tree, private] = sources;
    Ok([clone(tree)?, clone(private)?])
}
