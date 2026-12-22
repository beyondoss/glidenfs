//! Idmapped clones of a volume's directories. rustix cannot set a mount's id
//! map, so util-linux does, in a mount namespace of a helper process's own:
//! nothing reaches the host's mount table, and what the helper leaves when it
//! ends, however it ends, is only the descriptors it sent.
use crate::handover;
use nix::sched::{CloneFlags, unshare};
use rustix::{
    mount::{MountPropagationFlags, OpenTreeFlags, mount_change, open_tree},
    net::{AddressFamily, SocketFlags, SocketType, socketpair},
};
use std::{
    ffi::OsString,
    io,
    os::fd::{AsFd, OwnedFd},
    path::PathBuf,
    process::{Command, Stdio},
};

/// `--mount NAMESPACE TREE PRIVATE`: the helper's command line.
pub(crate) const HELPER: &str = "--mount";
const MOUNT: &str = "/usr/bin/mount";
/// The first util-linux that takes `X-mount.idmap`.
const OLDEST: (u32, u32) = (2, 39);

pub(crate) fn require_util_linux() -> io::Result<()> {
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

/// Detached mounts of `sources`, mapped by the namespace at `namespace`.
pub(crate) fn idmapped(namespace: &str, sources: &[PathBuf; 2]) -> io::Result<[OwnedFd; 2]> {
    let (ours, theirs) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let status = Command::new("/proc/self/exe")
        .arg(HELPER)
        .arg(namespace)
        .args(sources)
        .stdin(Stdio::from(theirs))
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("idmapped mount: {status}")));
    }
    Ok(handover::receive(&ours, &mut [0])?.1)
}

pub(crate) fn helper(args: &[OsString]) -> io::Result<()> {
    let [namespace, tree, private] = args else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    unshare(CloneFlags::CLONE_NEWNS)?;
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )?;
    let mut option = OsString::from("X-mount.idmap=");
    option.push(namespace);
    let clone = |source: &OsString| -> io::Result<OwnedFd> {
        // Over itself, so there is no mount point to make or remove.
        let status = Command::new(MOUNT)
            .args(["--no-mtab", "--bind", "-o"])
            .arg(&option)
            .args([source, source])
            .env_clear()
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!("{MOUNT}: {status}")));
        }
        let flags = OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC;
        Ok(open_tree(rustix::fs::CWD, source, flags)?)
    };
    let (tree, private) = (clone(tree)?, clone(private)?);
    handover::send(io::stdin(), b"M", &[tree.as_fd(), private.as_fd()])
}
