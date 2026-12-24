//! PROTOTYPE (proto/shared-ids, never for main): the room an export's process
//! is closed into when every export has the same host ids. Mount, PID, IPC,
//! network and UTS namespaces of its own, with nothing in the mount namespace
//! but its volume and a `/proc` of its own.
//!
//! A test build alone can turn one wall off: `GLIDENFS_WALLS_OFF=pid,mnt,...`.
use nix::sched::{CloneFlags, unshare};
use rustix::{
    mount::{
        MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_bind_recursive, mount_change,
        mount_remount, unmount,
    },
    process::{Pid, Signal, kill_process, pivot_root, set_parent_process_death_signal},
    thread::{
        Gid, LinkNameSpaceType, Uid, move_into_link_name_space, set_thread_groups,
        set_thread_res_gid, set_thread_res_uid,
    },
};
use std::{
    ffi::OsString,
    fs, io,
    os::fd::{AsFd, OwnedFd},
    path::Path,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

/// The word that marks the process inside the room.
pub(crate) const INSIDE: &str = "--in-room";

/// Whether the test switch for `wall` is on. Never in a release build.
pub(crate) fn off(wall: &str) -> bool {
    #[cfg(feature = "fixture")]
    if let Ok(list) = std::env::var("GLIDENFS_WALLS_OFF") {
        return list.split(',').any(|w| w == wall);
    }
    let _ = wall;
    false
}

/// The process the supervisor holds: it enters the export's user namespace and
/// new namespaces, starts the server inside them and waits for it. It never
/// touches the volume or a client.
pub(crate) fn stand_outside(
    owned: &[OsString],
    rest: &[OsString],
    supervisor: Pid,
    stop: &AtomicBool,
) -> io::Result<()> {
    let (_, [namespace]) = crate::handover::receive::<1>(io::stdin(), &mut [0])?;
    move_into_link_name_space(namespace.as_fd(), Some(LinkNameSpaceType::User))?;
    drop(namespace);
    set_thread_groups(&[])?;
    set_thread_res_gid(Gid::ROOT, Gid::ROOT, Gid::ROOT)?;
    set_thread_res_uid(Uid::ROOT, Uid::ROOT, Uid::ROOT)?;
    // After the credential change, which clears it.
    set_parent_process_death_signal(Some(Signal::KILL))?;
    if rustix::process::getppid() != Some(supervisor) {
        return Err(io::Error::other("the supervisor is gone"));
    }
    let mut flags = CloneFlags::CLONE_NEWUTS;
    for (wall, flag) in [
        ("pid", CloneFlags::CLONE_NEWPID),
        ("mnt", CloneFlags::CLONE_NEWNS),
        ("ipc", CloneFlags::CLONE_NEWIPC),
        ("net", CloneFlags::CLONE_NEWNET),
    ] {
        if !off(wall) {
            flags |= flag;
        }
    }
    // The last process of this export left them at none (`confine`).
    for kind in ["pid", "mnt", "ipc", "net", "uts"] {
        #[allow(clippy::disallowed_methods, reason = "host settings, not an export")]
        fs::write(format!("/proc/sys/user/max_{kind}_namespaces"), "1024")?;
    }
    // The pivot moves this process's working directory only if it is the
    // root: any other would pin the host's whole mount tree, locked mounts and
    // all, for as long as the export lives.
    rustix::process::chdir("/")?;
    unshare(flags)?;
    let mut child = Command::new("/proc/self/exe")
        .arg(super::child::FLAG)
        .args(owned)
        .arg(INSIDE)
        .args(rest)
        .spawn()?;
    let mut told = false;
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!("the export in its room: {status}")))
            };
        }
        if !told && stop.load(Ordering::Acquire) {
            kill_process(Pid::from_child(&child), Signal::TERM)?;
            told = true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Make the mount namespace hold `/proc` and nothing else: the volume is the
/// two descriptors handed over. Attaching them here would use them up: the
/// next process of this export gets the same ones. Needs `CAP_SYS_ADMIN` of the
/// namespace.
pub(crate) fn furnish(tree: &OwnedFd) -> io::Result<()> {
    if off("mnt") {
        return Ok(());
    }
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )?;
    // What the durability check reads of the volume's device.
    let device = rustix::fs::fstat(tree)?.st_dev;
    let id = format!("{}:{}", rustix::fs::major(device), rustix::fs::minor(device));
    let block = fs::read_link(format!("/sys/dev/block/{id}"))?;
    let room = Path::new("/mnt");
    mount("tmpfs", room, "tmpfs", MountFlags::NOSUID | MountFlags::NODEV, None)?;
    for name in ["proc", "old", "sys", "sys/dev", "sys/dev/block"] {
        fs::create_dir(room.join(name))?;
    }
    std::os::unix::fs::symlink(block, room.join("sys/dev/block").join(id))?;
    if off("pid") {
        // A procfs of the host's processes cannot be made anew: keep it.
        mount_bind_recursive("/proc", room.join("proc"))?;
    } else {
        let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        mount("proc", room.join("proc"), "proc", flags, None)?;
    }
    // The kernel lists a user's keys to every process of that user, whichever
    // export it serves: nothing here reads the list.
    if !off("keymask") {
        fs::write(room.join("empty"), "")?;
        for list in ["proc/keys", "proc/key-users"] {
            mount_bind(room.join("empty"), room.join(list))?;
        }
    }
    pivot_root(room, room.join("old"))?;
    rustix::process::chdir("/")?;
    unmount("/old", UnmountFlags::DETACH)?;
    fs::remove_dir("/old")?;
    mount_remount(
        "/",
        MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
        "",
    )?;
    Ok(())
}
