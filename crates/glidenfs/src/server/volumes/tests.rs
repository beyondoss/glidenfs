//! An `ADD` whose mounts are of a file system another volume has.
use super::*;
use crate::volume::ext4::Ext4;
use nix::sched::{CloneFlags, unshare};
use rustix::mount::{
    MountFlags, MountPropagationFlags, OpenTreeFlags, mount_bind, mount_change, mount_remount,
    open_tree,
};
use std::{ffi::OsString, path::Path};

/// The first host id the volumes are served as.
const BASE: u32 = 1 << 24;

/// A detached clone of `dir` as `ADD` takes one, owned by the window's ids.
fn detached(dir: &Path) -> io::Result<OwnedFd> {
    std::fs::create_dir_all(dir)?;
    std::os::unix::fs::chown(dir, Some(BASE), Some(BASE))?;
    let dir = dir.to_owned();
    let mounted = std::thread::spawn(move || -> io::Result<OwnedFd> {
        unshare(CloneFlags::CLONE_NEWNS)?;
        mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )?;
        mount_bind(&dir, &dir)?;
        mount_remount(
            &dir,
            MountFlags::BIND | MountFlags::NODEV | MountFlags::NOSUID,
            "",
        )?;
        let flags = OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC;
        Ok(open_tree(rustix::fs::CWD, &dir, flags)?)
    });
    crate::report::joined("mount", mounted.join())?
}

/// `ADD` on `port` with these two directories, and what is said at once.
fn add(volumes: &mut Volumes, port: u16, tree: &Path, private: &Path) -> io::Result<Vec<String>> {
    let line = format!("ADD 127.0.0.1 {port} /volume-{port} 127.0.0.1");
    let fds = vec![detached(tree)?, detached(private)?];
    volumes.command(Line::parse(line.as_bytes())?, fds);
    Ok(volumes.said().iter().map(ToString::to_string).collect())
}

fn port() -> io::Result<u16> {
    Ok(std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port())
}

/// The test's own name, run again as root: mounting needs it.
const NAME: &str = "server::volumes::tests::an_add_of_a_served_file_system_is_refused";

// Unit: a launcher that maps a volume's mounts never sends another's, so no
// run of one shows it.
#[test]
fn an_add_of_a_served_file_system_is_refused() -> io::Result<()> {
    if !rustix::process::geteuid().is_root() {
        let again = std::process::Command::new("sudo")
            .args(["-n", "-E"])
            .arg(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture"])
            .status()?;
        assert!(again.success(), "as root: {again}");
        return Ok(());
    }
    let (disk, other) = (Ext4::new()?, Ext4::new()?);
    let at = |name: &str| disk.export().join(name);
    let (flags, _) = Flags::parse(&[] as &[OsString])?;
    let (_woken, wake) = io::pipe()?;
    let (done, _done) = std::sync::mpsc::channel();
    let mut volumes = Volumes::new(
        flags,
        Window::new(BASE, 1 << 16),
        &crate::descriptors::plan()?,
        1 << 30,
        rpc::Loop::new()?,
        Mail::new(done, wake)?,
    );
    let refused = |said: &[String]| said.iter().any(|s| s.starts_with("REFUSED ADD"));
    let first = port()?;
    let said = add(&mut volumes, first, &at("t1"), &at("p1"))?;
    assert!(
        !refused(&said),
        "the first: {said:?} {:?}",
        volumes.failed()
    );
    // Each way the two directories can be another volume's, and two of its
    // own file system that are neither.
    let taken = [
        ("t1", "p1"),
        ("t1", "p2"),
        ("t2", "p1"),
        ("p1", "t1"),
        ("p1", "t2"),
        ("t2", "t1"),
        ("t2", "p2"),
    ];
    for (tree, private) in taken {
        let port = port()?;
        let said = add(&mut volumes, port, &at(tree), &at(private))?;
        let why = format!("REFUSED ADD 127.0.0.1 {port} exists");
        assert!(said.contains(&why), "{tree} {private}: {said:?}");
    }
    let said = add(
        &mut volumes,
        port()?,
        &other.export().join("t1"),
        &other.export().join("p1"),
    )?;
    assert!(!refused(&said), "another file system: {said:?}");
    // Still held while it stops.
    volumes.command(
        Line::Stop((std::net::Ipv4Addr::LOCALHOST, first)),
        Vec::new(),
    );
    let said = add(&mut volumes, port()?, &at("t2"), &at("p2"))?;
    assert!(refused(&said), "while the first stops: {said:?}");
    Ok(())
}
