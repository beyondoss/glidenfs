//! Tests written to kill mutants of the durability and security files
//! (`volume/durable.rs`, `volume/access.rs`, `volume/recovery.rs`,
//! `server/revocation.rs`). A descriptor flag a mutant flips is observable
//! only on the descriptor, so each test looks at the descriptor where the code
//! holds it (`seam::Site`) or at what the flag refuses. Expectations come from
//! the quoted text, not from the code under test.
use super::independent_b::{Reply, Request, Wire};
use super::*;
use crate::seam::{self, Site};
use crate::volume::{
    DurableDirectory, Entry, Records, SNAPSHOT_LIMIT, Snapshot, SnapshotKind, VolumeRoot,
    arm_fault, ext4::Ext4,
};
use rustix::{
    fs::{OFlags, fcntl_getfl},
    io::{Errno, FdFlags, fcntl_getfd},
};
use std::{
    cell::RefCell,
    os::{
        fd::BorrowedFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
    rc::Rc,
};

/// What a held descriptor carries: its own flags and its status flags.
type Held = Rc<RefCell<Option<(FdFlags, OFlags)>>>;

fn inspect(fd: BorrowedFd<'_>, into: &Held) {
    *into.borrow_mut() = fcntl_getfd(fd).ok().zip(fcntl_getfl(fd).ok());
}

const OP_ACCESS: u32 = 3;
const OP_GETFH: u32 = 10;
/// RFC 8881 §18.1.3 access bits.
const READ: u32 = 1;
const LOOKUP: u32 = 2;
const MODIFY: u32 = 4;
const EXTEND: u32 = 8;
const DELETE: u32 = 16;
const EXECUTE: u32 = 32;
const V: &[u8] = b"v000";
/// errno EIO: the one status the injected probe failures surface as.
const EIO_PLAN: &str = "errno:5";

/// A private scratch directory, removed on drop.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "glidenfs-durable-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    std::io::Write::write_all(&mut file, bytes)?;
    Ok(())
}

// A recovery directory is a directory: a path that names a regular file is
// refused when the state is opened, not later when a name below it fails.
// Every state file the server reads back is opened with close-on-exec and
// without following a link, and its kind is checked: the descriptor must not
// leak into a program the server starts, and a link must be refused by the
// kernel, not inspected. A unit-level test, because the descriptor flags exist
// only on the descriptor.
#[test]
fn the_durable_directory_opens_only_a_directory_and_refuses_links_with_the_kernel() -> Result<()> {
    let scratch = Scratch::new()?;
    let file = scratch.0.join("plain");
    private_file(&file, b"x")?;
    assert!(VolumeRoot::open(&file).is_err(), "a file is no directory");
    let dir = DurableDirectory::of(&fs::File::open(&scratch.0)?)?;
    assert!(dir.existing("missing", OFlags::PATH)?.is_none());
    // The flags the caller passes are used, and close-on-exec is added.
    let held = dir
        .existing("plain", OFlags::PATH | OFlags::CLOEXEC)?
        .ok_or(Errno::NOENT)?;
    assert!(
        fcntl_getfl(&held)?.contains(OFlags::PATH),
        "caller flags kept"
    );
    assert!(fcntl_getfd(&held)?.contains(FdFlags::CLOEXEC));
    let held = dir.existing("plain", OFlags::RDONLY)?.ok_or(Errno::NOENT)?;
    assert!(fcntl_getfd(&held)?.contains(FdFlags::CLOEXEC));
    // A name that passes through a link is refused by the kernel, not followed.
    fs::create_dir(scratch.0.join("real"))?;
    private_file(&scratch.0.join("real/state"), b"x")?;
    std::os::unix::fs::symlink("real", scratch.0.join("alias"))?;
    assert!(dir.existing("real/state", OFlags::RDONLY)?.is_some());
    let refused = dir.existing("alias/state", OFlags::RDONLY).err();
    assert_eq!(
        refused.and_then(|e| e.raw_os_error()),
        Some(Errno::LOOP.raw_os_error()),
        "a link on the way is refused by the kernel"
    );
    Ok(())
}

// Replacement state is created exclusively under a temporary name and its
// descriptor is not inherited by a child. A name an attacker (or a stale
// process) created between the check and the create is never written into and
// never published; the descriptor the writer holds is close-on-exec and
// write-only.
#[test]
fn staged_state_is_created_exclusively_and_its_descriptor_is_not_inherited() -> Result<()> {
    let scratch = Scratch::new()?;
    let dir = DurableDirectory::of(&fs::File::open(&scratch.0)?)?;
    let seen = Held::default();
    let sink = Rc::clone(&seen);
    let mode = Rc::new(RefCell::new(None));
    let created = Rc::clone(&mode);
    let armed = seam::arm_site(move |site| {
        if let Site::Staged(fd) = site {
            inspect(fd, &sink);
            *created.borrow_mut() = rustix::fs::fstat(fd).ok().map(|s| s.st_mode & 0o7777);
        }
    });
    dir.replace("state", "state.tmp", b"one")?;
    drop(armed);
    let (fd_flags, status_flags) = seen.take().ok_or(Errno::INVAL)?;
    assert!(fd_flags.contains(FdFlags::CLOEXEC), "{fd_flags:?}");
    assert!(
        status_flags.contains(OFlags::WRONLY | OFlags::NOFOLLOW),
        "{status_flags:?}"
    );
    // Created owner-only: never wider than the final mode, even before the
    // exact mode is set. (A umask that removes the owner's bits is not one a
    // test run has.)
    let created = (*mode.borrow()).ok_or(Errno::INVAL)?;
    assert_eq!(created & 0o077, 0, "group or other access at creation");
    assert_ne!(created & 0o600, 0, "no owner access at creation");
    assert_eq!(fs::read(scratch.0.join("state"))?, b"one");
    assert_eq!(
        fs::metadata(scratch.0.join("state"))?.permissions().mode() & 0o7777,
        0o600
    );
    // Someone creates the temporary name after the check: nothing is written
    // into it and nothing is published.
    let temp = scratch.0.join("state.tmp");
    let racer = temp.clone();
    let armed = seam::arm_site(move |site| {
        if matches!(site, Site::StageBefore) {
            std::fs::write(&racer, b"theirs").ok();
        }
    });
    assert!(dir.replace("state", "state.tmp", b"two").is_err());
    drop(armed);
    assert_eq!(fs::read(&temp)?, b"theirs");
    assert_eq!(fs::read(scratch.0.join("state"))?, b"one");

    // A full volume has no inode to give: once both names are there, a save
    // only exchanges them. A crash before the exchange leaves the old record,
    // and a revocation renames the spare made for it.
    fs::remove_file(&temp)?;
    dir.replace("state", "state.tmp", b"second")?;
    let inodes = || -> std::io::Result<(u64, u64)> {
        Ok((
            fs::metadata(scratch.0.join("state"))?.ino(),
            fs::metadata(&temp)?.ino(),
        ))
    };
    let (state, staged) = inodes()?;
    dir.replace("state", "state.tmp", b"3")?;
    assert_eq!(inodes()?, (staged, state));
    assert_eq!(fs::read(scratch.0.join("state"))?, b"3");
    assert_eq!(fs::read(&temp)?, b"second");
    dir.stage("state", "state.tmp", b"cut")?;
    assert_eq!(fs::read(scratch.0.join("state"))?, b"3");

    let marker = crate::volume::revocation::Directory::open(&scratch.0)?;
    marker.provision()?;
    let spare = fs::metadata(scratch.0.join(".glidenfs-revoked.spare"))?.ino();
    marker.persist()?;
    assert!(marker.revoked()?);
    assert_eq!(
        fs::metadata(scratch.0.join(".glidenfs-revoked"))?.ino(),
        spare
    );
    Ok(())
}

fn access(w: &mut Wire<'_>, path: &[&[u8]], mask: u32) -> Result<Option<[u32; 2]>> {
    let mut req = Request::default();
    req.at(path)?.op(OP_ACCESS);
    req.body.word(mask);
    let reply = w.send(&req)?;
    if reply.status != 0 {
        return Ok(None);
    }
    let mut x = reply.results();
    Reply::skip_path(&mut x, path.len())?;
    Reply::ok(&mut x, OP_ACCESS)?;
    Ok(Some([x.word()?, x.word()?]))
}

// RFC 8881 §18.1.3: "the access ... represents the access rights available to
// the user for the filehandle provided". Whether the caller may search or
// execute is looked up only for rights that need it: LOOKUP and EXECUTE, and
// the changes of a directory (a directory is changed only where it can be
// searched). A request for READ of anything, or for the changes of a file,
// asks the file system nothing about execute permission, so a failure of that
// question cannot reach the reply.
#[test]
fn access_asks_about_execute_only_for_the_rights_that_need_it() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), [])?;
    fs::create_dir(f.root.join("d"))?;
    let mut w = Wire::new(&f)?;
    let file: &[&[u8]] = &[V, b"f"];
    let dir: &[&[u8]] = &[V, b"d"];
    let _armed = arm_fault(&format!("access-exec={EIO_PLAN}"))?;
    for (path, mask) in [
        (file, READ),
        (file, MODIFY | EXTEND),
        (file, MODIFY | EXTEND | DELETE),
        (dir, READ),
    ] {
        assert_eq!(
            access(&mut w, path, mask)?.map(|a| a[1]),
            Some(
                mask & if path == file {
                    READ | MODIFY | EXTEND
                } else {
                    READ
                }
            ),
            "{path:?} {mask}"
        );
    }
    // The probe is real: the rights that need it fail with the injected error.
    for (path, mask) in [
        (file, EXECUTE),
        (dir, LOOKUP),
        (dir, MODIFY),
        (dir, EXTEND | DELETE),
    ] {
        assert_eq!(access(&mut w, path, mask)?, None, "{path:?} {mask}");
    }
    Ok(())
}

// RFC 8881 §18.1.3: MODIFY and DELETE are offered only where the file system
// would allow them; an append-only object allows neither. The server learns
// that from the object's attributes, and only for the two rights it can take
// away: a request for EXTEND alone never reads them, while a request for
// MODIFY and DELETE together always does.
#[test]
fn access_reads_the_append_only_attribute_for_exactly_modify_and_delete() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), [])?;
    fs::create_dir(f.root.join("d"))?;
    let mut w = Wire::new(&f)?;
    let file: &[&[u8]] = &[V, b"f"];
    let dir: &[&[u8]] = &[V, b"d"];
    let _armed = arm_fault(&format!("access-append={EIO_PLAN}"))?;
    assert_eq!(access(&mut w, file, EXTEND)?, Some([EXTEND, EXTEND]));
    assert_eq!(
        access(&mut w, dir, READ | EXTEND)?,
        Some([READ | EXTEND, READ | EXTEND])
    );
    // The read is real: it fails the rights that depend on it, closed.
    for (path, mask) in [(file, MODIFY), (dir, MODIFY | DELETE), (dir, DELETE)] {
        assert_eq!(access(&mut w, path, mask)?, None, "{path:?} {mask}");
    }
    Ok(())
}

// RFC 8881 §4.2.2 and §18.32: a recovery export's handles come from a key
// only the server holds, so no handle is predictable. The pseudo-root handle is
// derived from the key: two exports with different keys have different
// handles, and no handle is a constant.
#[test]
fn the_pseudo_root_handle_depends_on_the_export_key() -> Result<()> {
    fn pseudo(ext4: &Ext4) -> Result<Vec<u8>> {
        let f = Fixture {
            root: ext4.export(),
            export: crate::testing::export(ext4.attach()?)?,
            disk: None,
        };
        let mut w = Wire::new(&f)?;
        let mut req = Request::default();
        req.at(&[])?.op(OP_GETFH);
        let reply = w.send(&req)?;
        assert_eq!(reply.status, 0, "GETFH");
        let mut x = reply.results();
        Reply::skip_path(&mut x, 0)?;
        Reply::ok(&mut x, OP_GETFH)?;
        Ok(x.opaque(usize::MAX)?.to_vec())
    }
    let (a, b) = (Ext4::new()?, Ext4::new()?);
    let (first, second) = (pseudo(&a)?, pseudo(&b)?);
    assert_ne!(first, second, "two keys, one pseudo-root handle");
    for handle in [&first, &second] {
        assert!(handle.iter().any(|byte| *byte != 0), "all zero");
        assert!(handle.iter().any(|byte| *byte != 1), "all one");
    }
    Ok(())
}

// The recovery snapshot is read with a bound and without ever blocking. A
// file longer than a full snapshot is not a snapshot, even when its first
// bytes are a valid one: nothing after the signed end is ignored. A FIFO in
// its place is refused at once; opening it for reading would wait for a
// writer that never comes and the export would never start.
#[test]
fn the_snapshot_file_is_bounded_and_never_blocks_the_reader() -> Result<()> {
    const KEY: [u8; 32] = [3; 32];
    let scratch = Scratch::new()?;
    let (mut snapshot, ..) = Snapshot::load(&fs::File::open(&scratch.0)?, &KEY, &KEY)?;
    snapshot.stamp_with(1);
    let full: Records = (0..SNAPSHOT_LIMIT)
        .map(|i| {
            let mut record = [0; 32];
            record[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let entry = Entry {
                kind: SnapshotKind::Participant,
                who: record,
            };
            (record, entry)
        })
        .collect();
    snapshot.store(&full)?;
    assert_eq!(
        Snapshot::load(&fs::File::open(&scratch.0)?, &KEY, &KEY)?.1,
        full,
        "a full snapshot loads"
    );
    let file = scratch.0.join(".glidenfs-clients");
    let mut open = std::fs::OpenOptions::new().append(true).open(&file)?;
    std::io::Write::write_all(&mut open, b"x")?;
    assert!(
        Snapshot::load(&fs::File::open(&scratch.0)?, &KEY, &KEY).is_err(),
        "bytes after a full snapshot"
    );
    fs::remove_file(&file)?;
    let made = std::process::Command::new("mkfifo").arg(&file).status()?;
    assert!(made.success(), "mkfifo");
    let (done, result) = std::sync::mpsc::channel();
    let root = fs::File::open(&scratch.0)?;
    std::thread::spawn(move || {
        done.send(Snapshot::load(&root, &KEY, &KEY).is_err()).ok();
    });
    assert_eq!(
        result.recv_timeout(std::time::Duration::from_secs(20)),
        Ok(true),
        "the snapshot reader did not refuse a FIFO"
    );
    Ok(())
}

// The identity key is read without ever blocking: a FIFO planted at the key's
// name is refused as "not a private key file" at once. Opening it for reading
// would wait for a writer that never comes and the export would never start.
#[test]
fn a_fifo_in_place_of_the_key_is_refused_without_blocking() -> Result<()> {
    let ext4 = std::sync::Arc::new(Ext4::new()?);
    let key = ext4.export().with_file_name(".glidenfs-key");
    fs::remove_file(&key)?;
    let made = std::process::Command::new("mkfifo").arg(&key).status()?;
    assert!(made.success(), "mkfifo");
    let (done, result) = std::sync::mpsc::channel();
    let attaching = std::sync::Arc::clone(&ext4);
    std::thread::spawn(move || {
        done.send(attaching.attach().is_err()).ok();
    });
    assert_eq!(
        result.recv_timeout(std::time::Duration::from_secs(20)),
        Ok(true),
        "the export did not refuse a FIFO key"
    );
    Ok(())
}

#[cfg(feature = "krb5i")]
mod revocation {
    use super::*;
    use crate::server::revocation::Directory;

    // The cutoff directory is a directory, and its volume subdirectory is
    // one too: a regular file where `v000` belongs is refused, not accepted
    // as the persistent volume it is not.
    #[test]
    fn the_cutoff_directory_and_its_volume_are_directories() -> Result<()> {
        let scratch = Scratch::new()?;
        let plain = scratch.0.join("plain");
        private_file(&plain, b"x")?;
        assert!(
            Directory::open(&plain).is_err(),
            "a file is no cutoff directory"
        );
        let dir = Directory::open(&scratch.0)?;
        private_file(&scratch.0.join("v000"), b"x")?;
        assert!(dir.require_local_volume().is_err(), "a file is no volume");
        fs::remove_file(scratch.0.join("v000"))?;
        fs::create_dir(scratch.0.join("v000"))?;
        dir.require_local_volume()?;
        Ok(())
    }

    // The marker is written through a descriptor opened for writing, that no
    // child process inherits and that does not follow a link, and the cutoff
    // it stands for is then durable.
    #[test]
    fn the_cutoff_marker_is_created_write_only_and_not_inherited() -> Result<()> {
        let scratch = Scratch::new()?;
        let dir = Directory::open(&scratch.0)?;
        let seen = Held::default();
        let sink = Rc::clone(&seen);
        let _armed = seam::arm_site(move |site| {
            if let Site::Marker(fd) = site {
                inspect(fd, &sink);
            }
        });
        dir.persist()?;
        let (fd_flags, status_flags) = seen.take().ok_or(Errno::INVAL)?;
        assert!(fd_flags.contains(FdFlags::CLOEXEC), "{fd_flags:?}");
        assert!(
            status_flags.contains(OFlags::WRONLY | OFlags::NOFOLLOW),
            "{status_flags:?}"
        );
        assert!(dir.revoked()?);
        Ok(())
    }
}
