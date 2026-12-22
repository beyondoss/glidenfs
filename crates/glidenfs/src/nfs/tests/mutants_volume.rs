//! Tests written to kill mutants of the volume that the wire tests missed.
//! Each drives COMPOUNDs against a real export, with the test-only knobs of
//! `volume/cache.rs` where a table has to be small to be seen. Expectations
//! come from the quoted text, not from the code under test.
use super::volume::{
    ANONYMOUS, Peer, Place, change_of, getattr_change, open_fh, open_named, write,
};
use super::*;
use crate::status::{
    ACCESS, DELAY, EXIST, FBIG, GRACE, INVAL, IO, ISDIR, NAMETOOLONG, NO_SPACE, NOENT, NOTDIR,
    PERM, ROFS, SERVERFAULT, STALE, SYMLINK, XDEV,
};
use crate::volume::{LockedRoot, arm_fault};
use rustix::io::Errno;
use std::path::Path;

const OP_GETFH: u32 = 10;
const OP_LOOKUP: u32 = 15;
const OP_READDIR: u32 = 26;
const OP_REMOVE: u32 = 28;
/// RFC 8881 §5.8.1.4: change is attribute 3.
const ATTR_CHANGE: u32 = 1 << 3;
/// RFC 8881 §18.32.1: FILE_SYNC4.
const FILE_SYNC: u32 = 2;

fn named(code: u32, name: &[u8]) -> Result<Output> {
    let mut a = Output::default();
    a.word(code);
    a.opaque(name)?;
    Ok(a)
}

// RFC 8881 §15.1 (nfsstat4 numbers): each errno from the filesystem maps to
// the one status the RFC names for it; running out of descriptors or memory
// asks the client to retry (NFS4ERR_DELAY) and anything else is NFS4ERR_IO.
// The statuses are written as the RFC numbers them. A table, because most
// arms (MLINK, LOOP, NXIO, DQUOT) fire only on races or on filesystems the
// harness cannot make, so no COMPOUND reaches them.
#[test]
fn an_errno_maps_to_the_status_the_rfc_numbers_for_it() {
    const NXIO: u32 = 6;
    const MLINK: u32 = 31;
    const NOTEMPTY: u32 = 66;
    const DQUOT: u32 = 69;
    let table: [(Errno, u32); 23] = [
        (Errno::PERM, PERM.0),
        (Errno::NOENT, NOENT.0),
        (Errno::NXIO, NXIO),
        (Errno::ACCESS, ACCESS.0),
        (Errno::EXIST, EXIST.0),
        (Errno::XDEV, XDEV.0),
        (Errno::NOTDIR, NOTDIR.0),
        (Errno::ISDIR, ISDIR.0),
        (Errno::INVAL, INVAL.0),
        (Errno::FBIG, FBIG.0),
        (Errno::NOSPC, NO_SPACE.0),
        (Errno::ROFS, ROFS.0),
        (Errno::MLINK, MLINK),
        (Errno::NAMETOOLONG, NAMETOOLONG.0),
        (Errno::NOTEMPTY, NOTEMPTY),
        (Errno::DQUOT, DQUOT),
        (Errno::STALE, STALE.0),
        (Errno::LOOP, SYMLINK.0),
        (Errno::MFILE, DELAY.0),
        (Errno::NFILE, DELAY.0),
        (Errno::NOMEM, DELAY.0),
        (Errno::IO, IO.0),
        (Errno::BUSY, IO.0),
    ];
    for (errno, status) in table {
        assert_eq!(Status::from(errno).0, status, "{errno:?}");
    }
}

// RFC 8881 §4.2.2: nothing outside the export is reachable, and a symbolic
// link is outside by name. An export root is a directory the server opens
// itself, not through a link: a regular file and a symbolic link to a
// directory are refused, the directory itself is served.
#[test]
fn an_export_root_is_a_directory_opened_without_following_a_link() -> Result<()> {
    let base =
        std::env::temp_dir().join(format!("glidenfs-root-{:x}", u64::from_be_bytes(random()?)));
    fs::create_dir_all(base.join("real"))?;
    fs::write(base.join("file"), b"")?;
    std::os::unix::fs::symlink(base.join("real"), base.join("link"))?;
    let served = LockedRoot::open(&base.join("real")).is_ok();
    let file = LockedRoot::open(&base.join("file")).is_err();
    let link = LockedRoot::open(&base.join("link")).is_err();
    fs::remove_dir_all(&base)?;
    assert!(served, "a directory");
    assert!(file, "a regular file");
    assert!(link, "a symbolic link");
    Ok(())
}

// RFC 8881 §4.2.1: a handle names its object for as long as the object
// exists, so the server must be able to name an object by handle after it
// has forgotten it. An export on a filesystem that cannot (procfs has no file
// handles) is refused when the server starts, not on the first cold PUTFH.
#[test]
fn an_export_on_a_filesystem_without_file_handles_is_refused() {
    assert!(Volume::new(Path::new("/proc")).is_err());
}

/// How many descriptors this process holds on the file `path`, and how many of them
/// are not close-on-exec (open(2) O_CLOEXEC: a program started meanwhile
/// would inherit them).
fn descriptors_on(path: &Path) -> Result<(usize, usize)> {
    const O_CLOEXEC: u64 = 0o2_000_000;
    use std::os::unix::fs::MetadataExt;
    let target = fs::metadata(path)?;
    let (mut held, mut inheritable) = (0, 0);
    for entry in fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        // Not by name: a file created through an unnamed temporary one is
        // still named for that.
        let Ok(on) = fs::metadata(entry.path()) else {
            continue;
        };
        if (on.dev(), on.ino()) != (target.dev(), target.ino()) {
            continue;
        }
        let info = entry.file_name();
        let Ok(info) = fs::read_to_string(Path::new("/proc/self/fdinfo").join(info)) else {
            continue;
        };
        let flags = info
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|octal| u64::from_str_radix(octal.trim(), 8).ok())
            .ok_or(INVAL)?;
        held += 1;
        inheritable += usize::from(flags & O_CLOEXEC == 0);
    }
    Ok((held, inheritable))
}

// open(2) O_CLOEXEC: the descriptors the server holds for an export and for a
// file a client created are close-on-exec from their first instant, or any
// program the server starts meanwhile inherits them.
#[test]
fn descriptors_for_the_export_and_a_created_file_are_close_on_exec() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    let created = open_named(3, 0, b"owner", &[1, 0, 0, 0, 0], b"made")?;
    let reply = f.on(&mut p, b"", &created)?;
    assert_eq!(reply.status, 0, "OPEN4_CREATE");
    for (what, path) in [
        ("the export", f.root.clone()),
        ("the created file", f.root.join("made")),
    ] {
        let (held, inheritable) = descriptors_on(&path)?;
        assert!(held > 0, "{what}: no descriptor found");
        assert_eq!(inheritable, 0, "{what}: not close-on-exec");
    }
    Ok(())
}

/// The outcome of GETATTR through `fh` after the file behind it was removed
/// from the disk by someone else: a handle whose object is still resident
/// names the open object, one that was evicted can only be found again by
/// name, and the name is gone (RFC 8881 §4.2.2: STALE).
fn evicted_after_removal(f: &Fixture, p: &mut Peer, fh: &[u8], name: &str) -> Result<bool> {
    fs::remove_file(f.root.join(name))?;
    let got = f.at(p, Place::Handle(fh), &getattr_change())?.status;
    assert!(
        got == 0 || got == STALE.0,
        "GETATTR through the handle: {got}"
    );
    Ok(got == STALE.0)
}

// RFC 8881 §4.2.2: a handle of an object that is gone, or that a different
// object has replaced under the same name, is NFS4ERR_STALE; it never names
// the replacement. Both are found when the evicted handle is resolved cold,
// by name.
#[test]
fn a_cold_handle_of_a_removed_or_replaced_object_is_stale() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("first"), b"")?;
    fs::write(f.root.join("second"), b"")?;
    f.export.volume.set_handle_limit(1)?;
    let mut p = f.caller(true)?;
    let first = f.handle_of(&mut p, b"first")?;
    f.handle_of(&mut p, b"second")?;
    fs::remove_file(f.root.join("first"))?;
    let removed = f.at(&mut p, Place::Handle(&first), &getattr_change())?;
    assert_eq!(removed.status, STALE.0, "removed");
    fs::write(f.root.join("first"), b"another object")?;
    let replaced = f.at(&mut p, Place::Handle(&first), &getattr_change())?;
    assert_eq!(replaced.status, STALE.0, "replaced");
    Ok(())
}

// RFC 8881 §4.2.2: a handle outlives the name it was found by while any
// other name of the object remains: a second name found by LOOKUP, in the
// same directory as the first, is remembered, so removing the first name
// leaves the evicted handle usable.
#[test]
fn a_second_name_in_the_same_directory_keeps_a_cold_handle_usable() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("first"), b"")?;
    fs::hard_link(f.root.join("first"), f.root.join("other"))?;
    fs::write(f.root.join("second"), b"")?;
    f.export.volume.set_handle_limit(1)?;
    let mut p = f.caller(true)?;
    let object = f.handle_of(&mut p, b"first")?;
    f.handle_of(&mut p, b"other")?;
    let removed = f.at(&mut p, Place::Root, &named(OP_REMOVE, b"first")?)?;
    assert_eq!(removed.status, 0, "REMOVE of one name");
    f.handle_of(&mut p, b"second")?;
    let found = f.at(&mut p, Place::Handle(&object), &getattr_change())?;
    assert_eq!(found.status, 0, "the object by its other name");
    Ok(())
}

/// READDIR of the export root asking for `change` alone: each entry's name
/// with the change attribute reported for it.
fn change_of_each_entry(f: &Fixture, p: &mut Peer) -> Result<Vec<(Vec<u8>, u64)>> {
    let mut readdir = Output::default();
    readdir.word(OP_READDIR);
    readdir.quad(0);
    readdir.quad(0);
    readdir.words(&[1 << 16, 1 << 16, 1, ATTR_CHANGE]);
    let reply = f.at(p, Place::Root, &readdir)?;
    assert_eq!(reply.status, 0, "READDIR");
    let mut x = Input(&reply.body);
    x.quad()?; // cookieverf
    let mut found = Vec::new();
    while x.word()? == 1 {
        x.quad()?; // cookie
        let name = x.opaque(usize::MAX)?.to_vec();
        let words = x.word()?;
        for _ in 0..words {
            x.word()?;
        }
        found.push((name, Input(x.opaque(8)?).quad()?));
    }
    Ok(found)
}

// RFC 8881 §5.8.1.4: the change attribute of an object is not lower after a
// change. An evicted object's change is the one it had, a modified one's
// included, whether it is read cold (GETATTR by handle, READDIR entry) or as
// the object comes back.
#[test]
fn an_evicted_objects_change_is_the_one_it_had() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("first"), b"")?;
    fs::write(f.root.join("second"), b"")?;
    f.export.volume.set_handle_limit(1)?;
    let mut p = f.caller_sized(true, 8192, 69_632)?;
    let object = f.handle_of(&mut p, b"first")?;
    let seeded = change_of(&f.expect(&mut p, b"first", &getattr_change(), 0, "GETATTR")?)?;
    let wrote = f.expect(
        &mut p,
        b"first",
        &write(ANONYMOUS, 0, FILE_SYNC, b"x")?,
        0,
        "WRITE",
    )?;
    assert_eq!(wrote.words().first(), Some(&1), "bytes written");
    let had = change_of(&f.expect(&mut p, b"first", &getattr_change(), 0, "GETATTR")?)?;
    assert_ne!(had, seeded, "modified");
    f.handle_of(&mut p, b"second")?;
    let listed = change_of_each_entry(&f, &mut p)?;
    let entry = listed.iter().find(|(name, _)| name == b"first");
    assert_eq!(entry.map(|(_, change)| *change), Some(had), "READDIR, cold");
    let cold = f.at(&mut p, Place::Handle(&object), &getattr_change())?;
    assert_eq!(change_of(&cold)?, had, "GETATTR by handle, back");
    Ok(())
}

// Every name the catalog of routes takes is given back when the object is
// forgotten: a change that took effect but whose catalog update failed drops
// the object, with all of its names. A catalog with room for three names
// holds the three names of one object, refuses a fourth name, and after the
// object is dropped holds three others. Only a removal frees a name, so the
// refusal is not DELAY (RFC 8881 §15.1.1.3: "wait and then try the request")
// but SERVERFAULT (§15.1.1.6: an error that maps to no specific value).
#[test]
fn forgetting_an_object_returns_every_name_it_held() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("one"), b"")?;
    fs::hard_link(f.root.join("one"), f.root.join("two"))?;
    fs::hard_link(f.root.join("one"), f.root.join("three"))?;
    for name in ["x", "y", "z", "w"] {
        fs::write(f.root.join(name), b"")?;
    }
    f.export.volume.set_name_budget(3)?;
    let mut p = f.caller(true)?;
    for name in ["one", "two", "three"] {
        f.handle_of(&mut p, name.as_bytes())?;
    }
    let mut getfh = Output::default();
    getfh.word(OP_GETFH);
    assert_eq!(
        f.at(&mut p, Place::Child(b"x"), &getfh)?.status,
        SERVERFAULT.0,
        "full"
    );
    {
        let _armed = arm_fault("unlinked=errno:5")?;
        let removed = f.at(&mut p, Place::Root, &named(OP_REMOVE, b"one")?)?;
        assert_eq!(removed.status, 0, "REMOVE took effect");
    }
    for name in ["x", "y", "z"] {
        let got = f.at(&mut p, Place::Child(name.as_bytes()), &getfh)?.status;
        assert_eq!(got, 0, "LOOKUP {name} after the names came back");
    }
    assert_eq!(
        f.at(&mut p, Place::Child(b"w"), &getfh)?.status,
        SERVERFAULT.0,
        "no more than the three that came back"
    );
    Ok(())
}

// Created objects reserve a place in the resident table before they appear:
// those places count against its limit, so a table with a limit of two and one
// place reserved holds one resident object, and the next evicts it.
#[test]
fn reserved_places_count_against_the_resident_limit() -> Result<()> {
    let f = Fixture::new()?;
    for name in ["first", "second", "third", "fourth"] {
        fs::write(f.root.join(name), b"")?;
    }
    f.export.volume.set_handle_limit(2)?;
    let mut p = f.caller(true)?;
    let held = f.export.volume.hold_a_place()?;
    let first = f.handle_of(&mut p, b"first")?;
    f.handle_of(&mut p, b"second")?;
    assert!(
        evicted_after_removal(&f, &mut p, &first, "first")?,
        "a place held leaves room for one"
    );
    drop(held);
    // Without it the table holds two.
    let third = f.handle_of(&mut p, b"third")?;
    f.handle_of(&mut p, b"fourth")?;
    assert!(
        !evicted_after_removal(&f, &mut p, &third, "third")?,
        "no place held leaves room for two"
    );
    Ok(())
}

// A table of two holds two objects and evicts the oldest for a third.
#[test]
fn the_resident_table_holds_exactly_its_limit() -> Result<()> {
    let f = Fixture::new()?;
    for name in ["a", "b", "c"] {
        fs::write(f.root.join(name), b"")?;
    }
    f.export.volume.set_handle_limit(2)?;
    let mut p = f.caller(true)?;
    let a = f.handle_of(&mut p, b"a")?;
    let b = f.handle_of(&mut p, b"b")?;
    f.handle_of(&mut p, b"c")?;
    assert!(
        evicted_after_removal(&f, &mut p, &a, "a")?,
        "the oldest is evicted"
    );
    assert!(
        !evicted_after_removal(&f, &mut p, &b, "b")?,
        "the next stays"
    );
    Ok(())
}

// open(2) O_DIRECTORY, O_CLOEXEC: the descriptor the server opens on a
// directory to synchronise or scan it is a directory and close-on-exec from
// its first instant.
#[test]
fn a_directory_descriptor_is_a_directory_and_close_on_exec() -> Result<()> {
    let f = Fixture::new()?;
    assert_eq!(f.export.volume.root_directory_descriptor()?, (true, true));
    Ok(())
}

const OP_LINK: u32 = 11;
const OP_PUTROOTFH: u32 = 24;
const OP_SAVEFH: u32 = 32;

/// LINK the file named `from` as `to`, both in the export root.
fn link_in_root(f: &Fixture, p: &mut Peer, from: &[u8], to: &[u8]) -> Result<u32> {
    let (mut save, mut root) = (Output::default(), Output::default());
    save.word(OP_SAVEFH);
    root.word(OP_PUTROOTFH);
    let export = named(OP_LOOKUP, b"v000")?;
    let link = named(OP_LINK, to)?;
    Ok(
        f.at_all(p, Place::Child(from), &[&save, &root, &export, &link])?
            .status,
    )
}

// RFC 8881 §4.2.2: a handle names the object, not one of its names, so it
// outlives the name it was found by while another name remains. A name made
// by LINK is such a name: with the handle evicted and the first name removed,
// the object is found again by the new one.
#[test]
fn a_name_made_by_link_finds_the_object_when_the_first_is_gone() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("first"), b"")?;
    fs::write(f.root.join("second"), b"")?;
    f.export.volume.set_handle_limit(1)?;
    let mut p = f.caller(true)?;
    let object = f.handle_of(&mut p, b"first")?;
    assert_eq!(link_in_root(&f, &mut p, b"first", b"alias")?, 0, "LINK");
    f.handle_of(&mut p, b"second")?;
    let removed = f.at(&mut p, Place::Root, &named(OP_REMOVE, b"first")?)?;
    assert_eq!(removed.status, 0, "REMOVE of the first name");
    f.handle_of(&mut p, b"second")?;
    let found = f.at(&mut p, Place::Handle(&object), &getattr_change())?;
    assert_eq!(found.status, 0, "the object by the name LINK made");
    Ok(())
}

// Removing one of an object's names gives its place in the catalog of routes
// back (the catalog holds a bounded number of names, SERVERFAULT when full,
// RFC 8881 §15.1.1.6): a catalog with room for two names holds the object's two,
// and after one is removed holds one more; the object keeps the name that
// remains (§4.2.2), so its evicted handle still finds it.
#[test]
fn removing_one_of_two_names_gives_its_place_back() -> Result<()> {
    let f = Fixture::new()?;
    for name in ["first", "other", "another"] {
        fs::write(f.root.join(name), b"")?;
    }
    f.export.volume.set_name_budget(2)?;
    f.export.volume.set_handle_limit(1)?;
    let mut p = f.caller(true)?;
    let object = f.handle_of(&mut p, b"first")?;
    assert_eq!(link_in_root(&f, &mut p, b"first", b"alias")?, 0, "LINK");
    let mut getfh = Output::default();
    getfh.word(OP_GETFH);
    assert_eq!(
        f.at(&mut p, Place::Child(b"other"), &getfh)?.status,
        SERVERFAULT.0,
        "full"
    );
    let removed = f.at(&mut p, Place::Root, &named(OP_REMOVE, b"alias")?)?;
    assert_eq!(removed.status, 0, "REMOVE");
    assert_eq!(
        f.at(&mut p, Place::Child(b"other"), &getfh)?.status,
        0,
        "one place"
    );
    let found = f.at(&mut p, Place::Handle(&object), &getattr_change())?;
    assert_eq!(found.status, 0, "the object keeps the name that remains");
    assert_eq!(
        f.at(&mut p, Place::Child(b"another"), &getfh)?.status,
        SERVERFAULT.0,
        "only one"
    );
    Ok(())
}

// RFC 8881 §5.8.1.4: the change attribute reported for an object is the one
// it has when the reply is built. If the object changes while its attributes
// are being read (here a writer that came and went raises the change of the
// evicted object between the stat and the second look at the table), the
// read starts over; it does not report the change from before. The READDIR
// entry agrees with the GETATTR that follows it.
#[test]
fn a_cold_change_that_moves_while_it_is_read_is_read_again() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("first"), b"")?;
    fs::write(f.root.join("second"), b"")?;
    f.export.volume.set_handle_limit(1)?;
    let mut p = f.caller_sized(true, 8192, 69_632)?;
    let object = f.handle_of(&mut p, b"first")?;
    f.expect(
        &mut p,
        b"first",
        &write(ANONYMOUS, 0, FILE_SYNC, b"x")?,
        0,
        "WRITE",
    )?;
    f.handle_of(&mut p, b"second")?;
    let _armed = crate::nfs::seam::arm_after_entry_stat(|volume| volume.raise_cold_changes(1000));
    let listed = change_of_each_entry(&f, &mut p)?;
    let entry = listed.iter().find(|(name, _)| name == b"first");
    let cold = f.at(&mut p, Place::Handle(&object), &getattr_change())?;
    assert_eq!(
        entry.map(|(_, change)| *change),
        Some(change_of(&cold)?),
        "READDIR"
    );
    Ok(())
}

// RFC 8881 §8.4.2.1: a client that has sent RECLAIM_COMPLETE may open as
// usual during the grace period, and a client with none gets NFS4ERR_GRACE.
// Releasing another client's state (its lease ended) takes nothing from the
// first one: it stays complete, and the one that never was stays incomplete.
#[test]
fn releasing_one_clients_state_leaves_every_other_clients_reclaim_complete() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("item"), b"")?;
    let mut done = f.caller(true)?;
    let mut waiting = f.caller(false)?;
    let (_gone, gone_client) = f.caller_client(true, 8192, 256)?;
    f.export
        .volume
        .release_clients(|client| client == gone_client)?;
    let status = |peer: &mut Peer| -> Result<u32> {
        Ok(f.at(peer, Place::Child(b"item"), &open_fh(1, 0, b"o")?)?
            .status)
    };
    assert_eq!(status(&mut done)?, 0, "complete before and after");
    assert_eq!(status(&mut waiting)?, GRACE.0, "never complete");
    Ok(())
}

// RFC 8881 §15.2 and §18.12.2 (LOOKUP4res is `switch (status) { case NFS4_OK:
// void; default: void; }`): a failed LOOKUP answers its status and nothing
// else; §18.30.2 (SETATTR4res is `{ nfsstat4 status; bitmap4 attrsset; }`):
// a failed SETATTR still carries the attrsset bitmap, empty when nothing was
// set. So the results are exactly (opcode, status) and (opcode, status, 0).
#[test]
fn a_failed_operation_answers_its_status_and_only_what_its_result_type_carries() -> Result<()> {
    const OP_SETATTR: u32 = 34;
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    let lookup = f.at(&mut p, Place::Root, &named(OP_LOOKUP, b"absent")?)?;
    let words = |bytes: &[u8]| -> Vec<u32> {
        bytes
            .chunks_exact(4)
            .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes))
            .collect()
    };
    assert_eq!(words(&lookup.results), [OP_LOOKUP, NOENT.0], "LOOKUP");
    // The size of a directory cannot be set; nothing is applied.
    let mut setattr = Output::default();
    setattr.words(&[OP_SETATTR, 0, 0, 0, 0, 1, 1 << 4]);
    setattr.opaque(&0u64.to_be_bytes())?;
    let reply = f.at(&mut p, Place::Root, &setattr)?;
    assert_ne!(reply.status, 0, "SETATTR of a directory's size");
    assert_eq!(
        words(&reply.results),
        [OP_SETATTR, reply.status, 0],
        "SETATTR"
    );
    Ok(())
}

// Fail loud (CLAUDE.md): a refused operation is reported, a served one is
// not. The diagnostic count of this thread (`report::reported`) does not move
// across COMPOUNDs that succeed and moves when an operation fails.
#[test]
fn only_a_failed_compound_reports_a_diagnostic() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("there"), b"")?;
    let mut p = f.caller(true)?;
    let before = crate::report::reported();
    f.expect(&mut p, b"there", &getfh(), 0, "GETFH")?;
    assert_eq!(crate::report::reported(), before, "a served COMPOUND");
    f.at(&mut p, Place::Root, &named(OP_LOOKUP, b"absent")?)?;
    assert!(crate::report::reported() > before, "a failed COMPOUND");
    Ok(())
}

fn getfh() -> Output {
    let mut a = Output::default();
    a.word(OP_GETFH);
    a
}
