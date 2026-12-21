//! Tests written to kill mutants of `volume/namespace.rs` that the wire tests
//! missed. Each drives COMPOUNDs against a real export; the expectation of each
//! comes from the quoted text, not from the code under test.
use super::independent_b::{Request, Wire};
use super::volume::{Peer, Place};
use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const OP_CREATE: u32 = 6;
const OP_SETATTR: u32 = 34;
/// RFC 8881 §15.1: NFS4ERR_IO and NFS4ERR_DELAY.
const STATUS_IO: u32 = 5;
const STATUS_DELAY: u32 = 10008;
const V: &[u8] = b"v000";
/// RFC 8881 §5.6 Table 4: attribute numbers, as bits of the second bitmap word.
const TIME_ACCESS_SET: u32 = 1 << (48 - 32);
const TIME_MODIFY_SET: u32 = 1 << (54 - 32);
/// RFC 8881 §3.3.1 settime4: set_it is SET_TO_CLIENT_TIME4.
const SET_TO_CLIENT_TIME: u32 = 1;

/// A SETATTR of the current handle of `req`, with the anonymous stateid.
fn setattr(req: &mut Request, bitmap: [u32; 2], value: &[u8]) -> Result<()> {
    req.op(OP_SETATTR);
    req.body.words(&[0; 4]);
    req.body.words(&[2, bitmap[0], bitmap[1]]);
    req.body.opaque(value)
}

/// The attrlist of time_access_set and/or time_modify_set: a settime4 each.
fn client_times(atime: bool, mtime: bool) -> Output {
    let mut out = Output::default();
    for _ in 0..u32::from(atime) + u32::from(mtime) {
        out.word(SET_TO_CLIENT_TIME);
        out.quad(1_000_000_000);
        out.word(0);
    }
    out
}

fn barriers(f: &Fixture) -> (usize, usize) {
    f.export.volume.barriers_for_test()
}

// RFC 8881 §18.30.3: "The SETATTR operation changes one or more of the
// attributes of a file system object" and §18.30.4's reply names in attrsset
// what "was successfully set"; the server's own stable-storage contract
// (§18.32.4, the same one as COMMIT's) is that a change a client was told
// succeeded survives a crash. So every successful SETATTR, whichever
// attribute it changed (size, mode, access time, modify time, both times),
// ends in a durability barrier, and one that changed nothing needs none.
#[test]
fn every_attribute_a_setattr_changes_is_made_durable_before_the_reply() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"contents")?;
    let mut w = Wire::new(&f)?;
    type Build = dyn Fn(&mut Request) -> Result<()>;
    let cases: [(&str, &Build); 5] = [
        ("size", &|r| setattr(r, [1 << 4, 0], &1u64.to_be_bytes())),
        ("mode", &|r| {
            setattr(r, [0, 1 << 1], &0o640u32.to_be_bytes())
        }),
        ("time_access_set", &|r| {
            setattr(r, [0, TIME_ACCESS_SET], &client_times(true, false).0)
        }),
        ("time_modify_set", &|r| {
            setattr(r, [0, TIME_MODIFY_SET], &client_times(false, true).0)
        }),
        ("both times", &|r| {
            setattr(
                r,
                [0, TIME_ACCESS_SET | TIME_MODIFY_SET],
                &client_times(true, true).0,
            )
        }),
    ];
    for (what, build) in cases {
        let before = barriers(&f);
        let mut req = Request::default();
        req.at(&[V, b"f"])?;
        build(&mut req)?;
        assert_eq!(w.send(&req)?.status, 0, "SETATTR {what}");
        let after = barriers(&f);
        assert!(
            after.0 + after.1 > before.0 + before.1,
            "SETATTR {what} returned with no durability barrier"
        );
    }
    Ok(())
}

// The barrier of a SETATTR that restores access to a file the caller can no
// longer open ("an owner can restore permissions even after chmod 000") is a
// file-local fsync through the descriptor the new mode allows: read when the
// mode grants the owner read (RFC 8881 §6.2.4 MODE4_RUSR), write otherwise;
// §18.32.4's flush is of "the file", and a SETATTR must not pay a whole
// filesystem sync when the file itself can be synced. A FIFO is never opened
// (opening one for I/O blocks), so its barrier is the filesystem's.
#[test]
fn a_setattr_from_mode_000_syncs_the_file_and_a_fifo_syncs_the_filesystem() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("g"), b"contents")?;
    let status = std::process::Command::new("mkfifo")
        .arg(f.root.join("p"))
        .status()?;
    assert!(status.success(), "mkfifo");
    let mut w = Wire::new(&f)?;
    // (object, mode before, mode asked, expected delta (file, filesystem))
    let cases: [(&str, u32, u32, (usize, usize)); 3] = [
        ("g", 0o000, 0o200, (1, 0)),
        ("g", 0o000, 0o400, (1, 0)),
        ("p", 0o600, 0o640, (0, 1)),
    ];
    for (name, was, asked, delta) in cases {
        let path = f.root.join(name);
        fs::set_permissions(&path, fs::Permissions::from_mode(was))?;
        let before = barriers(&f);
        let mut req = Request::default();
        req.at(&[V, name.as_bytes()])?.setattr_mode(asked)?;
        assert_eq!(
            w.send(&req)?.status,
            0,
            "SETATTR mode {asked:o} on {name:?}"
        );
        let after = barriers(&f);
        assert_eq!(
            (after.0 - before.0, after.1 - before.1),
            delta,
            "barriers of SETATTR mode {asked:o} on {name:?} (was {was:o})"
        );
        assert_eq!(fs::symlink_metadata(&path)?.mode() & 0o7777, asked);
    }
    Ok(())
}

// RFC 8881 §18.4.3: CREATE makes "a new object"; it has no business with any
// other. If the new name is replaced on the host between the server's publish
// of the directory and its fix-up of that directory's mode (a local process
// racing the server), the fix-up must fail rather than change the mode of
// whatever now has the name: a regular file of mode 0644 in one case, and in
// the other a symbolic link to a directory of mode 0755 (which CREATE, asking
// for 0700, must not follow). Both objects keep their mode, and CREATE does not
// report success for the object it did not create.
#[test]
fn create_never_changes_the_mode_of_what_took_the_new_name() -> Result<()> {
    let f = Fixture::new()?;
    let mut w = Wire::new(&f)?;
    let target = f.root.join("target");
    fs::create_dir(&target)?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
    for kind in ["file", "link"] {
        let name = f.root.join(format!("d-{kind}"));
        let swap = name.clone();
        let swapped = std::rc::Rc::new(std::cell::RefCell::new(None));
        let record = std::rc::Rc::clone(&swapped);
        let _armed = crate::nfs::seam::arm_before_settle(move || {
            let result = (|| -> std::io::Result<()> {
                fs::remove_dir(&swap)?;
                if kind == "file" {
                    fs::write(&swap, b"not a directory")?;
                    fs::set_permissions(&swap, fs::Permissions::from_mode(0o644))
                } else {
                    std::os::unix::fs::symlink("target", &swap)
                }
            })();
            *record.borrow_mut() = Some(result);
        });
        let mut req = Request::default();
        req.at(&[V])?.op(OP_CREATE);
        req.body.word(2); // NF4DIR
        req.body.opaque(format!("d-{kind}").as_bytes())?;
        req.fattr(33, &0o700u32.to_be_bytes())?;
        assert_ne!(
            w.send(&req)?.status,
            0,
            "CREATE of a replaced name ({kind})"
        );
        assert!(
            matches!(*swapped.borrow(), Some(Ok(()))),
            "the name was replaced mid-CREATE ({kind})"
        );
        assert!(!fs::symlink_metadata(&name)?.is_dir(), "{kind}");
        if kind == "file" {
            assert_eq!(fs::metadata(&name)?.mode() & 0o7777, 0o644);
        }
        assert_eq!(fs::metadata(&target)?.mode() & 0o7777, 0o755, "{kind}");
    }
    Ok(())
}

// RFC 8881 §5.8.2.12-14 (space_avail, space_free, space_total): free space
// is what is unused (>= what an unprivileged user may take) and total is the
// capacity, so with a megabyte written the file system's free space is
// strictly below its total. space_free must not be reported as space_total.
#[test]
fn space_free_is_below_space_total_once_something_is_stored() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![1u8; 1 << 20])?;
    let mut p = f.caller(true)?;
    let mut get = Output::default();
    // attributes 42, 43, 44 are bits 10, 11, 12 of the second bitmap word
    get.words(&[9, 2, 0, 7 << 10]);
    let reply = f.on(&mut p, b"big", &get)?;
    assert_eq!(reply.status, 0);
    let mut x = Input(&reply.body);
    for _ in 0..x.word()? {
        x.word()?;
    }
    let mut values = Input(x.opaque(usize::MAX)?);
    let (avail, free, total) = (values.quad()?, values.quad()?, values.quad()?);
    assert!(avail <= free, "avail {avail} free {free}");
    assert!(free < total, "free {free} total {total}");
    Ok(())
}

// RFC 8881 §5.8.1.4 (change) and §18.23.3 (READDIR returns only the
// attributes asked for): an entry's change value is worked out (a second look
// at the handle table of an evicted object) only when change is among the
// attributes requested. A READDIR for size alone must not do that work; one
// that asks for change does, which shows the setup reaches that path.
#[test]
fn readdir_reads_an_evicted_entrys_change_only_when_asked_for_it() -> Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let f = Fixture::new()?;
    fs::write(f.root.join("first"), b"")?;
    fs::write(f.root.join("second"), b"")?;
    f.export.volume.set_handle_limit(1)?;
    let mut p = f.caller_sized(true, 8192, 69_632)?;
    f.handle_of(&mut p, b"first")?;
    f.handle_of(&mut p, b"second")?;
    let readdir = |bits: u32| {
        let mut a = Output::default();
        a.word(26);
        a.quad(0);
        a.quad(0);
        a.words(&[4096, 65_536, 1, bits]);
        a
    };
    let root = |f: &Fixture, p: &mut Peer, bits: u32| -> Result<bool> {
        let fired = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&fired);
        let _armed = crate::nfs::seam::arm_after_entry_stat(move |_| {
            seen.store(true, Ordering::Release);
        });
        let reply = f.at(p, Place::Root, &readdir(bits))?;
        assert_eq!(reply.status, 0);
        Ok(fired.load(Ordering::Acquire))
    };
    assert!(!root(&f, &mut p, 1 << 4)?, "size only: no change read");
    assert!(root(&f, &mut p, 1 << 3)?, "change asked for: change read");
    Ok(())
}

// RFC 8881 §5.8.1.9 (fsid): the pseudo-fs and the export are different file
// systems, so their fsid differs (the major is 0 for the pseudo-root, nonzero
// for the export); §6.2.4 and §5.8.2.26 (mode): the value is the permission
// bits alone, 0644 for a regular file, with no file-type bits.
#[test]
fn fsid_tells_the_pseudo_root_from_the_export_and_mode_has_no_type_bits() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("m"), b"")?;
    fs::set_permissions(f.root.join("m"), fs::Permissions::from_mode(0o644))?;
    let mut p = f.caller(true)?;
    let attr = |p: &mut Peer, place: Place<'_>, bits: [u32; 2]| -> Result<Vec<u8>> {
        let mut get = Output::default();
        get.words(&[9, 2, bits[0], bits[1]]);
        let reply = f.at(p, place, &get)?;
        assert_eq!(reply.status, 0);
        let mut x = Input(&reply.body);
        for _ in 0..x.word()? {
            x.word()?;
        }
        Ok(x.opaque(usize::MAX)?.to_vec())
    };
    let fsid = |p: &mut Peer, place| attr(p, place, [1 << 8, 0]);
    let (pseudo, export) = (fsid(&mut p, Place::Pseudo)?, fsid(&mut p, Place::Root)?);
    assert_eq!(Input(&pseudo).quad()?, 0, "pseudo-root major");
    assert_ne!(Input(&export).quad()?, 0, "export major");
    let mode = attr(&mut p, Place::Child(b"m"), [0, 1 << 1])?;
    assert_eq!(Input(&mode).word()?, 0o644);
    Ok(())
}

// RFC 8881 §2.10.6.4: a reply is refused only when it "exceeds" the session's
// ca_maxresponsesize, so a READDIR whose reply is exactly as large as the
// limit is carried whole and one a byte over is refused with
// NFS4ERR_REP_TOO_BIG (§15.1.1.5). §18.23.3: "maxcount ... the maximum size
// of the READDIR4resok structure", so a result of exactly maxcount is carried
// and a first entry that needs one byte more is NFS4ERR_TOOSMALL. The sizes
// are read off the wire from a session and a maxcount with room to spare.
#[test]
fn a_readdir_reply_exactly_the_limit_is_carried_and_one_byte_over_is_refused() -> Result<()> {
    const READDIR: u32 = 26;
    const ATTR_TYPE: u32 = 1 << 1;
    const REP_TOO_BIG: u32 = 10_066;
    const TOOSMALL: u32 = 10_005;
    let f = Fixture::new()?;
    // A long name keeps the reply above the smallest response limit a session may have.
    fs::write(f.root.join("n".repeat(200)), b"")?;
    // (COMPOUND status, whole reply, READDIR4resok, whether an entry is listed)
    let listed = |limit: usize, maxcount: usize| -> Result<(u32, usize, usize, bool)> {
        let mut p = f.caller_sized(true, 8192, u32::try_from(limit).unwrap_or(u32::MAX))?;
        let mut a = Output::default();
        a.word(READDIR);
        a.quad(0);
        a.quad(0);
        let maxcount = u32::try_from(maxcount).unwrap_or(u32::MAX);
        a.words(&[4096, maxcount, 1, ATTR_TYPE]);
        let reply = f.at(&mut p, Place::Root, &a)?;
        let mut x = Input(&reply.body);
        let entry = reply.status == 0 && x.quad().is_ok() && x.word()? == 1;
        Ok((reply.status, reply.bytes, reply.body.len(), entry))
    };
    let (status, whole, resok, entry) = listed(8192, 65_536)?;
    assert_eq!((status, entry), (0, true), "room to spare");
    let exact = listed(whole, resok)?;
    assert_eq!(
        (exact.0, exact.1, exact.2, exact.3),
        (0, whole, resok, true),
        "exactly the response limit and maxcount"
    );
    assert_eq!(
        listed(whole - 1, resok)?.0,
        REP_TOO_BIG,
        "one byte over the response limit"
    );
    assert_eq!(
        listed(8192, resok - 1)?.0,
        TOOSMALL,
        "one byte over maxcount"
    );
    Ok(())
}

// Audit F8. RFC 8881 §15.1.1.4 makes NFS4ERR_IO a "hard error", so the server
// is where its cause has to be found: a storage errno no rule expects (EIO),
// and a shortage answered NFS4ERR_DELAY (EMFILE), are reported with the
// operation (GETATTR, 9) and the errno; an ordinary refusal (ENOENT) is the
// client's business and is not. A repeat is counted, not logged again (the
// third is silent). The fault is in the statvfs behind space_avail (§5.8.2.12).
#[test]
fn an_unexpected_storage_error_is_reported_on_the_server() -> Result<()> {
    let f = Fixture::new()?;
    let mut w = Wire::new(&f)?;
    let mut req = Request::default();
    req.at(&[V])?.getattr(42)?;
    let cases = [
        (2, 2, None),
        (5, STATUS_IO, Some("storage_errors=1: operation 9")),
        (5, STATUS_IO, Some("storage_errors=2: operation 9")),
        (5, STATUS_IO, None),
        (24, STATUS_DELAY, Some("resource_errors=1: operation 9")),
    ];
    for (errno, status, said) in cases {
        let before = crate::server::reported();
        let _armed = crate::volume::fault::arm(&format!("statvfs=errno:{errno}"))?;
        assert_eq!(w.send(&req)?.status, status, "errno {errno}");
        let counted: Vec<String> = crate::server::reports_since(before)
            .into_iter()
            .filter(|line| line.contains("_errors="))
            .collect();
        match said {
            None => assert!(counted.is_empty(), "errno {errno}: {counted:?}"),
            Some(said) => assert!(
                matches!(&counted[..], [line] if line.starts_with(said)
                    && line.ends_with(&format!("errno {errno}"))),
                "errno {errno}: {counted:?}"
            ),
        }
    }
    Ok(())
}

// Audit F6. RFC 8881 §15.1.1.3, of NFS4ERR_DELAY: "The client should wait and
// then try the request with a new slot and sequence value." A client told to
// try a CREATE again must be able to, so an error reply means no object was
// made: otherwise the retry gets §18.4.3's "If an object of the same name
// already exists in the directory, the server will return the error
// NFS4ERR_EXIST". The fault is a descriptor shortage (EMFILE) after the
// object was made.
#[test]
fn a_create_that_fails_after_making_the_object_leaves_nothing() -> Result<()> {
    let f = Fixture::new()?;
    let mut w = Wire::new(&f)?;
    // (name, createtype4 of §3.2: NF4DIR, NF4LNK with its text, NF4FIFO)
    for (name, kind) in [("dir", 2), ("link", 5), ("fifo", 7)] {
        let mut req = Request::default();
        req.at(&[V])?.op(OP_CREATE).body.word(kind);
        if kind == 5 {
            req.body.opaque(b"elsewhere")?;
        }
        req.body.opaque(name.as_bytes())?;
        req.body.words(&[0, 0]);
        let status = {
            let _armed = crate::volume::fault::arm("created=errno:24")?;
            w.send(&req)?.status
        };
        let path = f.root.join(name);
        assert_ne!(status, 0, "{name}: the injected failure did not show");
        assert!(
            fs::symlink_metadata(&path).is_err(),
            "{name} was left behind by a failed CREATE"
        );
        assert_eq!(w.send(&req)?.status, 0, "retry of {name}");
        fs::symlink_metadata(&path)?;
    }
    Ok(())
}
