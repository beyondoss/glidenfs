//! Tests written to kill mutants that an earlier sweep wrongly called
//! equivalent. Each one forces, with a test-only seam (`crate::seam`), the
//! interleaving the mutant changes. Expectations come from the quoted text,
//! not from the code under test.
use super::independent_b::{Request, Wire};
use super::principals::who;
use super::volume::{ANONYMOUS, Place, open_fh, read};
use super::*;
use crate::status::STALE_CLIENT;
use std::{io, os::unix::fs::MetadataExt, process::Command};
use std::{
    sync::{Arc, Condvar, Mutex, mpsc},
    thread,
    time::Duration,
};

/// RFC 8881 §15.1: NFS4_OK.
const OK: u32 = 0;
const OP_CREATE: u32 = 6;
const OP_RENAME: u32 = 29;
const OP_SETATTR: u32 = 34;
const OP_SAVEFH: u32 = 32;
const V: &[u8] = b"v000";
/// RFC 8881 §5.6 Table 4 and §6.2.5: the attributes below.
const ATTR_OWNER_GROUP: u32 = 37;
const ATTR_TIME_MODIFY_SET: u32 = 54;
const ATTR_MODE_SET_MASKED: u32 = 74;
/// RFC 8881 §3.2: createtype4 NF4DIR.
const NF4DIR: u32 = 2;
/// RFC 8881 §15.1: statuses these tests expect.
const STATUS_PERM: u32 = 1;
const STATUS_INVAL: u32 = 22;
const STATUS_ATTRNOTSUPP: u32 = 10032;
/// Generous bound for something that must finish at once.
const SETTLED: Duration = Duration::from_secs(10);
/// Long enough for a request that is not blocked to finish, short enough to
/// keep the failing run quick.
const NOT_BLOCKED: Duration = Duration::from_secs(2);

// §8.4.3: the recovery book is written when a client's right to reclaim
// changes, and no other request waits on it: an ordinary OPEN held in the
// middle of its work keeps nothing another client's confirmation needs, so a
// new client's CREATE_SESSION (RFC 8881 §18.36) finishes while it is held.
#[test]
fn an_ordinary_request_without_a_courtesy_client_does_not_hold_the_recovery_book() -> Result<()> {
    let mut volume = Fixture::new()?;
    let scratch = volume.root.clone();
    volume.export_mut()?.recover_from(&scratch)?;
    let f = Arc::new(volume);
    fs::write(f.root.join("a"), b"a")?;
    fs::write(f.root.join("b"), b"b")?;
    let mut first = f.caller(true)?;
    // The first state a client publishes promotes its record; its next
    // request is the ordinary one.
    f.at(&mut first, Place::Child(b"a"), &open_fh(1, 0, b"o1")?)?;
    let (done, outcome) = mpsc::channel();
    let server = Arc::clone(&f);
    let _armed = crate::seam::arm_after_open_grant(move || {
        let (finished, wait) = mpsc::channel();
        thread::spawn(move || {
            // A new client's CREATE_SESSION confirms it in the book.
            let _ = finished.send(server.caller(false).map(|_| 0));
        });
        let _ = done.send(wait.recv_timeout(NOT_BLOCKED));
    });
    let reply = f.at(&mut first, Place::Child(b"b"), &open_fh(1, 0, b"o2")?)?;
    assert_eq!(reply.status, 0, "ordinary OPEN");
    let waited = outcome.recv_timeout(SETTLED).map_err(|_| BAD_XDR)?;
    let finished = waited.ok();
    assert!(
        finished.is_some(),
        "CREATE_SESSION waited on the book held by an ordinary OPEN"
    );
    assert_eq!(finished.transpose()?, Some(0), "CREATE_SESSION");
    Ok(())
}

// No RFC sentence orders a server's locks; the oracle is that every RENAME is
// answered (RFC 8881 §18.26.3 gives it a reply of its own), here for two
// clients at once renaming in opposite directions between the same two
// directories. Each RENAME takes both directories' locks, so they must be
// taken in one order whatever the direction (never call order). The seam holds
// each rename after its first lock until the other rename has its first lock
// too, or 500 ms pass: a fixed order times out (the second rename cannot get
// that lock) and both finish, a call-order rename leaves each holding one lock
// and neither is ever answered.
#[test]
fn renames_in_opposite_directions_both_finish() -> Result<()> {
    let f = Arc::new(Fixture::new()?);
    fs::create_dir_all(f.root.join("d1"))?;
    fs::create_dir_all(f.root.join("d2"))?;
    fs::write(f.root.join("d1/x"), b"x")?;
    fs::write(f.root.join("d2/y"), b"y")?;
    let rendezvous = Arc::new((Mutex::new(0usize), Condvar::new()));
    let (done, finished) = mpsc::channel();
    for (from, to, old, new) in [("d1", "d2", "x", "x2"), ("d2", "d1", "y", "y2")] {
        let (f, rendezvous, done) = (Arc::clone(&f), Arc::clone(&rendezvous), done.clone());
        thread::spawn(move || {
            let run = || -> Result<u32> {
                let mut w = Wire::new(&f)?;
                let mut req = Request::default();
                req.at(&[V, from.as_bytes()])?.op(OP_SAVEFH);
                req.at(&[V, to.as_bytes()])?.op(OP_RENAME);
                req.body.opaque(old.as_bytes())?;
                req.body.opaque(new.as_bytes())?;
                let _armed = crate::seam::arm_during_rename(move || {
                    let (held, changed) = &*rendezvous;
                    let Ok(mut held) = held.lock() else { return };
                    *held += 1;
                    changed.notify_all();
                    let _ =
                        changed.wait_timeout_while(held, Duration::from_millis(500), |n| *n < 2);
                });
                Ok(w.send(&req)?.status)
            };
            let _ = done.send(run());
        });
    }
    for _ in 0..2 {
        let status = finished.recv_timeout(SETTLED);
        assert!(status.is_ok(), "opposite renames deadlocked");
        assert_eq!(
            status.map_err(|_| BAD_XDR)?.map_err(|_| BAD_XDR)?,
            0,
            "RENAME"
        );
    }
    assert!(f.root.join("d2/x2").exists() && f.root.join("d1/y2").exists());
    Ok(())
}

// RFC 8881 §6.2.4: "A server MUST NOT return bits other than those defined
// above in a GETATTR or READDIR operation, and it MUST return NFS4ERR_INVAL
// if bits other than those defined above are set in a SETATTR, CREATE, OPEN,
// VERIFY, or NVERIFY operation." The defined bits are the twelve of 0xfff,
// and mode_set_masked (§6.2.5) is a pair of mode4 values, so an undefined bit
// in either the value or the mask is INVAL, even when both words carry the
// same bit. A pair of defined bits is well formed: the server does not
// advertise the attribute (§5.8.2.46 lets it), so ATTRNOTSUPP.
#[test]
fn mode_set_masked_with_undefined_bits_in_either_word_is_inval() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"x")?;
    let mut w = Wire::new(&f)?;
    for ((value, mask), want) in [
        ((0x1000u32, 0x1000u32), STATUS_INVAL),
        ((0x1000, 0), STATUS_INVAL),
        ((0, 0x1000), STATUS_INVAL),
        ((0x8000_0000, 0x8000_0000), STATUS_INVAL),
        ((0o644, 0o644), STATUS_ATTRNOTSUPP),
        ((0xfff, 0xfff), STATUS_ATTRNOTSUPP),
    ] {
        let mut req = Request::default();
        req.at(&[V, b"f"])?.op(OP_SETATTR);
        req.body.words(&[0; 4]);
        req.fattr(
            ATTR_MODE_SET_MASKED,
            &[value.to_be_bytes(), mask.to_be_bytes()].concat(),
        )?;
        assert_eq!(
            w.send(&req)?.status,
            want,
            "value {value:#x} mask {mask:#x}"
        );
    }
    Ok(())
}

/// CREATE of a directory `name` whose owner_group is the string `group`.
fn create_in_group(w: &mut Wire<'_>, name: &[u8], group: u32) -> Result<u32> {
    let mut req = Request::default();
    req.at(&[V])?.op(OP_CREATE).body.word(NF4DIR);
    req.body.opaque(name)?;
    let mut value = Output::default();
    value.opaque(group.to_string().as_bytes())?;
    req.fattr(ATTR_OWNER_GROUP, &value.0)?;
    Ok(w.send(&req)?.status)
}

// RFC 8881 §5.8.2.34 owner_group: the group of the object; a server that
// cannot give a created object the requested group refuses (§15.1.6.1
// NFS4ERR_PERM). The host decides the group of a new directory entry: the
// effective group of the caller, or the parent's group when the parent has the
// setgid bit. The caller is a member of a second group that owns the export
// root. Without the setgid bit the new directory is the caller's own group, so
// asking for the parent's group is PERM and asking for one's own succeeds; with
// the bit set it is the other way round, and the directory really has that group.
#[test]
fn create_group_follows_the_setgid_bit_of_a_parent_in_another_group() -> io::Result<()> {
    const MEMBER_OF: u32 = 4242;
    crate::volume::unprivileged::run_in_groups(
        "nfs::tests::mutants::create_group_follows_the_setgid_bit_of_a_parent_in_another_group",
        &[MEMBER_OF],
        || {
            let body = || -> Result<()> {
                use std::os::unix::fs::{PermissionsExt, chown};
                let f = Fixture::new()?;
                let own = rustix::process::getegid().as_raw();
                assert_ne!(own, MEMBER_OF);
                chown(&f.root, None, Some(MEMBER_OF))?;
                let mut w = Wire::new(&f)?;
                for (mode, parent_group, name) in
                    [(0o775, own, &b"plain"[..]), (0o2775, MEMBER_OF, b"setgid")]
                {
                    fs::set_permissions(&f.root, fs::Permissions::from_mode(mode))?;
                    let other = if parent_group == own { MEMBER_OF } else { own };
                    // The owner may give a group it is in, whichever the
                    // parent would pass on, and no other.
                    let given = create_in_group(&mut w, &[name, b"-other"].concat(), other)?;
                    assert_eq!(given, 0, "{mode:o}: group {other} of the caller");
                    let refused = create_in_group(&mut w, &[name, b"-no"].concat(), 4243)?;
                    assert_eq!(refused, STATUS_PERM, "{mode:o}: a group it is not in");
                    let made = [name, b"-yes"].concat();
                    assert_eq!(create_in_group(&mut w, &made, parent_group)?, 0, "{mode:o}");
                    let name = std::str::from_utf8(&made).map_err(|_| BAD_XDR)?;
                    assert_eq!(
                        fs::metadata(f.root.join(name))?.gid(),
                        parent_group,
                        "{mode:o}"
                    );
                }
                Ok(())
            };
            body().map_err(|e| io::Error::other(format!("{e:?}")))
        },
    )
}

/// A character or block special file at `path`, owned by the caller (the
/// device numbers of /dev/null; a node is never opened), made with `sudo`.
fn mknod(path: &std::path::Path, kind: &str) -> io::Result<()> {
    let owner = format!(
        "{}:{}",
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw()
    );
    for (program, args) in [
        (
            "mknod",
            vec![path.as_os_str(), kind.as_ref(), "1".as_ref(), "3".as_ref()],
        ),
        ("chown", vec![owner.as_ref(), path.as_os_str()]),
    ] {
        let status = Command::new("sudo")
            .args(["-n", program])
            .args(args)
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!("sudo {program} {path:?}")));
        }
    }
    Ok(())
}

// RFC 8881 §18.30.3: "The SETATTR operation changes one or more of the
// attributes of a file system object." time_modify_set (§5.8.2.34, Table 5)
// is writable on any object, and mode (§6.2.4) likewise: the RFC names no
// object type for which the times or the mode cannot be set, so a character or
// block special file takes both, and GETATTR (here: the host's own stat)
// shows the values.
#[test]
fn setattr_times_and_mode_on_a_device_node_are_applied() -> Result<()> {
    const SET_TO_CLIENT_TIME: u32 = 1;
    const WHEN: i64 = 1_000_000_000;
    let f = Fixture::new()?;
    let mut w = Wire::new(&f)?;
    for (name, kind) in [("chr", "c"), ("blk", "b")] {
        mknod(&f.root.join(name), kind)?;
        let mut req = Request::default();
        req.at(&[V, name.as_bytes()])?.op(OP_SETATTR);
        req.body.words(&[0; 4]);
        let mut time = Output::default();
        time.word(SET_TO_CLIENT_TIME);
        time.quad(WHEN as u64);
        time.word(0);
        req.fattr(ATTR_TIME_MODIFY_SET, &time.0)?;
        assert_eq!(w.send(&req)?.status, 0, "SETATTR time_modify_set on {name}");
        assert_eq!(
            fs::symlink_metadata(f.root.join(name))?.mtime(),
            WHEN,
            "{name}"
        );
        let mut req = Request::default();
        req.at(&[V, name.as_bytes()])?.setattr_mode(0o640)?;
        assert_eq!(w.send(&req)?.status, 0, "SETATTR mode on {name}");
        let mode = fs::symlink_metadata(f.root.join(name))?.mode();
        assert_eq!(mode & 0o7777, 0o640, "{name}");
    }
    Ok(())
}

// RFC 8881 §18.35.4 case 3: "the server MUST NOT allow a different principal
// to replace a client ID that has state"; without state it replaces it, and
// the old client ID, its sessions and its recovery-book entry go with it
// ("the server MUST [then] remove the old client ID and all state"). It
// must not take anything from any other client: a second client with a
// session, an open stateid and an entry in the recovery book is untouched
// when another principal replaces the stateless record of a third.
#[test]
fn replacing_a_stateless_record_takes_nothing_from_another_client() -> Result<()> {
    let mut f = Fixture::new()?;
    let scratch = f.root.clone();
    f.export_mut()?.recover_from(&scratch)?;
    fs::write(f.root.join("a"), b"a")?;
    let (mut alice, mut bob) = (who("alice"), who("bob"));
    let (stateless, session) = f.confirmed_as(&mut alice, b"owner")?;
    assert_eq!(f.destroy_session_as(&mut alice, session)?, 0);
    let (mut other, client) = f.caller_client(true, 8192, 256)?;
    assert_eq!(
        f.at(&mut other, Place::Child(b"a"), &open_fh(1, 0, b"o1")?)?
            .status,
        0
    );
    assert!(f.export.has_state(client), "the open is state");

    let (status, fresh) = f.exchange_as(&mut bob, b"owner", 2, 0)?;
    assert_eq!(status, 0, "replaced at once");
    assert_ne!(fresh, stateless);
    assert_eq!(f.create_as(&mut alice, stateless, 2)?.0, STALE_CLIENT.0);

    assert_eq!(
        f.at(&mut other, Place::Child(b"a"), &read(ANONYMOUS, 0, 1))?
            .status,
        0,
        "its session"
    );
    assert!(f.export.has_state(client), "its open");
    let mut again = Output::default();
    again.words(&[58, 0]);
    assert_eq!(
        f.at(&mut other, Place::Nothing, &again)?.status,
        crate::status::COMPLETE_ALREADY.0,
        "its recovery entry"
    );
    Ok(())
}

// RFC 8881 §8.2.3: the current stateid (seqid 1, other zero) "is whatever
// value is the last stateid returned by an operation within the COMPOUND ...
// The stateid passed to the operation in place of the special value has its
// seqid value set to zero, except when the current stateid is used by the
// operation CLOSE or OPEN_DOWNGRADE", and a seqid of zero is not checked
// against the open's (§8.2.2: "If the seqid field is not zero and it is less
// than the current sequence value ... NFS4ERR_OLD_STATEID"). Between the OPEN
// and the READ of one COMPOUND, a second session of the same client opens the
// file again (the seam): the open's seqid is now 2, and the READ with the
// current stateid must still be served, not refused as OLD_STATEID.
#[test]
fn a_read_with_the_current_stateid_does_not_check_the_seqid_the_open_returned() -> Result<()> {
    let f = Arc::new(Fixture::new()?);
    fs::write(f.root.join("a"), b"a")?;
    let (mut first, client) = f.caller_client(true, 8192, 256)?;
    let mut second = f.another_session(client)?;
    let open = open_fh(1, 0, b"o1")?;
    let again = Arc::clone(&f);
    let seam_open = open_fh(1, 0, b"o1")?;
    let _armed = crate::seam::arm(4, move || {
        let reopened = again.at(&mut second, Place::Child(b"a"), &seam_open);
        assert_eq!(reopened.map(|r| r.status).ok(), Some(0), "the second OPEN");
    });
    // SEQUENCE, PUTROOTFH, LOOKUP v000, LOOKUP a, OPEN, [seam], READ (1, 0).
    let current = [1, 0, 0, 0];
    let reply = f.at_all(
        &mut first,
        Place::Child(b"a"),
        &[&open, &read(current, 0, 1)],
    )?;
    assert_eq!(reply.status, 0, "READ with the current stateid");
    Ok(())
}

// The lock policy of `lock`: a mutex a holder panicked in is never used
// again (SERVERFAULT, RFC 8881 §15.1.1.4) and the fault is reported, once
// per refusal, so a failed-closed export does not fail silently. A
// poisoned lock cannot be made over the wire: a handler panic is not
// reachable by any request.
#[test]
fn a_poisoned_lock_is_refused_and_reported_each_time() {
    let poisoned = Arc::new(Mutex::new(0));
    let holder = Arc::clone(&poisoned);
    let _ = std::thread::spawn(move || {
        let _guard = holder.lock();
        std::panic::resume_unwind(Box::new("poison"));
    })
    .join();
    let before = crate::report::reported();
    assert_eq!(crate::sync::lock(&poisoned).err(), Some(SERVERFAULT));
    assert_eq!(crate::report::reported(), before + 1);
    assert!(crate::sync::lock_io(&poisoned).is_err());
    assert_eq!(crate::report::reported(), before + 2);
}

// RFC 8881 §18.35.4: "unconfirmed record ... SHOULD be removed", so a full
// pending table must drop something to admit a new owner. What it drops is the
// server's policy (principal.rs `pending_victim`): the oldest record of the
// principal holding the most, so a principal that holds one record is never
// the one shed while another holds 824. 200 principals hold one record each,
// one principal holds 824 (the table's 1,024); a newcomer's EXCHANGE_ID
// makes room. Every one-record principal's client ID must still create its
// session, and the flooder's oldest must be the one gone. A count that grows
// by `*= 1` makes every principal look equal, and the first principal listed
// is shed instead.
#[test]
fn a_full_pending_table_sheds_the_principal_that_holds_the_most() -> Result<()> {
    let f = Fixture::new()?;
    f.export.core.freeze_for_test();
    let mut small = Vec::new();
    for n in 0..200u32 {
        let mut by = who(&format!("small{n}"));
        let (status, client) = f.exchange_as(&mut by, format!("small-{n}").as_bytes(), 1, 0)?;
        assert_eq!(status, OK);
        small.push((by, client));
    }
    // State orders records by the second they were last heard from.
    f.export.core.step_clock_for_test(1);
    let mut flooder = who("flooder");
    let oldest = f.exchange_as(&mut flooder, b"flood-0", 1, 0)?.1;
    // State keeps whole seconds: within one, "oldest" is a tie.
    f.export.core.step_clock_for_test(1);
    for n in 1..824u32 {
        assert_eq!(
            f.exchange_as(&mut flooder, format!("flood-{n}").as_bytes(), 1, 0)?
                .0,
            OK
        );
    }
    let mut newcomer = who("newcomer");
    assert_eq!(f.exchange_as(&mut newcomer, b"late", 1, 0)?.0, OK);
    assert_eq!(
        f.create_as(&mut flooder, oldest, 1)?.0,
        STALE_CLIENT.0,
        "the flooder's oldest record was kept"
    );
    for (n, (by, client)) in small.iter_mut().enumerate() {
        assert_eq!(
            f.create_as(by, *client, 1)?.0,
            OK,
            "principal small{n} lost its only record while another held 824"
        );
    }
    Ok(())
}

// RFC 8881 §16.2 defines the result of an operation as a member of the union
// `nfs_resop4`, discriminated by its own operation number: "case OP_VERIFY:
// VERIFY4res opverify;" (and OP_NVERIFY likewise). So the result of VERIFY
// (37) is tagged 37 and the result of NVERIFY (17) is tagged 17, whatever
// their statuses: both ops share one argument decoder, which must remember
// which of the two it decoded.
#[test]
fn verify_and_nverify_answer_under_their_own_operation_number() -> Result<()> {
    const OP_NVERIFY: u32 = 17;
    const OP_VERIFY: u32 = 37;
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"payload")?;
    let mut w = Wire::new(&f)?;
    for opcode in [OP_VERIFY, OP_NVERIFY] {
        let mut req = Request::default();
        req.at(&[V, b"f"])?.op(opcode);
        // attribute 4 (size), compared with 8 zero bytes: the statuses of the
        // two operations differ from each other; only their tags are asked.
        req.fattr(4, &[0; 8])?;
        let reply = w.send(&req)?;
        let mut x = reply.results();
        assert_eq!(x.word()?, 24, "PUTROOTFH result");
        assert_eq!(x.word()?, 0);
        assert_eq!(x.word()?, 15, "LOOKUP result");
        assert_eq!(x.word()?, 0);
        assert_eq!(x.word()?, 15, "LOOKUP result");
        assert_eq!(x.word()?, 0);
        assert_eq!(x.word()?, opcode, "the result of operation {opcode}");
    }
    Ok(())
}
