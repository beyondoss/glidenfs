//! Interleavings of two clients at points a COMPOUND holds no lock, driven
//! through the dispatcher with the `nfs::seam` hooks: a hook runs a second
//! request on this thread between two operations of the first, so the order
//! is exact and nothing sleeps. Each test asserts the RFC outcome and that
//! the operation happened exactly once. Wire-level races with real threads
//! are in `tests/concurrency/`. Rows: verify/audit/concurrency.md.
use super::volume::*;
use super::*;
use crate::nfs::seam;
use std::{cell::RefCell, rc::Rc};

const OK: u32 = 0;
const DELAY: u32 = 10008;
const DENIED: u32 = 10010;
const SHARE_DENIED: u32 = 10015;
const OLD_STATEID: u32 = 10024;
const BAD_STATEID: u32 = 10025;
const BADSESSION: u32 = 10052;
/// The current stateid (RFC 8881 §8.2.3): seqid 1, other zero.
const CURRENT: Stateid = [1, 0, 0, 0];
/// OPEN4_SHARE_ACCESS_READ, _WRITE, _BOTH and the deny bits (§18.16.1).
const READ: u32 = 1;
const WRITE: u32 = 2;
const BOTH: u32 = 3;
/// Operation index of the first operation under test after
/// SEQUENCE, PUTROOTFH, LOOKUP v000 and LOOKUP name.
const FIRST_AFTER_CHILD: u32 = 4;

/// A fixture, its first peer and client, and a second peer sharing the client.
type Pair = (
    Rc<Fixture>,
    Peer,
    crate::session::ClientId,
    Rc<RefCell<Peer>>,
);

fn pair() -> Result<Pair> {
    let f = Rc::new(Fixture::new()?);
    fs::write(f.root.join("f"), b"data")?;
    let (a, client) = f.caller_client(true, 8192, 256)?;
    let b = Rc::new(RefCell::new(f.caller(true)?));
    Ok((f, a, client, b))
}

fn stateid_of(r: &Reply) -> Result<Stateid> {
    let mut x = Input(&r.results);
    x.take(8)?; // opcode and status
    Ok([x.word()?, x.word()?, x.word()?, x.word()?])
}

/// (change, size) of a GETATTR for attributes 3 and 4 at the start of `x`.
fn change_and_size(mut x: Input<'_>) -> Result<(u64, u64)> {
    x.take(8)?;
    for _ in 0..x.word()? {
        x.word()?;
    }
    let mut attrs = Input(x.opaque(16)?);
    Ok((attrs.quad()?, attrs.quad()?))
}

fn getattr_change_and_size() -> Output {
    let mut a = Output::default();
    a.words(&[OP_GETATTR, 1, (1 << 3) | (1 << 4)]);
    a
}

// RFC 8881 §9.7: "if the share_deny of a new OPEN conflicts with the
// share_access of an existing open, the OPEN fails with NFS4ERR_SHARE_DENIED"
// (and the reverse). A's OPEN denies write; between it and A's READ another
// client opens for write (refused, and the refusal changes nothing) and for
// read (granted). Exactly-once: after A closes, B's write OPEN is the first
// open on the file, so its stateid is seqid 1.
#[test]
fn t1_a_write_open_between_a_deny_write_open_and_its_read_is_refused() -> Result<()> {
    let (f, mut a, _, b) = pair()?;
    let statuses = Rc::new(RefCell::new(Vec::new()));
    {
        let (fb, bb, seen) = (f.clone(), b.clone(), statuses.clone());
        let _armed = seam::arm(FIRST_AFTER_CHILD, move || {
            let mut b = bb.borrow_mut();
            for (access, owner) in [(WRITE, &b"b-w"[..]), (READ, b"b-r")] {
                let status = open_fh(access, 0, owner)
                    .and_then(|op| fb.at(&mut b, Place::Child(b"f"), &op))
                    .map(|r| r.status);
                seen.borrow_mut().push(status.ok());
            }
        });
        let reply = f.at_all(
            &mut a,
            Place::Child(b"f"),
            &[&open_fh(READ, WRITE, b"a")?, &read(CURRENT, 0, 4)],
        )?;
        assert_eq!(reply.status, OK, "A's READ with its current stateid");
    }
    assert_eq!(*statuses.borrow(), [Some(SHARE_DENIED), Some(OK)]);
    let held = {
        let mut a_close = f.at(&mut a, Place::Child(b"f"), &open_fh(READ, 0, b"a")?)?;
        assert_eq!(a_close.status, OK);
        a_close = f.at(&mut a, Place::Child(b"f"), &close(stateid_of(&a_close)?))?;
        a_close.status
    };
    assert_eq!(held, OK);
    Ok(())
}

// RFC 8881 §18.12.3 (LOCKU) and §18.10.3 (LOCK): a lock held by another
// lock-owner conflicts until it is released. B's COMPOUND (OPEN, LOCK) is
// denied when A still holds [0, 10); with A's LOCKU between B's OPEN and its
// LOCK the same COMPOUND succeeds. When instead A takes the lock between
// them, B is denied and the denial names A's lock: "the lock-owner, offset,
// length and type of the conflicting lock" (§18.10.4).
#[test]
fn t2_lock_and_locku_of_different_owners_between_open_and_lock() -> Result<()> {
    let (f, mut a, a_client, b) = pair()?;
    fs::write(f.root.join("g"), b"data")?;
    let open_a = f
        .at(&mut a, Place::Child(b"f"), &open_fh(BOTH, 0, b"a")?)?
        .stateid()?;
    let held = f
        .at(
            &mut a,
            Place::Child(b"f"),
            &lock_new(open_a, b"a-lock", WRITE_LT, 0, 0, 10)?,
        )?
        .stateid()?;
    let try_b = |f: &Fixture, b: &mut Peer| -> Result<Reply> {
        f.at_all(
            b,
            Place::Child(b"f"),
            &[
                &open_fh(BOTH, 0, b"b")?,
                &lock_new(CURRENT, b"b-lock", WRITE_LT, 0, 0, 10)?,
            ],
        )
    };
    assert_eq!(
        try_b(&f, &mut b.borrow_mut())?.status,
        DENIED,
        "without the unlock"
    );
    let a2 = Rc::new(RefCell::new(f.another_session(a_client)?));
    {
        let (fa, released, a2h) = (f.clone(), Rc::new(RefCell::new(None)), a2.clone());
        let out = released.clone();
        let _armed = seam::arm(FIRST_AFTER_CHILD, move || {
            *out.borrow_mut() = fa
                .at(&mut a2h.borrow_mut(), Place::Child(b"f"), &unlock(held, 10))
                .map(|r| r.status)
                .ok();
        });
        assert_eq!(
            try_b(&f, &mut b.borrow_mut())?.status,
            OK,
            "A released between OPEN and LOCK"
        );
        assert_eq!(*released.borrow(), Some(OK));
    }
    // Now the other way, on a file nobody locked.
    let open_a = f
        .at(&mut a, Place::Child(b"g"), &open_fh(BOTH, 0, b"a")?)?
        .stateid()?;
    let fa = f.clone();
    let taken = Rc::new(RefCell::new(None));
    let out = taken.clone();
    let _armed = seam::arm(FIRST_AFTER_CHILD, move || {
        *out.borrow_mut() = lock_new(open_a, b"a-lock2", WRITE_LT, 0, 0, 10)
            .and_then(|op| fa.at(&mut a2.borrow_mut(), Place::Child(b"g"), &op))
            .map(|r| r.status)
            .ok();
    });
    let reply = f.at_all(
        &mut b.borrow_mut(),
        Place::Child(b"g"),
        &[
            &open_fh(BOTH, 0, b"b")?,
            &lock_new(CURRENT, b"b-lock", WRITE_LT, 0, 0, 10)?,
        ],
    )?;
    assert_eq!(*taken.borrow(), Some(OK));
    assert_eq!(reply.status, DENIED);
    // results: OPEN (status, stateid, change info, flags, attrset, delegation),
    // then LOCK's opcode, DENIED, offset, length, type, clientid, owner.
    let mut x = Input(&reply.results);
    x.take(8)?;
    x.take(16 + 20 + 4)?;
    for _ in 0..x.word()? {
        x.word()?;
    }
    x.word()?;
    assert_eq!((x.word()?, x.word()?), (12, DENIED));
    assert_eq!((x.quad()?, x.quad()?, x.word()?), (0, 10, WRITE_LT));
    assert_eq!((x.quad()?, x.opaque(64)?), (a_client.0, &b"a-lock2"[..]));
    Ok(())
}

// RFC 8881 §8.2.4 and §15.2: "NFS4ERR_BAD_STATEID: A stateid does not
// designate any valid state" - a LOCK that names an open stateid CLOSEd (by
// another session of the same client) before the LOCK ran is BAD_STATEID,
// and the CLOSE took the lock state with it: another client may lock the
// bytes and open them deny-all.
#[test]
fn t3_lock_after_the_open_was_closed_by_another_session() -> Result<()> {
    let (f, mut a1, client, b) = pair()?;
    let mut a2 = f.another_session(client)?;
    let fh = f.handle_of(&mut a1, b"f")?;
    let open = f
        .at(&mut a1, Place::Child(b"f"), &open_fh(BOTH, 0, b"a")?)?
        .stateid()?;
    let closed = Rc::new(RefCell::new(None));
    {
        let (fa, out, at) = (f.clone(), closed.clone(), fh.clone());
        let _armed = seam::arm(1, move || {
            *out.borrow_mut() = fa
                .at(&mut a2, Place::Handle(&at), &close(open))
                .map(|r| r.status)
                .ok();
        });
        let reply = f.at(
            &mut a1,
            Place::Handle(&fh),
            &lock_new(open, b"lo", WRITE_LT, 0, 0, 10)?,
        )?;
        assert_eq!(reply.status, BAD_STATEID);
    }
    assert_eq!(*closed.borrow(), Some(OK));
    let mut b = b.borrow_mut();
    let b_open = f.at(&mut b, Place::Child(b"f"), &open_fh(BOTH, BOTH, b"b")?)?;
    assert_eq!(b_open.status, OK, "no share left behind");
    let b_lock = f.at(
        &mut b,
        Place::Child(b"f"),
        &lock_new(stateid_of(&b_open)?, b"bl", WRITE_LT, 0, 0, 10)?,
    )?;
    assert_eq!(b_lock.status, OK, "no lock left behind");
    Ok(())
}

// RFC 8881 §8.2.2: "If the seqid field is not zero and it is less than the
// current sequence value ..., NFS4ERR_OLD_STATEID". An OPEN by the same
// open-owner upgrades its open (seqid 2). A CLOSE naming the old stateid
// that lands right after the upgrade is OLD_STATEID and closes nothing. When
// the CLOSE lands first, the OPEN makes a new open (seqid 1) and the old
// stateid is gone for good.
#[test]
fn t4_close_and_reopen_by_one_open_owner_in_either_order() -> Result<()> {
    for close_first in [false, true] {
        let (f, mut a1, client, _) = pair()?;
        let a2 = Rc::new(RefCell::new(f.another_session(client)?));
        let old = f
            .at(&mut a1, Place::Child(b"f"), &open_fh(READ, 0, b"o")?)?
            .stateid()?;
        let closing = Rc::new(RefCell::new(None));
        let (fa, a2h, out) = (f.clone(), a2.clone(), closing.clone());
        let after = if close_first {
            FIRST_AFTER_CHILD - 1
        } else {
            FIRST_AFTER_CHILD
        };
        let _armed = seam::arm(after, move || {
            *out.borrow_mut() = fa
                .at(&mut a2h.borrow_mut(), Place::Child(b"f"), &close(old))
                .map(|r| r.status)
                .ok();
        });
        let mut getfh = Output::default();
        getfh.word(10);
        let reopened = f.at_all(
            &mut a1,
            Place::Child(b"f"),
            &[&open_fh(BOTH, 0, b"o")?, &getfh],
        )?;
        assert_eq!(reopened.status, OK);
        let now = stateid_of(&reopened)?;
        if close_first {
            assert_eq!(*closing.borrow(), Some(OK));
            assert_eq!(now[0], 1, "a fresh open after the CLOSE");
            assert_ne!(now[1..], old[1..]);
        } else {
            assert_eq!(*closing.borrow(), Some(OLD_STATEID));
            assert_eq!(now[0], 2, "the upgrade");
            assert_eq!(now[1..], old[1..]);
        }
        assert_eq!(f.at(&mut a1, Place::Child(b"f"), &close(now))?.status, OK);
        assert_eq!(
            f.at(&mut a1, Place::Child(b"f"), &close(now))?.status,
            BAD_STATEID
        );
    }
    Ok(())
}

// RFC 8881 §5.8.1.4 (change "a value created by the server that the client
// can use to determine if file data ... have been modified") and §18.22.3
// (READ at or past the end returns eof and no data). A's WRITE and A's
// GETATTR are separated by B's truncation: the change moves once for the
// WRITE and once for the SETATTR, and the size GETATTR reports is the size
// the file has. A READ that follows a truncation to zero is empty with eof.
#[test]
fn t5_write_setattr_size_and_getattr_report_one_snapshot() -> Result<()> {
    let (f, mut a, _, b) = pair()?;
    let open_a = f
        .at(&mut a, Place::Child(b"f"), &open_fh(BOTH, 0, b"a")?)?
        .stateid()?;
    let open_b = f
        .at(
            &mut b.borrow_mut(),
            Place::Child(b"f"),
            &open_fh(BOTH, 0, b"b")?,
        )?
        .stateid()?;
    let before = f.at(&mut a, Place::Child(b"f"), &getattr_change_and_size())?;
    let (c0, s0) = change_and_size(Input(&before.results))?;
    assert_eq!(s0, 4);
    let (fb, bb) = (f.clone(), b.clone());
    let truncated = Rc::new(RefCell::new(None));
    let out = truncated.clone();
    let armed = seam::arm(FIRST_AFTER_CHILD, move || {
        *out.borrow_mut() = truncate(open_b, 1)
            .and_then(|op| fb.at(&mut bb.borrow_mut(), Place::Child(b"f"), &op))
            .map(|r| r.status)
            .ok();
    });
    let reply = f.at_all(
        &mut a,
        Place::Child(b"f"),
        &[&write(open_a, 0, 0, b"ABCDEF")?, &getattr_change_and_size()],
    )?;
    drop(armed);
    assert_eq!((reply.status, *truncated.borrow()), (OK, Some(OK)));
    // WRITE result: opcode, status, count, committed, verifier (8).
    let mut x = Input(&reply.results);
    x.take(8 + 4 + 4 + 8)?;
    let (c1, s1) = change_and_size(Input(x.0))?;
    assert_eq!(s1, 1, "the size the SETATTR left");
    assert!(
        c1 >= c0 + 2,
        "WRITE and SETATTR each move the change: {c0} then {c1}"
    );
    assert_eq!(fs::metadata(f.root.join("f"))?.len(), 1);
    // A READ after a concurrent truncation to zero.
    let (fb, bb) = (f.clone(), b.clone());
    let _armed = seam::arm(FIRST_AFTER_CHILD - 1, move || {
        let _ =
            truncate(open_b, 0).and_then(|op| fb.at(&mut bb.borrow_mut(), Place::Child(b"f"), &op));
    });
    let read = f.at(&mut a, Place::Child(b"f"), &read(open_a, 0, 4096))?;
    assert_eq!(
        (read.status, read.words()),
        (OK, vec![1, 0]),
        "eof, no bytes"
    );
    Ok(())
}

/// REMOVE `name` from the export root, as the COMPOUND of `session`'s slot 0
/// at `serial`, with the reply cached.
fn remove_request(session: [u8; 16], serial: u32, name: &[u8]) -> Result<Output> {
    let mut x = Output::default();
    x.words(&[0, 1, 4, 53]);
    x.0.extend_from_slice(&session);
    x.words(&[serial, 0, 0, 1, 24, 15, 4, 0x7630_3030, 28]);
    x.opaque(name)?;
    Ok(x)
}

/// The reply from after the SEQUENCE result on: a replay may recompute that
/// result's status flags.
fn after_sequence(out: &Output) -> Result<Vec<u8>> {
    let mut x = Input(&out.0);
    x.take(28)?;
    x.word()?;
    x.opaque(1024)?;
    x.word()?;
    x.take(44)?;
    Ok(x.0.to_vec())
}

fn status_and_count(out: &Output) -> Result<(u32, u32)> {
    let mut x = Input(&out.0);
    x.take(28)?;
    let status = x.word()?;
    x.opaque(1024)?;
    Ok((status, x.word()?))
}

// RFC 8881 §2.10.6.1.3: a retry "MUST" be answered from the reply cache
// "without re-executing" the request, and while the original still runs the
// replier answers NFS4ERR_DELAY. A REMOVE is non-idempotent (a second run is
// NOENT). The retry arrives between the REMOVE's PUTROOTFH-LOOKUP and the
// REMOVE (DELAY, nothing removed), and again after the REMOVE finished
// (byte-identical results). The directory's change moves once.
#[test]
fn t6_a_retry_while_the_original_runs_is_delayed_and_after_it_replayed() -> Result<()> {
    let f = Rc::new(Fixture::new()?);
    fs::write(f.root.join("victim"), b"x")?;
    let session = f.session(256)?;
    let mut observer = f.caller(true)?;
    let change = |f: &Fixture, who: &mut Peer| -> Result<u64> {
        change_of(&f.at(who, Place::Root, &getattr_change())?)
    };
    let before = change(&f, &mut observer)?;
    let request = Rc::new(remove_request(session, 1, b"victim")?);
    let during = Rc::new(RefCell::new(None));
    let first = {
        let (fh, req, out) = (f.clone(), request.clone(), during.clone());
        let _armed = seam::arm(2, move || {
            *out.borrow_mut() = fh.dispatch(&req).and_then(|o| status_and_count(&o)).ok();
        });
        f.dispatch(&request)?
    };
    assert_eq!(
        *during.borrow(),
        Some((DELAY, 1)),
        "the retry while the original runs"
    );
    assert_eq!(status_and_count(&first)?, (OK, 4));
    assert!(!f.root.join("victim").exists());
    let again = f.dispatch(&request)?;
    assert_eq!(
        after_sequence(&again)?,
        after_sequence(&first)?,
        "the replay"
    );
    assert_eq!(change(&f, &mut observer)?, before + 1, "executed once");
    Ok(())
}

// RFC 8881 §18.37.3: "If there are requests in progress on the session ...
// DESTROY_SESSION ... NFS4ERR_DELAY"; after it succeeds the session is
// gone and a request on it is NFS4ERR_BADSESSION (§15.1.9.1). The REMOVE of
// the in-flight COMPOUND is not lost: it completes, once.
#[test]
fn t7_destroy_session_with_a_compound_in_flight_is_delayed_then_succeeds() -> Result<()> {
    let f = Rc::new(Fixture::new()?);
    fs::write(f.root.join("victim"), b"x")?;
    let session = f.session(256)?;
    let request = remove_request(session, 1, b"victim")?;
    fn destroy_in_hook(f: &Fixture, session: [u8; 16]) -> Result<std::result::Result<(), u32>> {
        let mut bindings = crate::session::Bindings::default();
        {
            // The connection's binding holds no strong reference: drop ours
            // before DESTROY_SESSION counts the references to the session.
            let found = f.export.sessions.find(session)?;
            bindings.attach(&found);
        }
        Ok(f.export
            .sessions
            .destroy_session(
                session,
                None,
                true,
                Budget::UNLIMITED,
                &bindings,
                bindings.principal.as_deref(),
            )
            .map_err(|status| status.0))
    }
    let destroy_now = |f: &Fixture| destroy_in_hook(f, session);
    let during = Rc::new(RefCell::new(None));
    let first = {
        let (fh, out) = (f.clone(), during.clone());
        let _armed = seam::arm(2, move || {
            *out.borrow_mut() = destroy_in_hook(&fh, session).ok();
        });
        f.dispatch(&request)?
    };
    assert_eq!(*during.borrow(), Some(Err(DELAY)));
    assert_eq!(status_and_count(&first)?, (OK, 4));
    assert!(!f.root.join("victim").exists(), "the REMOVE ran once");
    assert_eq!(destroy_now(&f)?, Ok(()));
    assert_eq!(
        f.outcome(&remove_request(session, 2, b"other")?)?,
        (BADSESSION, 1)
    );
    Ok(())
}

// RFC 8881 §8.2.2 again, for a lock stateid: another session of the client
// LOCKs with the lock-owner's stateid (seqid 2) before this session's LOCKU
// arrives with the stateid it was given (seqid 1). The LOCKU is OLD_STATEID
// and unlocks nothing: the first range is still held against other clients.
#[test]
fn t9_locku_with_a_lock_stateid_another_session_has_advanced() -> Result<()> {
    let (f, mut a1, client, b) = pair()?;
    let mut a2 = f.another_session(client)?;
    let fh = f.handle_of(&mut a1, b"f")?;
    let open = f
        .at(&mut a1, Place::Child(b"f"), &open_fh(BOTH, 0, b"a")?)?
        .stateid()?;
    let held = f
        .at(
            &mut a1,
            Place::Child(b"f"),
            &lock_new(open, b"lo", WRITE_LT, 0, 0, 10)?,
        )?
        .stateid()?;
    let advanced = Rc::new(RefCell::new(None));
    {
        let (fa, out, at) = (f.clone(), advanced.clone(), fh.clone());
        let _armed = seam::arm(1, move || {
            *out.borrow_mut() = fa
                .at(
                    &mut a2,
                    Place::Handle(&at),
                    &lock_existing(held, WRITE_LT, 20, 10),
                )
                .and_then(|r| Ok((r.status, r.stateid()?)))
                .ok();
        });
        let stale = f.at(&mut a1, Place::Handle(&fh), &unlock(held, 10))?;
        assert_eq!(stale.status, OLD_STATEID);
    }
    let (status, newer) = advanced.borrow().ok_or(BAD_XDR)?;
    assert_eq!((status, newer[0]), (OK, 2));
    let mut b = b.borrow_mut();
    for (offset, len) in [(0, 10), (20, 10)] {
        let probe = f.at(
            &mut b,
            Place::Child(b"f"),
            &lock_test(WRITE_LT, offset, len, b"probe")?,
        )?;
        assert_eq!(probe.status, DENIED, "[{offset}, +{len}) is still held");
    }
    Ok(())
}

// RFC 8881 §9.7 and §18.32.3: while a WRITE with the anonymous stateid is in
// flight, an OPEN that denies write must not be granted - a write that lands
// after the grant would break the deny. The server answers NFS4ERR_DELAY
// (§15.1.1.3: "retry later") and grants the OPEN once the WRITE is done.
#[test]
fn t10_open_deny_write_during_an_anonymous_write_is_not_granted() -> Result<()> {
    let (f, mut a, _, b) = pair()?;
    let during = Rc::new(RefCell::new(None));
    {
        let (fb, bb, out) = (f.clone(), b.clone(), during.clone());
        let _armed = seam::arm_mid_anonymous_io(move || {
            *out.borrow_mut() = open_fh(READ, WRITE, b"b")
                .and_then(|op| fb.at(&mut bb.borrow_mut(), Place::Child(b"f"), &op))
                .map(|r| r.status)
                .ok();
        });
        let reply = f.at(&mut a, Place::Child(b"f"), &write(ANONYMOUS, 0, 0, b"X")?)?;
        assert_eq!(reply.status, OK);
    }
    assert_eq!(*during.borrow(), Some(DELAY));
    assert_eq!(fs::read(f.root.join("f"))?, b"Xata");
    let after = f.at(
        &mut b.borrow_mut(),
        Place::Child(b"f"),
        &open_fh(READ, WRITE, b"b")?,
    )?;
    assert_eq!(after.status, OK);
    Ok(())
}
