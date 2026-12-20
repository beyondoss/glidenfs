//! Independent RFC 8881 byte-range locking tests over the wire (tests-lin2a
//! lane). Two real clients share one file on the in-process server; every
//! expectation comes from the RFC sentences quoted above its test, written
//! before the server code for that rule was read. Rows: `verify/audit/
//! locking-isolation.md` LK-21/25/31/34/44/50/61/62/63/64.
#![allow(
    missing_docs,
    dead_code,
    clippy::indexing_slicing,
    reason = "test client over the shared wire helpers"
)]

#[path = "../properties/wire.rs"]
mod wire;

use std::sync::{Mutex, MutexGuard};
use wire::{Client, Dec, Enc, How, Res, StateId, fail, nfs};

const READ_LT: u32 = 1;
const WRITE_LT: u32 = 2;
const READW_LT: u32 = 3;
const WRITEW_LT: u32 = 4;
const DELAY: u32 = 10008;
const SERVERFAULT: u32 = 10006;
const LOCK_RANGE: u32 = 10028;
const LOCKS_HELD: u32 = 10037;
const STALE: u32 = 70;
const FREE_STATEID: u32 = 45;
const MAX: u64 = u64::MAX;

/// The export's lock tables are shared by every test in this binary, and two
/// tests fill them, so the tests run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// The outcome of a LOCK or LOCKT.
#[derive(Debug, Clone, PartialEq)]
enum Out {
    Granted(StateId),
    /// LOCKT found no conflict.
    Free,
    Denied {
        lo: u64,
        len: u64,
    },
    Status(u32),
}

/// Two clients and one file in the first client's directory.
struct Lab {
    a: Client,
    b: Client,
    fh: Vec<u8>,
    a_open: StateId,
}

fn exec(c: &mut Client, fh: &[u8], op: u32, args: &Enc) -> Res<(u32, Vec<u8>)> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(fh).word(op).append(args);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    let put = d.op(nfs::PUTFH)?;
    if put != nfs::OK {
        return Ok((put, Vec::new()));
    }
    let status = d.op(op)?;
    Ok((status, d.0.to_vec()))
}

fn open_fh(c: &mut Client, fh: &[u8], owner: &[u8]) -> Res<StateId> {
    let mut a = Enc::default();
    a.words(&[0, 3, 0]).quad(c.clientid).opaque(owner);
    a.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
    let (status, body) = exec(c, fh, nfs::OPEN, &a)?;
    if status != nfs::OK {
        return fail(format!("OPEN status {status}"));
    }
    let mut d = Dec(&body);
    let id = d.stateid()?;
    Ok(id)
}

fn parse_lock(status: u32, body: &[u8]) -> Res<Out> {
    let mut d = Dec(body);
    match status {
        nfs::OK => Ok(Out::Granted(d.stateid()?)),
        nfs::DENIED => {
            let (lo, len) = (d.quad()?, d.quad()?);
            Ok(Out::Denied { lo, len })
        }
        other => Ok(Out::Status(other)),
    }
}

fn lock_new(
    c: &mut Client,
    fh: &[u8],
    open: StateId,
    span: (u32, u64, u64),
    owner: &[u8],
) -> Res<Out> {
    let mut a = Enc::default();
    a.words(&[span.0, 0]).quad(span.1).quad(span.2);
    a.word(1)
        .word(0)
        .stateid(open)
        .word(0)
        .quad(c.clientid)
        .opaque(owner);
    let (status, body) = exec(c, fh, nfs::LOCK, &a)?;
    parse_lock(status, &body)
}

fn lock_old(c: &mut Client, fh: &[u8], id: StateId, span: (u32, u64, u64)) -> Res<Out> {
    let mut a = Enc::default();
    a.words(&[span.0, 0]).quad(span.1).quad(span.2);
    a.word(0).stateid(id).word(0);
    let (status, body) = exec(c, fh, nfs::LOCK, &a)?;
    parse_lock(status, &body)
}

fn granted(out: Res<Out>) -> Res<StateId> {
    match out? {
        Out::Granted(id) => Ok(id),
        other => fail(format!("wanted a grant, got {other:?}")),
    }
}

fn locku(c: &mut Client, fh: &[u8], id: StateId, span: (u64, u64)) -> Res<Out> {
    let mut a = Enc::default();
    a.words(&[WRITE_LT, 0])
        .stateid(id)
        .quad(span.0)
        .quad(span.1);
    let (status, body) = exec(c, fh, nfs::LOCKU, &a)?;
    parse_lock(status, &body)
}

fn lockt(c: &mut Client, fh: &[u8], span: (u32, u64, u64)) -> Res<Out> {
    let mut a = Enc::default();
    a.word(span.0)
        .quad(span.1)
        .quad(span.2)
        .quad(c.clientid)
        .opaque(b"probe");
    let (status, body) = exec(c, fh, nfs::LOCKT, &a)?;
    if status == nfs::OK {
        return Ok(Out::Free);
    }
    parse_lock(status, &body)
}

/// Whether byte `byte` is unlocked as far as client `c` can tell.
fn free_byte(c: &mut Client, fh: &[u8], byte: u64) -> Res<bool> {
    match lockt(c, fh, (READ_LT, byte, 1))? {
        Out::Free => Ok(true),
        Out::Denied { .. } => Ok(false),
        other => fail(format!("LOCKT {byte}: {other:?}")),
    }
}

fn close(c: &mut Client, fh: &[u8], id: StateId) -> Res<u32> {
    let mut a = Enc::default();
    a.word(0).stateid(id);
    Ok(exec(c, fh, nfs::CLOSE, &a)?.0)
}

fn test_stateid(c: &mut Client, fh: &[u8], id: StateId) -> Res<u32> {
    let mut a = Enc::default();
    a.word(1).stateid(id);
    let (status, body) = exec(c, fh, nfs::TEST_STATEID, &a)?;
    if status != nfs::OK {
        return Ok(status);
    }
    let mut d = Dec(&body);
    d.word()?;
    d.word()
}

fn free_stateid(c: &mut Client, fh: &[u8], id: StateId) -> Res<u32> {
    let mut a = Enc::default();
    a.stateid(id);
    Ok(exec(c, fh, FREE_STATEID, &a)?.0)
}

impl Lab {
    fn new() -> Res<(Self, MutexGuard<'static, ()>)> {
        let guard = serial();
        let mut a = Client::new(2)?;
        let b = Client::new(2)?;
        let open = a.open(3, 0, b"a-open", How::Create(b"f"))?;
        Ok((
            Self {
                a,
                b,
                fh: open.fh,
                a_open: open.id,
            },
            guard,
        ))
    }

    fn b_open(&mut self, owner: &[u8]) -> Res<StateId> {
        let fh = self.fh.clone();
        open_fh(&mut self.b, &fh, owner)
    }

    fn a_open_as(&mut self, owner: &[u8]) -> Res<StateId> {
        let fh = self.fh.clone();
        open_fh(&mut self.a, &fh, owner)
    }
}

fn verdict(body: impl FnOnce() -> Res<()>) {
    assert_eq!(body(), Ok(()));
}

// RFC 8881 §9.6: "Clients need to be prepared to continually poll for the
// lock." and "The server is not required to maintain a list of pending
// blocked locks as it is used to increase fairness and not correct
// operation." So a blocking lock type that conflicts is denied (§18.10.3 "If
// the server returns NFS4ERR_DENIED"), one that does not conflict is granted,
// and once the conflicting lock is released the waiting client's next poll is
// granted.
#[test]
fn lk_21_a_blocking_lock_type_is_denied_while_in_conflict_and_granted_once_free() {
    verdict(|| {
        let (mut lab, _guard) = Lab::new()?;
        let fh = lab.fh.clone();
        let held = granted(lock_new(
            &mut lab.a,
            &fh,
            lab.a_open,
            (WRITE_LT, 0, 10),
            b"a",
        ))?;
        let bopen = lab.b_open(b"w")?;
        for kind in [READW_LT, WRITEW_LT] {
            let got = lock_new(&mut lab.b, &fh, bopen, (kind, 5, 2), b"b")?;
            assert!(matches!(got, Out::Denied { .. }), "{kind}: {got:?}");
        }
        granted(lock_new(&mut lab.b, &fh, bopen, (WRITEW_LT, 20, 2), b"c"))?;
        locku(&mut lab.a, &fh, held, (0, 10))?;
        granted(lock_new(&mut lab.b, &fh, bopen, (WRITEW_LT, 5, 2), b"b"))?;
        Ok(())
    });
}

// RFC 8881 §18.10.4: when a range "the lock-owner has locked already ... or
// to a byte-range that includes multiple locks already granted to that
// lock-owner, in whole or in part, and the server does not support such
// locking operations ... the server will return the error NFS4ERR_LOCK_RANGE."
// So an overlapping relock by the same owner is OK or LOCK_RANGE, never
// DENIED (an owner does not conflict with itself). §9.4: the stateid returned
// "has the same 'other' value as the argument's stateid". When OK, the locked
// bytes are the union, as another client sees them.
#[test]
fn lk_25_an_overlapping_relock_by_the_same_owner_is_ok_or_lock_range_never_denied() {
    verdict(|| {
        let (mut lab, _guard) = Lab::new()?;
        let fh = lab.fh.clone();
        let first = granted(lock_new(
            &mut lab.a,
            &fh,
            lab.a_open,
            (WRITE_LT, 0, 10),
            b"a",
        ))?;
        match lock_old(&mut lab.a, &fh, first, (WRITE_LT, 5, 10))? {
            Out::Granted(second) => {
                assert_eq!(second.other, first.other);
                for byte in [0, 7, 9, 10, 12, 14] {
                    assert!(!free_byte(&mut lab.b, &fh, byte)?, "byte {byte} unlocked");
                }
                assert!(free_byte(&mut lab.b, &fh, 15)?, "byte 15 was never locked");
            }
            Out::Status(LOCK_RANGE) => {
                for byte in [0, 9] {
                    assert!(!free_byte(&mut lab.b, &fh, byte)?, "held byte {byte} lost");
                }
                for byte in [10, 12, 14] {
                    assert!(
                        free_byte(&mut lab.b, &fh, byte)?,
                        "refused byte {byte} locked"
                    );
                }
            }
            other => return fail(format!("relock answered {other:?}")),
        }
        Ok(())
    });
}

// RFC 8881 §9.4: "The server MUST increment the value of the seqid field
// whenever there is any change to the locking status of any byte offset" and
// "When there is no such change, as, for example, when a range already locked
// for WRITE_LT is locked again for WRITE_LT, the server MAY increment the
// seqid value." Relocking may also fail with LOCK_RANGE (§18.10.4).
#[test]
fn lk_31_seqid_moves_by_one_on_change_and_by_zero_or_one_without() {
    verdict(|| {
        let (mut lab, _guard) = Lab::new()?;
        let fh = lab.fh.clone();
        let s1 = granted(lock_new(
            &mut lab.a,
            &fh,
            lab.a_open,
            (WRITE_LT, 0, 10),
            b"a",
        ))?;
        let s2 = granted(lock_old(&mut lab.a, &fh, s1, (WRITE_LT, 20, 5)))?;
        assert_eq!((s2.other, s2.seq), (s1.other, s1.seq + 1));
        let s3 = match lock_old(&mut lab.a, &fh, s2, (WRITE_LT, 20, 5))? {
            Out::Granted(id) => id,
            Out::Status(LOCK_RANGE) => s2,
            other => return fail(format!("{other:?}")),
        };
        assert_eq!(s3.other, s2.other);
        assert!([s2.seq, s2.seq + 1].contains(&s3.seq), "seq {}", s3.seq);
        let s4 = granted(locku(&mut lab.a, &fh, s3, (20, 5)))?;
        assert_eq!((s4.other, s4.seq), (s3.other, s3.seq + 1));
        Ok(())
    });
}

// RFC 8881 §9.5: "When there is a change to the set of locked bytes
// associated with a different stateid for the same lock-owner, i.e.,
// associated with a different open-owner, the 'seqid' value for that stateid
// MUST NOT be incremented." A stateid whose seqid was wrongly incremented is
// OLD_STATEID when the client uses its own value (§8.2.2), so TEST_STATEID of
// the first lock stateid must still say OK.
#[test]
fn lk_34_a_lock_through_another_open_owner_leaves_the_first_stateids_seqid_alone() {
    verdict(|| {
        let (mut lab, _guard) = Lab::new()?;
        let fh = lab.fh.clone();
        let second_open = lab.a_open_as(b"second-open")?;
        let left = granted(lock_new(
            &mut lab.a,
            &fh,
            lab.a_open,
            (WRITE_LT, 0, 10),
            b"same-owner",
        ))?;
        let right = granted(lock_new(
            &mut lab.a,
            &fh,
            second_open,
            (WRITE_LT, 2, 4),
            b"same-owner",
        ))?;
        if left.other == right.other {
            assert!(right.seq > left.seq);
            return Ok(());
        }
        assert_eq!(
            test_stateid(&mut lab.a, &fh, left)?,
            nfs::OK,
            "left's seqid moved"
        );
        let again = granted(lock_old(&mut lab.a, &fh, left, (WRITE_LT, 30, 1)))?;
        assert_eq!(again.seq, left.seq + 1);
        assert_eq!(
            test_stateid(&mut lab.a, &fh, right)?,
            nfs::OK,
            "right's seqid moved"
        );
        Ok(())
    });
}

// RFC 8881 §18.2.3 (CLOSE): the server "MAY free all outstanding locks on
// CLOSE" but "MUST return failure if any locks would exist after the CLOSE".
// §9.5: the byte status "MUST reflect the last LOCK or LOCKU operation done
// for the lock-owner in question, independent of the stateid". One lock-owner
// holds [0,10) through open-owner A and [2,4) through open-owner B. CLOSE of
// B is OK or LOCKS_HELD. Bytes locked through A and not through B stay locked
// either way; on LOCKS_HELD nothing at all is released.
#[test]
fn lk_44_closing_one_open_owner_never_unlocks_what_another_stateid_still_holds() {
    verdict(|| {
        let (mut lab, _guard) = Lab::new()?;
        let fh = lab.fh.clone();
        let second_open = lab.a_open_as(b"second-open")?;
        let left = granted(lock_new(
            &mut lab.a,
            &fh,
            lab.a_open,
            (WRITE_LT, 0, 10),
            b"same-owner",
        ))?;
        let right = granted(lock_new(
            &mut lab.a,
            &fh,
            second_open,
            (WRITE_LT, 2, 2),
            b"same-owner",
        ))?;
        let closed = close(&mut lab.a, &fh, second_open)?;
        assert!([nfs::OK, LOCKS_HELD].contains(&closed), "CLOSE: {closed}");
        for byte in [0, 1, 4, 5, 9] {
            assert!(!free_byte(&mut lab.b, &fh, byte)?, "byte {byte} unlocked");
        }
        assert!(free_byte(&mut lab.b, &fh, 10)?);
        if closed == LOCKS_HELD {
            for byte in [2, 3] {
                assert!(
                    !free_byte(&mut lab.b, &fh, byte)?,
                    "refused CLOSE freed {byte}"
                );
            }
            assert_eq!(test_stateid(&mut lab.a, &fh, right)?, nfs::OK);
        }
        assert_eq!(test_stateid(&mut lab.a, &fh, left)?, nfs::OK);
        Ok(())
    });
}

// RFC 8881 §15.2 lists NFS4ERR_DELAY and NFS4ERR_SERVERFAULT, not OK or
// DENIED, as the errors of LOCK that report a server limit. §8.2.4: stateids
// stay valid until returned, so a refused LOCK must not disturb earlier locks.
// Allocating lock-owners without end must therefore end in one of those
// errors, leave the earlier lock held, and recover once state is freed.
#[test]
fn lk_50_a_full_owner_table_refuses_with_a_listed_error_and_loses_nothing() {
    verdict(|| {
        let (mut lab, _guard) = Lab::new()?;
        let fh = lab.fh.clone();
        let mut first = None;
        let mut refused = None;
        for i in 0_u32..20_000 {
            match lock_new(
                &mut lab.a,
                &fh,
                lab.a_open,
                (READ_LT, u64::from(i), 1),
                &i.to_be_bytes(),
            )? {
                Out::Granted(id) => {
                    first.get_or_insert(id);
                }
                Out::Status(got) => {
                    refused = Some((u64::from(i), got));
                    break;
                }
                other => return fail(format!("{other:?}")),
            }
        }
        let (at, got) = refused.ok_or("the owner table never filled")?;
        assert!([DELAY, SERVERFAULT].contains(&got), "refused with {got}");
        // The locks are READ_LT, so a WRITE_LT probe sees them.
        let write_probe = |c: &mut Client, byte| lockt(c, &fh, (WRITE_LT, byte, 1));
        assert_eq!(
            write_probe(&mut lab.b, at)?,
            Out::Free,
            "the refused byte is locked"
        );
        assert!(
            matches!(write_probe(&mut lab.b, 0)?, Out::Denied { .. }),
            "an earlier lock was lost"
        );
        let held = first.ok_or("no grant")?;
        let held = granted(locku(&mut lab.a, &fh, held, (0, 1)))?;
        assert_eq!(free_stateid(&mut lab.a, &fh, held)?, nfs::OK);
        granted(lock_new(
            &mut lab.a,
            &fh,
            lab.a_open,
            (READ_LT, at, 1),
            b"after",
        ))?;
        // Release everything this test took from the shared export.
        assert_eq!(close(&mut lab.a, &fh, lab.a_open)?, nfs::OK);
        Ok(())
    });
}

// RFC 8881 §9.1.1: "the lock-owner is identified by the client ID and an
// opaque owner string". Two clients using the same opaque string for their
// lock-owners are different owners: the second conflicts with the first
// instead of sharing its locks; a lock-owner carrying the same bytes as its
// open-owner is still a lock-owner, and one client's same-named owner does not
// conflict with itself, while another name does.
#[test]
fn lk_61_owner_names_are_scoped_by_client_and_by_kind() {
    verdict(|| {
        let (mut lab, _guard) = Lab::new()?;
        let fh = lab.fh.clone();
        let same_open = lab.a_open_as(b"same")?;
        let held = granted(lock_new(
            &mut lab.a,
            &fh,
            same_open,
            (WRITE_LT, 0, 10),
            b"same",
        ))?;
        let b_open = lab.b_open(b"same")?;
        assert_ne!(same_open.other, b_open.other);
        let theirs = lock_new(&mut lab.b, &fh, b_open, (WRITE_LT, 5, 2), b"same")?;
        assert!(matches!(theirs, Out::Denied { .. }), "{theirs:?}");
        let held = granted(lock_old(&mut lab.a, &fh, held, (WRITE_LT, 5, 2)))?;
        assert_eq!(held.seq, 2);
        let rival = lock_new(&mut lab.a, &fh, same_open, (WRITE_LT, 5, 2), b"rival")?;
        assert!(matches!(rival, Out::Denied { .. }), "{rival:?}");
        Ok(())
    });
}

// RFC 8881 §8.2.4: "An other value must never be reused for a different
// purpose (i.e., different filehandle, owner, or type of locks) within the
// context of a single client ID." After a lock stateid is freed, the stateids
// handed out for other owners and files never carry its other value, and the
// freed stateid designates nothing (BAD_STATEID).
#[test]
fn lk_62_a_freed_lock_stateid_other_is_never_handed_out_again() {
    verdict(|| {
        let (mut lab, _guard) = Lab::new()?;
        let fh = lab.fh.clone();
        let first = granted(lock_new(
            &mut lab.a,
            &fh,
            lab.a_open,
            (READ_LT, 0, 1),
            b"first",
        ))?;
        let first = granted(locku(&mut lab.a, &fh, first, (0, 1)))?;
        assert_eq!(free_stateid(&mut lab.a, &fh, first)?, nfs::OK);
        let second = lab.a.open(3, 0, b"g-open", How::Create(b"g"))?;
        for i in 0_u32..100 {
            let name = i.to_be_bytes();
            let mine = granted(lock_new(
                &mut lab.a,
                &fh,
                lab.a_open,
                (READ_LT, 5, 1),
                &name,
            ))?;
            let theirs = granted(lock_new(
                &mut lab.a,
                &second.fh,
                second.id,
                (READ_LT, 5, 1),
                &name,
            ))?;
            assert_ne!(mine.other, first.other);
            assert_ne!(theirs.other, first.other);
        }
        assert_eq!(
            lock_old(&mut lab.a, &fh, first, (READ_LT, 40, 1))?,
            Out::Status(nfs::BAD_STATEID)
        );
        Ok(())
    });
}

// RFC 8881 §15.1.2.1 (NFS4ERR_STALE): "The file system object referred to by
// that filehandle no longer exists." Once the last link is gone and every
// client has closed the file, PUTFH of its handle answers STALE, so no LOCK,
// LOCKT or LOCKU is executed against it. While a client still holds it open
// the object exists and locking on it works.
#[test]
fn lk_63_a_retired_handle_is_stale_and_a_still_open_one_is_not() {
    verdict(|| {
        let (mut lab, _guard) = Lab::new()?;
        let fh = lab.fh.clone();
        let held = granted(lock_new(
            &mut lab.a,
            &fh,
            lab.a_open,
            (WRITE_LT, 0, 10),
            b"a",
        ))?;
        let b_open = lab.b_open(b"b")?;
        let mut remove = Enc::default();
        remove.opaque(b"f");
        let dir = lab.a.dir.clone();
        assert_eq!(exec(&mut lab.a, &dir, nfs::REMOVE, &remove)?.0, nfs::OK);
        // Unlinked but open: the object still exists.
        assert!(!free_byte(&mut lab.b, &fh, 0)?, "lock lost with the name");
        assert_eq!(close(&mut lab.a, &fh, lab.a_open)?, nfs::OK);
        assert_eq!(
            lock_old(&mut lab.a, &fh, held, (WRITE_LT, 20, 1))?,
            Out::Status(nfs::BAD_STATEID)
        );
        assert_eq!(close(&mut lab.b, &fh, b_open)?, nfs::OK);
        for _ in 0..2 {
            assert_eq!(lockt(&mut lab.b, &fh, (READ_LT, 0, 1))?, Out::Status(STALE));
        }
        let got = lock_new(&mut lab.b, &fh, b_open, (READ_LT, 0, 1), b"late")?;
        assert_eq!(got, Out::Status(STALE));
        Ok(())
    });
}

// RFC 8881 §15.2 lists NFS4ERR_DELAY, NFS4ERR_SERVERFAULT and (§18.10.4, a
// range the server cannot represent) NFS4ERR_LOCK_RANGE as the LOCK errors
// that are not a conflict; §9.4: a LOCK takes effect completely or not at all,
// and DENIED is for a conflicting lock only. So a lock-owner that keeps adding
// disjoint ranges ends in one of those errors, every earlier range stays
// locked, the refused range does not, and an unlock makes room again.
#[test]
fn lk_64_a_range_budget_refusal_is_listed_and_applies_nothing() {
    verdict(|| {
        let (mut lab, _guard) = Lab::new()?;
        let fh = lab.fh.clone();
        let mut state = granted(lock_new(
            &mut lab.a,
            &fh,
            lab.a_open,
            (WRITE_LT, 0, 1),
            b"a",
        ))?;
        let mut refused = None;
        for i in 1_u64..70_000 {
            match lock_old(&mut lab.a, &fh, state, (WRITE_LT, 2 * i, 1))? {
                Out::Granted(id) => state = id,
                Out::Status(got) => {
                    refused = Some((i, got));
                    break;
                }
                other => return fail(format!("{other:?}")),
            }
        }
        let (at, got) = refused.ok_or("the range table never filled")?;
        assert!([DELAY, SERVERFAULT, LOCK_RANGE].contains(&got), "{got}");
        assert!(!free_byte(&mut lab.b, &fh, 0)?, "first range lost");
        assert!(
            !free_byte(&mut lab.b, &fh, 2 * (at - 1))?,
            "last range lost"
        );
        assert!(
            free_byte(&mut lab.b, &fh, 2 * at)?,
            "refused range is locked"
        );
        let state = granted(locku(&mut lab.a, &fh, state, (0, 1)))?;
        granted(lock_old(&mut lab.a, &fh, state, (WRITE_LT, 2 * at, 1)))?;
        assert_eq!(close(&mut lab.a, &fh, lab.a_open)?, nfs::OK);
        Ok(())
    });
}
