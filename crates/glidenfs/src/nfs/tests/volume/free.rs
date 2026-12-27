//! FREE_STATEID, CLOSE on the pseudo-root, delegation claims and lock denials
//! through COMPOUND (RFC 8881 §8.2, §18.10, §18.11, §18.12, §18.16, §18.38).
//! Every expectation is quoted from RFC 8881 at the test.
use super::namespace::{named, raw};
use super::state_rows::{ACCESS_BOTH, CURRENT};
use super::*;
use crate::status::{BAD_STATE, DENIED, LOCK_RANGE, LOCKS_HELD, OLD_STATEID};

const OP_PUTROOTFH: u32 = 24;
const OP_LOOKUP: u32 = 15;
const READ_LT: u32 = 1;
/// The largest length: "to the end of the file" (RFC 8881 §18.10.3).
const MAX: u64 = u64::MAX;

fn files(f: &Fixture) -> Result<()> {
    fs::write(f.root.join("item"), b"keep")?;
    Ok(())
}

/// A stateid with `seq` and `other` made of the byte `byte`.
fn special(seq: u32, byte: u32) -> Stateid {
    [seq, byte, byte, byte]
}

/// Bytes of the "other" of a stateid, for comparisons.
fn other_of(id: Stateid) -> [u32; 3] {
    [id[1], id[2], id[3]]
}

/// A session whose reply cache holds a COMPOUND of several operations.
fn roomy(f: &Fixture) -> Result<Peer> {
    let (session, client) = f.sized_session(2048, 8192, 4096)?;
    f.export.reclaim_completed(client)?;
    Ok(Peer { session, serial: 0 })
}

/// OPEN of `item` by `owner`: the stateid.
fn open_item(f: &Fixture, p: &mut Peer, owner: &[u8]) -> Result<Stateid> {
    let reply = f.at(p, Place::Child(b"item"), &open_fh(ACCESS_BOTH, 0, owner)?)?;
    assert_eq!(reply.status, 0, "OPEN");
    reply.stateid()
}

/// LOCK of `[lo, lo + len)` by the lock-owner `owner` on `open`: the stateid.
fn acquire(f: &Fixture, p: &mut Peer, open: Stateid, lo: u64, len: u64) -> Result<Stateid> {
    let lock = lock_new(open, b"shared", WRITE_LT, 0, lo, len)?;
    let reply = f.at(p, Place::Child(b"item"), &lock)?;
    assert_eq!(reply.status, 0, "LOCK [{lo}, +{len})");
    reply.stateid()
}

/// LOCKU of `[lo, lo + len)` by `state`: the stateid.
fn release(f: &Fixture, p: &mut Peer, state: Stateid, lo: u64, len: u64) -> Result<Stateid> {
    let mut a = Output::default();
    a.words(&[OP_LOCKU, WRITE_LT, 0]);
    stateid_words(&mut a, state);
    a.quad(lo);
    a.quad(len);
    let reply = f.at(p, Place::Child(b"item"), &a)?;
    assert_eq!(reply.status, 0, "LOCKU [{lo}, +{len})");
    reply.stateid()
}

fn free(f: &Fixture, p: &mut Peer, id: Stateid) -> Result<u32> {
    Ok(f.at(p, Place::Child(b"item"), &free_stateid(id))?.status)
}

/// The (offset, length) a DENIED reply names: opcode and status, then them.
fn denial(reply: &Reply) -> Result<(u64, u64)> {
    let mut x = Input(&reply.results);
    x.take(8)?;
    Ok((x.quad()?, x.quad()?))
}

// RFC 8881 8.2.3 and 15.2: the pseudo-root holds no open, so a stateid
// there matches no entry for the current filehandle (BAD_STATEID). ROFS
// and ISDIR are not in the CLOSE or OPEN_DOWNGRADE error lists.
#[test]
fn st_close_and_downgrade_on_the_pseudo_root_are_bad_stateid() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    let id = special(1, 7);
    for (label, op) in [
        ("CLOSE", close(id)),
        ("OPEN_DOWNGRADE", downgrade(id, 1, 0)),
    ] {
        let got = f.at(&mut p, Place::Pseudo, &op)?.status;
        assert_eq!(got, BAD_STATE.0, "{label}");
    }
    Ok(())
}

// RFC 8881 18.16.3: CLAIM_DELEGATE_CUR and CLAIM_DELEG_CUR_FH are valid
// during and after the grace period, so RECLAIM_COMPLETE state never
// turns them into NFS4ERR_GRACE. No delegation is ever granted, so the
// delegation stateid they present designates nothing: BAD_STATEID, which
// is in the OPEN error list (NFS4ERR_NOTSUPP is not).
#[test]
fn st_delegation_current_claims_are_never_grace() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let (session, client) = f.fresh_session(256)?;
    let mut p = Peer { session, serial: 0 };
    for complete in [false, true] {
        if complete {
            f.export.reclaim_completed(client)?;
        }
        for claim in [2_u32, 5] {
            // OPEN4_NOCREATE, the claim, the delegation stateid, then for
            // CLAIM_DELEGATE_CUR the name.
            let mut tail = vec![0, claim];
            tail.extend(special(1, 9));
            let name: &[u8] = if claim == 2 { b"item" } else { b"" };
            let open = open_named(ACCESS_BOTH, 0, b"owner", &tail, name)?;
            let got = f.at(&mut p, Place::Child(b"item"), &open)?.status;
            assert_eq!(got, BAD_STATE.0, "claim {claim} complete {complete}");
        }
    }
    Ok(())
}

// RFC 8881 8.2.3: stateids that designate nothing are BAD_STATEID.
#[test]
fn st_free_stateid_rejects_special_and_unknown_stateids() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let mut p = f.caller(true)?;
    for id in [
        special(0, 0),
        special(0, 0xff),
        special(u32::MAX, 0xff),
        special(1, 0), // current stateid, none yet
        special(0, 5),
        special(u32::MAX, 0),
    ] {
        assert_eq!(free(&f, &mut p, id)?, BAD_STATE.0, "{id:?}");
    }
    Ok(())
}

// RFC 8881 8.2.4 validation: other client or wrong seqid.
#[test]
fn st_free_stateid_validates_client_and_seqid() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let (mut p, mut other) = (f.caller(true)?, f.caller(true)?);
    let id = open_item(&f, &mut p, b"owner")?;
    acquire(&f, &mut p, id, 10, 3)?;
    let state = acquire(&f, &mut p, id, 20, 3)?;
    assert!(state[0] >= 2);
    let first = release(&f, &mut p, state, 10, 3)?;
    let second = release(&f, &mut p, first, 20, 3)?;
    assert_eq!(free(&f, &mut other, second)?, BAD_STATE.0);
    let tested = f.at(&mut other, Place::Child(b"item"), &test_stateid(&[second])?)?;
    assert_eq!(tested.words(), [1, BAD_STATE.0]);
    let future = [second[0] + 1, second[1], second[2], second[3]];
    assert_eq!(free(&f, &mut p, future)?, BAD_STATE.0);
    assert_eq!(free(&f, &mut p, state)?, OLD_STATEID.0);
    // Seqid zero means "current" and is accepted.
    let zero = [0, second[1], second[2], second[3]];
    assert_eq!(free(&f, &mut p, zero)?, 0);
    Ok(())
}

// RFC 8881 18.38 needs no filehandle, and its error list has no
// NOFILEHANDLE; short arguments are BADXDR.
#[test]
fn st_free_stateid_needs_no_filehandle_and_checks_its_arguments() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let mut p = f.caller(true)?;
    let id = open_item(&f, &mut p, b"owner")?;
    let state = acquire(&f, &mut p, id, 0, 3)?;
    let state = release(&f, &mut p, state, 0, 3)?;
    let free_full = free_stateid(state);
    let short = raw(45, free_full.0.get(4..12).ok_or(BAD_XDR)?);
    assert_eq!(f.at(&mut p, Place::Nothing, &short)?.status, BAD_XDR.0);
    let alive = f.at(&mut p, Place::Child(b"item"), &test_stateid(&[state])?)?;
    assert_eq!(alive.words(), [1, 0], "the refused FREE_STATEID freed it");
    assert_eq!(f.at(&mut p, Place::Nothing, &free_full)?.status, 0);
    let gone = f.at(&mut p, Place::Child(b"item"), &test_stateid(&[state])?)?;
    assert_eq!(gone.words(), [1, BAD_STATE.0]);
    Ok(())
}

// RFC 8881 8.2.3 and 16.2.3.1.2 (refutes audit bug B1): the (1, 0)
// special stateid designates the current stateid in every operation that
// takes a stateid, and "uses a stateid but returns none" leaves the
// current stateid unchanged. FREE_STATEID takes a stateid, so it frees
// the current one; with none established it is BAD_STATEID.
#[test]
fn st_free_stateid_current_stateid_follows_the_rfc() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let mut p = roomy(&f)?;
    let open = open_fh(ACCESS_BOTH, 0, b"owner")?;
    let lock = lock_new(CURRENT, b"shared", WRITE_LT, 0, 0, 3)?;
    let unlock = unlock(CURRENT, 3);
    let free = free_stateid(CURRENT);
    let (root, export) = (raw(OP_PUTROOTFH, &[]), named(OP_LOOKUP, b"v000")?);
    let item = named(OP_LOOKUP, b"item")?;
    let cases: [(&str, Vec<&Output>, u32); 6] = [
        ("none established", vec![&free], BAD_STATE.0),
        ("an open stateid", vec![&open, &free], LOCKS_HELD.0),
        ("a held lock", vec![&open, &lock, &free], LOCKS_HELD.0),
        ("a released lock", vec![&open, &lock, &unlock, &free], 0),
        // The freed stateid stays current: a second FREE finds nothing.
        (
            "freed twice",
            vec![&open, &lock, &unlock, &free, &free],
            BAD_STATE.0,
        ),
        // A new filehandle clears it.
        (
            "a new filehandle",
            vec![&open, &lock, &unlock, &root, &export, &item, &free],
            BAD_STATE.0,
        ),
    ];
    for (label, ops, want) in cases {
        let got = f.at_all(&mut p, Place::Child(b"item"), &ops)?.status;
        assert_eq!(got, want, "{label}");
    }
    Ok(())
}

// RFC 8881 §18.11.4: LOCKT's denial names a conflicting range; length 2^64-1
// means "to end of file" (§18.10.3), so a finite conflict is narrowed to a
// range that still conflicts with the request, never reported as to EOF.
// Two writes merge into the range [0, 2^64-2]; byte 2^64-1 itself is free.
#[test]
fn lk_a_finite_lock_ending_below_the_maximum_is_never_reported_as_eof() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let (mut p, mut other) = (f.caller(true)?, f.caller(true)?);
    let open = open_item(&f, &mut p, b"a")?;
    let first = acquire(&f, &mut p, open, 0, 10)?;
    let merged = acquire(&f, &mut p, open, 10, MAX - 10)?;
    assert_eq!(merged[0], first[0] + 1);
    assert_eq!(other_of(merged), other_of(first));
    let probe = |p: &mut Peer, kind, offset, len| -> Result<Reply> {
        f.at(
            p,
            Place::Child(b"item"),
            &lock_test(kind, offset, len, b"b")?,
        )
    };
    let denied = probe(&mut other, READ_LT, 0, 1)?;
    assert_eq!(denied.status, DENIED.0);
    let (offset, length) = denial(&denied)?;
    assert_ne!(length, MAX);
    assert!(length > 0, "the range covers byte 0, which was asked about");
    assert_eq!(offset, 0);
    let last = probe(&mut other, READ_LT, MAX - 1, 1)?;
    assert_eq!(last.status, DENIED.0);
    assert_eq!(denial(&last)?, (MAX - 1, 1));
    // Byte 2^64-1 itself is free.
    assert_eq!(probe(&mut other, WRITE_LT, MAX, MAX)?.status, 0);
    Ok(())
}

// RFC 8881 §18.12.4: "If the area to be unlocked does not correspond exactly
// to a lock actually held by the lock-owner, the server may return the error
// NFS4ERR_LOCK_RANGE. This includes the case in which the area is not
// locked". So OK or LOCK_RANGE; either way the lock actually held is intact.
#[test]
fn lk_26_unlocking_an_unheld_range_is_ok_or_lock_range_and_changes_nothing() -> Result<()> {
    let f = Fixture::new()?;
    files(&f)?;
    let (mut holder, mut other) = (f.caller(true)?, f.caller(true)?);
    let open = open_item(&f, &mut holder, b"o")?;
    let lock = acquire(&f, &mut holder, open, 0, 10)?;
    let mut a = Output::default();
    a.words(&[OP_LOCKU, WRITE_LT, 0]);
    stateid_words(&mut a, lock);
    a.quad(20);
    a.quad(5);
    let got = f.at(&mut holder, Place::Child(b"item"), &a)?.status;
    assert!([0, LOCK_RANGE.0].contains(&got), "{got}");
    let probe = f.at(
        &mut other,
        Place::Child(b"item"),
        &lock_test(READ_LT, 0, 10, b"b")?,
    )?;
    assert_eq!(probe.status, DENIED.0, "the held lock vanished");
    assert!(denial(&probe)?.1 > 0);
    Ok(())
}
