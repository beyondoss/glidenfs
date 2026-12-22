//! Byte-range lock rows through COMPOUND that used to be unit tests of
//! `volume/locks.rs` (RFC 8881 §9.5, §18.10-18.12, §18.16.3, §18.38, §18.48).
//! Each test quotes the RFC text its expectation comes from.
use super::state_rows::ACCESS_BOTH;
use super::*;
use crate::status::{BAD_STATE, BAD_XDR, DENIED, LOCK_RANGE, SERVERFAULT, STALE};

const ITEM: &[u8] = b"item";
const READ_LT: u32 = 1;
/// RFC 8881 §18.16.3: the OPEN result flags of the OPEN reply.
const RESULT_FLAGS_AT: usize = 9;
/// OPEN4_RESULT_MAY_NOTIFY_LOCK and OPEN4_RESULT_LOCKTYPE_POSIX.
const MAY_NOTIFY_LOCK: u32 = 0x20;
const LOCKTYPE_POSIX: u32 = 0x4;
/// The per-lock-state range cap, `MAX_RANGES_PER_STATE` in volume/locks.rs.
const RANGES_PER_STATE: u64 = 4096;
const OP_REMOVE: u32 = 28;

fn lab() -> Result<Fixture> {
    let f = Fixture::new()?;
    fs::write(f.root.join("item"), b"")?;
    Ok(f)
}

fn open(f: &Fixture, p: &mut Peer, owner: &[u8]) -> Result<Stateid> {
    let reply = f.at(p, Place::Child(ITEM), &open_fh(ACCESS_BOTH, 0, owner)?)?;
    assert_eq!(reply.status, 0, "OPEN {owner:?}");
    reply.stateid()
}

/// LOCK by the lock-owner "shared" of `[lo, lo + len)` under `open`.
fn lock_under(
    f: &Fixture,
    p: &mut Peer,
    open: Stateid,
    kind: u32,
    lo: u64,
    len: u64,
) -> Result<Reply> {
    f.at(
        p,
        Place::Child(ITEM),
        &lock_new(open, b"shared", kind, 0, lo, len)?,
    )
}

fn locku(held: Stateid, lo: u64, len: u64) -> Output {
    let mut a = Output::default();
    a.words(&[OP_LOCKU, WRITE_LT, 0]);
    stateid_words(&mut a, held);
    a.quad(lo);
    a.quad(len);
    a
}

/// LOCKT of one byte by the lock-owner `owner`.
fn probe(f: &Fixture, p: &mut Peer, kind: u32, byte: u64, owner: &[u8]) -> Result<u32> {
    Ok(
        f.at(p, Place::Child(ITEM), &lock_test(kind, byte, 1, owner)?)?
            .status,
    )
}

// RFC 8881 §9.5 ("a lock-owner can hold locks under several opens") and
// §18.12.3 (LOCKU "removes the lock"): the bytes a lock-owner holds are one
// set whichever open stateid acquired them. Unlocking byte 3 through the
// first lock stateid also removes it from the second, and CLOSE of the second
// open releases what that open's lock state held.
#[test]
fn lk_last_change_wins_across_open_owners() -> Result<()> {
    let f = lab()?;
    let (mut p, mut q) = (f.caller(true)?, f.caller(true)?);
    let (a, b) = (open(&f, &mut p, b"a")?, open(&f, &mut p, b"b")?);
    let left = lock_under(&f, &mut p, a, WRITE_LT, 0, 10)?.stateid()?;
    let right = lock_under(&f, &mut p, b, READ_LT, 2, 4)?.stateid()?;
    assert_ne!([left[1], left[2], left[3]], [right[1], right[2], right[3]]);
    let other = |f: &Fixture, q: &mut Peer, kind, byte| probe(f, q, kind, byte, b"other");
    assert_eq!(other(&f, &mut q, READ_LT, 1)?, DENIED.0, "byte 1 is write");
    assert_eq!(other(&f, &mut q, READ_LT, 2)?, 0, "byte 2 became read");
    assert_eq!(other(&f, &mut q, WRITE_LT, 2)?, DENIED.0);
    assert_eq!(
        other(&f, &mut q, READ_LT, 6)?,
        DENIED.0,
        "byte 6 stays write"
    );
    assert_eq!(probe(&f, &mut p, WRITE_LT, 6, b"shared")?, 0, "own lock");

    // Unlocking byte 3 via the first stateid also removes the second's byte.
    let reply = f.at(&mut p, Place::Child(ITEM), &locku(left, 3, 1))?;
    assert_eq!(reply.status, 0, "LOCKU");
    assert_eq!(
        reply.stateid()?[0],
        left[0] + 1,
        "only the used one advances"
    );
    let tested = f.at(&mut p, Place::Child(ITEM), &test_stateid(&[right])?)?;
    assert_eq!(tested.words(), [1, 0], "the second stateid did not advance");
    assert_eq!(other(&f, &mut q, WRITE_LT, 3)?, 0);
    assert_eq!(other(&f, &mut q, WRITE_LT, 4)?, DENIED.0);

    assert_eq!(f.at(&mut p, Place::Child(ITEM), &close(b))?.status, 0);
    assert_eq!(
        other(&f, &mut q, WRITE_LT, 4)?,
        0,
        "the second open's range"
    );
    assert_eq!(other(&f, &mut q, READ_LT, 6)?, DENIED.0);
    Ok(())
}

// A LOCK past the bound is NFS4ERR_SERVERFAULT (RFC 8881 §15.1.1.6): waiting
// frees no range of the owner's own, so NFS4ERR_DELAY would never end.
// §18.12.4: an unlock that "does not correspond exactly to a lock actually
// held" may be NFS4ERR_LOCK_RANGE. A lock state with 4096 ranges cannot grow:
// the refused LOCK and LOCKU change nothing (the stateid does not advance and
// every range is still held), and a LOCK that merges two ranges makes room.
#[test]
fn lk_a_rejected_range_split_preserves_every_range_and_stateid() -> Result<()> {
    let f = lab()?;
    let (mut p, mut q) = (f.caller(true)?, f.caller(true)?);
    let (a, b) = (open(&f, &mut p, b"a")?, open(&f, &mut p, b"b")?);
    let mut state = lock_under(&f, &mut p, a, WRITE_LT, 0, 3)?.stateid()?;
    for i in 1..RANGES_PER_STATE {
        let reply = f.at(
            &mut p,
            Place::Child(ITEM),
            &lock_existing(state, WRITE_LT, 4 * i, 3),
        )?;
        assert_eq!(reply.status, 0, "range {i}");
        state = reply.stateid()?;
    }
    // Transferring the middle byte to the other open would split a range.
    let split = lock_under(&f, &mut p, b, WRITE_LT, 1, 1)?;
    assert_eq!(
        split.status, SERVERFAULT.0,
        "a transfer that splits a range"
    );
    // So would unlocking it.
    let cut = f.at(&mut p, Place::Child(ITEM), &locku(state, 1, 1))?;
    assert_eq!(cut.status, LOCK_RANGE.0, "an unlock that splits a range");
    for byte in [0, 1, 2, 4 * (RANGES_PER_STATE - 1)] {
        assert_eq!(
            probe(&f, &mut q, READ_LT, byte, b"other")?,
            DENIED.0,
            "{byte}"
        );
    }
    // Bridging two adjacent ranges makes room, and the stateid advanced once.
    let bridge = f.at(
        &mut p,
        Place::Child(ITEM),
        &lock_existing(state, WRITE_LT, 3, 1),
    )?;
    assert_eq!(bridge.status, 0, "bridge");
    let merged = bridge.stateid()?;
    assert_eq!(merged[0], state[0] + 1, "the refusals advanced nothing");
    let cut = f.at(&mut p, Place::Child(ITEM), &locku(merged, 1, 1))?;
    assert_eq!(cut.status, 0, "the same unlock now fits");
    assert_eq!(probe(&f, &mut q, READ_LT, 1, b"other")?, 0);
    assert_eq!(probe(&f, &mut q, READ_LT, 0, b"other")?, DENIED.0);
    Ok(())
}

// RFC 8881 §18.10.3, §18.11.3, §18.12.3: locktype4 is an XDR enum of the
// six values READ_LT..WRITEW_LT = 1..4 (READ_LT, WRITE_LT, READW_LT,
// WRITEW_LT); a value outside it does not decode (RFC 4506 §4.3): BADXDR.
#[test]
fn lk_an_out_of_range_locktype_is_an_xdr_error() -> Result<()> {
    let f = lab()?;
    let mut p = f.caller(true)?;
    let held = open(&f, &mut p, b"a")?;
    for kind in [0, 5, u32::MAX] {
        let mut unlock = locku(held, 0, 1);
        unlock.0.splice(4..8, kind.to_be_bytes());
        for (label, op) in [
            ("LOCK", lock_new(held, b"shared", kind, 0, 0, 1)?),
            ("LOCKT", lock_test(kind, 0, 1, b"shared")?),
            ("LOCKU", unlock),
        ] {
            let got = f.at(&mut p, Place::Child(ITEM), &op)?.status;
            assert_eq!(got, BAD_XDR.0, "{label} kind {kind}");
        }
    }
    Ok(())
}

// RFC 8881 §18.16.3: "OPEN4_RESULT_MAY_NOTIFY_LOCK ... the server may attempt
// CB_NOTIFY_LOCK"; the server never sends one, so the flag must be clear.
// OPEN4_RESULT_LOCKTYPE_POSIX says the server uses POSIX lock semantics.
#[test]
fn lk_open_does_not_advertise_a_callback_it_never_sends() -> Result<()> {
    let f = lab()?;
    let mut p = f.caller(true)?;
    let reply = f.at(&mut p, Place::Child(ITEM), &open_fh(ACCESS_BOTH, 0, b"a")?)?;
    assert_eq!(reply.status, 0);
    let flags = *reply.words().get(RESULT_FLAGS_AT).ok_or(BAD_XDR)?;
    assert_eq!(flags & MAY_NOTIFY_LOCK, 0, "OPEN4_RESULT_MAY_NOTIFY_LOCK");
    assert_eq!(flags & LOCKTYPE_POSIX, LOCKTYPE_POSIX, "LOCKTYPE_POSIX");
    Ok(())
}

// RFC 8881 §18.48.3: TEST_STATEID's argument is "stateid4 ts_stateids<>":
// a count that the following bytes cannot satisfy does not decode: BADXDR.
#[test]
fn st_test_stateid_with_a_count_the_arguments_cannot_satisfy_is_badxdr() -> Result<()> {
    let f = lab()?;
    let mut p = f.caller(true)?;
    for count in [u32::MAX, 1, 4] {
        let mut a = Output::default();
        a.words(&[OP_TEST_STATEID, count]);
        let got = f.at(&mut p, Place::Nothing, &a)?.status;
        assert_eq!(got, BAD_XDR.0, "count {count}");
    }
    Ok(())
}

// RFC 8881 §18.12.3, "removes the lock": for every write range [lo, hi] and
// every unlocked range [a, b] over eight bytes, exactly the bytes of the
// first that are outside the second stay locked.
#[test]
fn lk_unlocking_a_range_leaves_exactly_the_bytes_outside_it() -> Result<()> {
    const BYTES: u64 = 6;
    let f = lab()?;
    let (mut p, mut q) = (f.caller(true)?, f.caller(true)?);
    let mut round = 0;
    for lo in 0..BYTES {
        for hi in lo..BYTES {
            for a in 0..BYTES {
                for b in a..BYTES {
                    round += 1;
                    let open = open(&f, &mut p, format!("o{round}").as_bytes())?;
                    let state =
                        lock_under(&f, &mut p, open, WRITE_LT, lo, hi - lo + 1)?.stateid()?;
                    let cut = f.at(&mut p, Place::Child(ITEM), &locku(state, a, b - a + 1))?;
                    assert!(
                        [0, LOCK_RANGE.0].contains(&cut.status),
                        "{cut_status}",
                        cut_status = cut.status
                    );
                    for byte in 0..BYTES {
                        let held = (lo..=hi).contains(&byte) && !(a..=b).contains(&byte);
                        let got = probe(&f, &mut q, WRITE_LT, byte, b"other")?;
                        let want = if held { DENIED.0 } else { 0 };
                        assert_eq!(got, want, "[{lo},{hi}] minus [{a},{b}] byte {byte}");
                    }
                    assert_eq!(f.at(&mut p, Place::Child(ITEM), &close(open))?.status, 0);
                }
            }
        }
    }
    Ok(())
}

// RFC 8881 §18.25.3 (REMOVE of an open file) and §18.2.3 (CLOSE): the file's
// handle stays valid while any open remains, and is STALE after the last
// close, whichever of REMOVE and CLOSE runs last.
#[test]
fn st_the_handle_of_an_unlinked_file_goes_stale_with_its_last_close() -> Result<()> {
    let f = lab()?;
    let mut p = f.caller(true)?;
    let fh = f.handle_of(&mut p, ITEM)?;
    let held = open(&f, &mut p, b"closing")?;
    assert_eq!(
        f.at(&mut p, Place::Root, &named_remove()?)?.status,
        0,
        "REMOVE"
    );
    let alive = f.at(&mut p, Place::Handle(&fh), &getattr_change())?;
    assert_eq!(alive.status, 0, "an open file stays reachable");
    let closed = f.at(&mut p, Place::Handle(&fh), &close(held))?;
    assert_eq!(closed.status, 0, "CLOSE");
    let gone = f.at(&mut p, Place::Handle(&fh), &getattr_change())?;
    assert_eq!(gone.status, STALE.0, "the last close retires the handle");
    Ok(())
}

fn named_remove() -> Result<Output> {
    let mut a = Output::default();
    a.word(OP_REMOVE);
    a.opaque(ITEM)?;
    Ok(a)
}

// As above with REMOVE racing the last CLOSE from two connections: either
// order ends with the handle retired.
#[test]
fn st_an_unlink_racing_the_last_close_retires_the_handle() -> Result<()> {
    for round in 0..16 {
        let f = lab()?;
        let (mut p, mut q) = (f.caller(true)?, f.caller(true)?);
        let fh = f.handle_of(&mut p, ITEM)?;
        let held = open(&f, &mut p, b"closing")?;
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| -> Result<()> {
            let unlink = scope.spawn(|| -> Result<u32> {
                start.wait();
                Ok(f.at(&mut q, Place::Root, &named_remove()?)?.status)
            });
            start.wait();
            assert_eq!(f.at(&mut p, Place::Handle(&fh), &close(held))?.status, 0);
            match unlink.join() {
                Ok(status) => assert_eq!(status?, 0, "round {round}"),
                Err(_) => return Err(BAD_STATE),
            }
            Ok(())
        })?;
        let gone = f.at(&mut p, Place::Handle(&fh), &getattr_change())?;
        assert_eq!(gone.status, STALE.0, "round {round}");
    }
    Ok(())
}

/// The (offset, length) of the lock a denied LOCKT of one byte names.
fn denied_range(f: &Fixture, q: &mut Peer, byte: u64) -> Result<(u64, u64)> {
    let reply = f.at(
        q,
        Place::Child(ITEM),
        &lock_test(WRITE_LT, byte, 1, b"other")?,
    )?;
    assert_eq!(reply.status, DENIED.0, "byte {byte}");
    // The results after the setup: LOCKT's opcode and status, then LOCK4denied.
    let mut x = Input(reply.results.get(8..).ok_or(BAD_XDR)?);
    Ok((x.quad()?, x.quad()?))
}

// RFC 8881 §18.11.3: NFS4ERR_DENIED returns "the offset, length of the
// conflicting lock", and §18.11.4 lets the server name a range "it cannot
// name exactly": a length of 2^64-1 means "to end of file", so a finite range
// of 2^64-1 bytes cannot be named. The range of a lock that conflicts is
// named as it is held; to the end of the file as such; and for a lock of every
// byte but the last, the part of it that conflicts: from its start up to its
// last byte, or its last byte alone when that is where the request is.
#[test]
fn lk_a_denied_lock_names_the_range_that_conflicts() -> Result<()> {
    const EOF: u64 = u64::MAX;
    let f = lab()?;
    let (mut p, mut q) = (f.caller(true)?, f.caller(true)?);
    let a = open(&f, &mut p, b"a")?;
    lock_under(&f, &mut p, a, WRITE_LT, 10, 10)?;
    assert_eq!(denied_range(&f, &mut q, 12)?, (10, 10), "a finite range");
    let whole = lock_under(&f, &mut p, a, WRITE_LT, 40, EOF)?;
    assert_eq!(whole.status, 0, "to the end of the file");
    assert_eq!(denied_range(&f, &mut q, 45)?, (40, EOF), "to the end");

    // Every byte but the last: a range that can be held and not named.
    let f = lab()?;
    let (mut p, mut q) = (f.caller(true)?, f.caller(true)?);
    let a = open(&f, &mut p, b"a")?;
    let held = lock_under(&f, &mut p, a, WRITE_LT, 0, EOF)?;
    assert_eq!(held.status, 0, "every byte");
    let last = f.at(
        &mut p,
        Place::Child(ITEM),
        &locku(held.stateid()?, EOF, EOF),
    )?;
    assert_eq!(last.status, 0, "unlock of the last byte");
    assert_eq!(denied_range(&f, &mut q, 0)?, (0, EOF - 1), "from the start");
    assert_eq!(
        denied_range(&f, &mut q, EOF - 2)?,
        (0, EOF - 1),
        "before the end"
    );
    assert_eq!(
        denied_range(&f, &mut q, EOF - 1)?,
        (EOF - 1, 1),
        "at the end"
    );
    Ok(())
}

/// LOCK of `[lo, lo + len)` by the lock-owner `name` under `open`.
fn lock_as(
    f: &Fixture,
    p: &mut Peer,
    open: Stateid,
    name: &[u8],
    kind: u32,
    (lo, len): (u64, u64),
) -> Result<Reply> {
    f.at(
        p,
        Place::Child(ITEM),
        &lock_new(open, name, kind, 0, lo, len)?,
    )
}

// RFC 8881 §9.5 and §8.1: a lock-owner is the pair of a client and an
// owner name, and only the locks of the same lock-owner on the same file are
// "one set whichever open acquired them"; another lock-owner's locks are its
// own. A READ lock taken over bytes another lock-owner also holds READ (the
// same client under another name, or another client under the same name)
// leaves that owner's range alone, so when the first owner unlocks, the
// bytes stay locked by the other.
#[test]
fn lk_a_lock_changes_only_the_bytes_of_its_own_lock_owner() -> Result<()> {
    let f = lab()?;
    let (mut p, mut q, mut r) = (f.caller(true)?, f.caller(true)?, f.caller(true)?);
    let (a, other) = (open(&f, &mut p, b"a")?, open(&f, &mut q, b"q")?);
    // The same client, another lock-owner name.
    lock_as(&f, &mut p, a, b"stranger", READ_LT, (0, 10))?.stateid()?;
    let mine = lock_as(&f, &mut p, a, b"shared", READ_LT, (2, 2))?.stateid()?;
    let cut = f.at(&mut p, Place::Child(ITEM), &locku(mine, 2, 2))?;
    assert_eq!(cut.status, 0, "LOCKU");
    assert_eq!(
        probe(&f, &mut r, WRITE_LT, 3, b"probe")?,
        DENIED.0,
        "same client"
    );
    // Another client, the same lock-owner name.
    lock_as(&f, &mut q, other, b"shared", READ_LT, (100, 10))?.stateid()?;
    let mine = lock_as(&f, &mut p, a, b"shared", READ_LT, (102, 2))?.stateid()?;
    let cut = f.at(&mut p, Place::Child(ITEM), &locku(mine, 102, 2))?;
    assert_eq!(cut.status, 0, "LOCKU");
    assert_eq!(
        probe(&f, &mut r, WRITE_LT, 103, b"probe")?,
        DENIED.0,
        "same name"
    );
    Ok(())
}

// RFC 8881 §9.5: "the lock-owner is the pair of clientid and owner": locks of
// different lock-owners of one client on the same bytes conflict, and so do
// those of one name held by two clients.
#[test]
fn lk_lock_owners_of_one_client_and_names_of_two_clients_conflict() -> Result<()> {
    let f = lab()?;
    let (mut p, mut q) = (f.caller(true)?, f.caller(true)?);
    let (a, other) = (open(&f, &mut p, b"a")?, open(&f, &mut q, b"q")?);
    let held = lock_as(&f, &mut p, a, b"x", WRITE_LT, (0, 10))?;
    assert_eq!(held.status, 0, "LOCK x");
    let same_client = lock_as(&f, &mut p, a, b"y", WRITE_LT, (5, 10))?;
    assert_eq!(
        same_client.status, DENIED.0,
        "another lock-owner of the client"
    );
    let same_name = lock_as(&f, &mut q, other, b"x", WRITE_LT, (5, 10))?;
    assert_eq!(
        same_name.status, DENIED.0,
        "the same name of another client"
    );
    Ok(())
}

// A LOCK that would pass a lock state's bound is NFS4ERR_SERVERFAULT (RFC 8881
// §15.1.1.6); one that stays within it is granted. A lock-owner whose
// bytes are held under two opens keeps up to 4096 ranges under either: the
// lock that leaves 4096 ranges under the other open is granted, one more is
// refused.
#[test]
fn lk_a_sibling_may_hold_exactly_the_range_limit() -> Result<()> {
    let f = lab()?;
    let mut p = f.caller(true)?;
    let (a, b) = (open(&f, &mut p, b"a")?, open(&f, &mut p, b"b")?);
    let mut state = lock_under(&f, &mut p, a, WRITE_LT, 0, 3)?.stateid()?;
    for i in 1..RANGES_PER_STATE - 1 {
        let reply = f.at(
            &mut p,
            Place::Child(ITEM),
            &lock_existing(state, WRITE_LT, 4 * i, 3),
        )?;
        assert_eq!(reply.status, 0, "range {i}");
        state = reply.stateid()?;
    }
    let split = lock_under(&f, &mut p, b, WRITE_LT, 1, 1)?;
    assert_eq!(split.status, 0, "4096 ranges are allowed");
    let more = lock_under(&f, &mut p, b, WRITE_LT, 5, 1)?;
    assert_eq!(more.status, SERVERFAULT.0, "4097 are not");
    Ok(())
}

// The ranges of all lock-owners together are bounded: 65,536 are held, one
// more is not, and a full table answers NFS4ERR_SERVERFAULT (RFC 8881
// §15.1.1.6). Fifteen lock-owners hold 4096 ranges each; one more holds some
// under one open and has them split by a lock under another until the total is
// exactly the limit, which is granted, and then one over it, which is not.
#[test]
fn lk_all_ranges_together_stop_at_the_limit() -> Result<()> {
    let f = lab()?;
    let mut p = f.caller(true)?;
    let (a, b) = (open(&f, &mut p, b"a")?, open(&f, &mut p, b"b")?);
    for owner in 1..16u64 {
        let name = format!("owner{owner}");
        let base = owner << 20;
        let mut state = lock_as(&f, &mut p, a, name.as_bytes(), WRITE_LT, (base, 3))?.stateid()?;
        for i in 1..RANGES_PER_STATE {
            let at = f.at(
                &mut p,
                Place::Child(ITEM),
                &lock_existing(state, WRITE_LT, base + 4 * i, 3),
            )?;
            assert_eq!(at.status, 0, "owner {owner} range {i}");
            state = at.stateid()?;
        }
    }
    let mut state = lock_under(&f, &mut p, a, WRITE_LT, 0, 3)?.stateid()?;
    for i in 1..RANGES_PER_STATE - 2 {
        let at = f.at(
            &mut p,
            Place::Child(ITEM),
            &lock_existing(state, WRITE_LT, 4 * i, 3),
        )?;
        assert_eq!(at.status, 0, "range {i}");
        state = at.stateid()?;
    }
    // 61,440 + 4094 held; the split leaves 4095 here and 1 there: 65,536.
    let exactly = lock_under(&f, &mut p, b, WRITE_LT, 1, 1)?;
    assert_eq!(exactly.status, 0, "exactly the limit");
    // One more split: 4096 here and 2 there: 65,538.
    let over = lock_under(&f, &mut p, b, WRITE_LT, 5, 1)?;
    assert_eq!(over.status, SERVERFAULT.0, "over the limit");
    Ok(())
}
