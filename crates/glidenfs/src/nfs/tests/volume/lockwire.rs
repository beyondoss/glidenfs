//! Byte-range lock rows through COMPOUND that used to be unit tests of
//! `volume/locks.rs` (RFC 8881 §9.5, §18.10-18.12, §18.16.3, §18.38, §18.48).
//! Each test quotes the RFC text its expectation comes from.
use super::state_rows::ACCESS_BOTH;
use super::*;
use crate::status::{BAD_STATE, BAD_XDR, DELAY, DENIED, LOCK_RANGE, STALE};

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

// RFC 8881 §18.10.4: "NFS4ERR_DELAY" asks the client to retry later, and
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
    assert_eq!(split.status, DELAY.0, "a transfer that splits a range");
    // So would unlocking it; waiting cannot help a single owner.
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
