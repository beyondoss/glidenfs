//! LOCKT denial ranges (RFC 8881 §18.11).
use crate::{
    ops::{
        DELAY, LOCK_RANGE, MAX, Out, READ_LT, WRITE_LT, free_byte, granted, lock_new, lock_old,
        lockt, locku, open_fh,
    },
    server::Server,
    wire::{Client, How, Res, StateId},
};

// RFC 8881 §18.11.3: "If a conflicting lock exists, the owner, offset,
// length, and type of the conflicting lock are returned", and §18.11.4: only
// "if the server is unable to determine the exact offset and length" may it
// return the request's own. So a test against a lock of [10, 30) reports
// offset 10, length 20 whatever the tested range is, and a lock "to end of
// file" (length 2^64-1, §18.10.3) is reported as such.
#[test]
fn l1_a_conflict_reports_the_exact_range_of_the_lock_it_hit() -> Res<()> {
    let mut holder = Client::new(2)?;
    let mut tester = Client::new(2)?;
    let file = holder.open(3, 0, b"o", How::Create(b"f"))?;
    granted(lock_new(
        &mut holder,
        &file.fh,
        file.id,
        (WRITE_LT, 10, 20),
        b"a",
    ))?;
    granted(lock_new(
        &mut holder,
        &file.fh,
        file.id,
        (WRITE_LT, 50, MAX),
        b"b",
    ))?;
    open_fh(&mut tester, &file.fh, b"t")?;
    for (want, found) in [
        ((WRITE_LT, 0, 100), (10, 20)),
        ((READ_LT, 15, 1), (10, 20)),
        ((READ_LT, 29, 1), (10, 20)),
        ((READ_LT, 60, 5), (50, MAX)),
    ] {
        let got = lockt(&mut tester, &file.fh, want)?;
        assert_eq!(
            got,
            Out::Denied {
                lo: found.0,
                len: found.1
            },
            "LOCKT {want:?}"
        );
    }
    for clear in [(READ_LT, 0, 10), (WRITE_LT, 30, 20)] {
        assert_eq!(
            lockt(&mut tester, &file.fh, clear)?,
            Out::Free,
            "LOCKT {clear:?}"
        );
    }
    Ok(())
}

const PER_STATE: u64 = 4096;
const PER_EXPORT: u64 = 65_536;

/// One lock state of owner `name` holding `count` one-byte ranges two bytes
/// apart from `base`, the first of them `first` bytes long.
fn fill(
    c: &mut Client,
    file: &crate::wire::Open,
    name: &[u8],
    base: u64,
    count: u64,
    first: u64,
) -> Res<StateId> {
    let mut id = granted(lock_new(
        c,
        &file.fh,
        file.id,
        (WRITE_LT, base, first),
        name,
    ))?;
    for i in 1..count {
        id = granted(lock_old(c, &file.fh, id, (WRITE_LT, base + 2 * (i + 1), 1)))?;
    }
    Ok(id)
}

// ARCHITECTURE.md "Limits of this implementation": "An export can hold 4,096
// lock owners and 65,536 ranges, with up to 4,096 ranges per lock state.
// Splitting a range on partial LOCKU can require another entry. If that would
// exceed either range limit, the server preserves the old state and returns
// LOCK_RANGE", and a refused LOCK answers DELAY (RFC 8881 §15.2 lists both as
// non-conflict LOCK errors). So sixteen states of exactly 4,096 ranges are all
// granted, the 4,097th range of one state and a seventeenth state's first
// range are refused with DELAY, a LOCKU that would split a range into a
// 4,097th is refused with LOCK_RANGE and leaves the byte locked, and once one
// range is released the same split succeeds.
#[test]
fn l2_the_range_limits_are_exact_per_state_and_per_export() -> Res<()> {
    // An export of its own: the 65,536 ranges are the export's, and the other
    // tests' clients share the default one.
    let server = Server::single("mkstate-ranges", false)?;
    let mut c = server.client(0, b"ranges")?;
    let mut probe = server.client(0, b"probe")?;
    let file = c.open(3, 0, b"o", How::Create(b"f"))?;
    open_fh(&mut probe, &file.fh, b"p")?;
    let stride = 4 * PER_STATE;
    let first = fill(&mut c, &file, b"s0", 0, PER_STATE, 3)?;
    let mut states = vec![first];
    for s in 1..PER_EXPORT / PER_STATE {
        let name = format!("s{s}");
        states.push(fill(
            &mut c,
            &file,
            name.as_bytes(),
            s * stride,
            PER_STATE,
            1,
        )?);
    }
    let last = states.len() as u64 * stride;
    assert_eq!(
        lock_old(&mut c, &file.fh, states[0], (WRITE_LT, stride - 2, 1))?,
        Out::Status(DELAY),
        "the 4,097th range of one lock state"
    );
    assert_eq!(
        lock_new(&mut c, &file.fh, file.id, (WRITE_LT, last, 1), b"extra")?,
        Out::Status(DELAY),
        "a range past the export's 65,536"
    );
    assert!(
        free_byte(&mut probe, &file.fh, stride - 2)?,
        "refused range is locked"
    );
    assert_eq!(
        locku(&mut c, &file.fh, states[0], (1, 1))?,
        Out::Status(LOCK_RANGE),
        "a split into a 4,097th range"
    );
    assert!(
        !free_byte(&mut probe, &file.fh, 1)?,
        "the refused LOCKU unlocked the byte"
    );
    // Release a whole range of the same state; the split now fits.
    let freed = granted(locku(&mut c, &file.fh, states[0], (4, 2)))?;
    granted(locku(&mut c, &file.fh, freed, (1, 1)))?;
    assert!(
        free_byte(&mut probe, &file.fh, 1)?,
        "the split LOCKU kept the byte"
    );
    drop((c, probe));
    server.stop()?;
    Ok(())
}

// RFC 8881 §18.10.3 (the lock-owner "holds" a set of bytes, not a list of
// requests) and §9.5: bytes locked by one lock-owner in the same mode are one
// range however they were asked for. ARCHITECTURE.md bounds a lock state at
// 4,096 ranges, so covering 5,000 adjacent bytes one LOCK at a time, in any
// order, never exceeds it; adjacent bytes of different modes stay two ranges.
#[test]
fn l3_adjacent_locks_of_one_owner_and_mode_are_one_range() -> Res<()> {
    let mut c = Client::new(2)?;
    let mut probe = Client::new(2)?;
    let file = c.open(3, 0, b"o", How::Create(b"f"))?;
    open_fh(&mut probe, &file.fh, b"p")?;
    // Odd bytes first fill the state with 4,096 ranges; the even bytes then
    // fill the gaps from the top down, each joining its neighbours.
    let mut id = granted(lock_new(&mut c, &file.fh, file.id, (WRITE_LT, 1, 1), b"a"))?;
    for i in 1..PER_STATE {
        id = granted(lock_old(&mut c, &file.fh, id, (WRITE_LT, 2 * i + 1, 1)))?;
    }
    for i in (0..PER_STATE).rev() {
        id = granted(lock_old(&mut c, &file.fh, id, (WRITE_LT, 2 * i, 1)))?;
    }
    for byte in [0, 1, 4095, 8191] {
        assert!(!free_byte(&mut probe, &file.fh, byte)?, "byte {byte}");
    }
    assert!(free_byte(&mut probe, &file.fh, 8192)?);
    // Another mode is another range: alternating modes fill a fresh state.
    let mut id = granted(lock_new(
        &mut c,
        &file.fh,
        file.id,
        (READ_LT, 10_000, 1),
        b"m",
    ))?;
    for i in 1..PER_STATE {
        let mode = if i % 2 == 0 { READ_LT } else { WRITE_LT };
        id = granted(lock_old(&mut c, &file.fh, id, (mode, 10_000 + i, 1)))?;
    }
    assert_eq!(
        lock_old(&mut c, &file.fh, id, (READ_LT, 10_000 + PER_STATE, 1))?,
        Out::Status(DELAY),
        "the 4,097th range of alternating modes"
    );
    Ok(())
}

// RFC 8881 §9.5 / §18.10.3: a lock-owner "can span several opens"; its locks
// are the union over its lock states. A LOCK through one state over bytes the
// owner holds through another takes them over, and a later LOCKU of those bytes
// through the new state leaves them free: nothing is left behind on the other.
#[test]
fn l4_a_lock_owner_spanning_two_opens_has_one_set_of_bytes() -> Res<()> {
    let mut c = Client::new(2)?;
    let mut probe = Client::new(2)?;
    let first = c.open(3, 0, b"o1", How::Create(b"f"))?;
    let second = open_fh(&mut c, &first.fh, b"o2")?;
    open_fh(&mut probe, &first.fh, b"p")?;
    let one = granted(lock_new(
        &mut c,
        &first.fh,
        first.id,
        (WRITE_LT, 0, 10),
        b"same",
    ))?;
    let two = granted(lock_new(
        &mut c,
        &first.fh,
        second,
        (WRITE_LT, 20, 10),
        b"same",
    ))?;
    let two = granted(lock_old(&mut c, &first.fh, two, (WRITE_LT, 5, 20)))?;
    granted(locku(&mut c, &first.fh, two, (5, 20)))?;
    for byte in 5..25 {
        assert!(
            free_byte(&mut probe, &first.fh, byte)?,
            "byte {byte} left behind"
        );
    }
    for byte in [0, 4, 25, 29] {
        assert!(!free_byte(&mut probe, &first.fh, byte)?, "byte {byte}");
    }
    let _ = one;
    Ok(())
}
