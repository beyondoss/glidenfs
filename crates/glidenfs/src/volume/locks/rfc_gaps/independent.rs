//! Independent RFC 8881 locking tests (tests-lin lane). Expectations come
//! from the quoted sentences, written before the harness was read.
use super::*;
use crate::status::{DENIED, LOCK_RANGE};

const READ_LT: u32 = 1;
const WRITE_LT: u32 = 2;

// RFC 8881 §18.10.3: "If the server returns NFS4ERR_DENIED, the owner,
// offset, and length of a conflicting lock are returned." A conflicting lock
// has a non-zero length and overlaps the probe; a length of all-ones means
// "to end of file" (§18.10.3) so it may only be reported when the holder's
// lock really runs to the end of the file. Ranges that do not overlap do
// not conflict.
#[test]
fn lk_65_a_denial_names_a_conflicting_range_that_overlaps_the_probe() -> Result<()> {
    lab(|volume| {
        let mut holder = on(volume, 1, b"item")?;
        let open = open_as(&mut holder, b"o", 3)?;
        granted(
            &mut holder,
            12,
            &new_owner((WRITE_LT, 0, 10), open, (0, 0, 1), b"a")?,
        )?;
        let mut other = on(volume, 2, b"item")?;
        for (lo, len) in [(0u64, 1u64), (5, 3), (9, 100), (0, u64::MAX), (3, u64::MAX)] {
            let (st, out) = run(&mut other, 13, &probe((READ_LT, lo, len), 2, b"b")?);
            assert_eq!(st, Err(DENIED), "probe ({lo},{len})");
            let (d_lo, d_len) = denial(&out)?;
            assert!(d_len > 0, "denied length is zero for probe ({lo},{len})");
            assert_ne!(d_len, u64::MAX, "a finite lock was reported as to-EOF");
            let probe_end = lo.saturating_add(len);
            assert!(
                d_lo < probe_end && d_lo.saturating_add(d_len) > lo,
                "denied ({d_lo},{d_len}) does not overlap probe ({lo},{len})"
            );
        }
        for (lo, len) in [(10u64, 5u64), (100, 1), (10, u64::MAX)] {
            status(&mut other, 13, &probe((READ_LT, lo, len), 2, b"b")?)?;
        }
        Ok(())
    })
}

// RFC 8881 §18.12.4: "If the area to be unlocked does not correspond exactly
// to a lock actually held by the lock-owner, the server may return the error
// NFS4ERR_LOCK_RANGE. This includes the case in which the area is not
// locked". So OK or LOCK_RANGE; either way the lock actually held is intact.
#[test]
fn lk_26_unlocking_an_unheld_range_is_ok_or_lock_range_and_changes_nothing() -> Result<()> {
    lab(|volume| {
        let mut holder = on(volume, 1, b"item")?;
        let open = open_as(&mut holder, b"o", 3)?;
        let lock = granted(
            &mut holder,
            12,
            &new_owner((WRITE_LT, 0, 10), open, (0, 0, 1), b"a")?,
        )?;
        let got = status(&mut holder, 14, &unlock((WRITE_LT, 20, 5), 0, lock));
        assert!(got == Ok(()) || got == Err(LOCK_RANGE), "{got:?}");
        let mut other = on(volume, 2, b"item")?;
        let (st, out) = run(&mut other, 13, &probe((READ_LT, 0, 10), 2, b"b")?);
        assert_eq!(st, Err(DENIED), "the held lock vanished");
        assert!(denial(&out)?.1 > 0);
        Ok(())
    })
}
