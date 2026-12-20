//! Independent RFC 8881 locking tests (tests-lin lane). Expectations come
//! from the quoted sentences, written before the harness was read.
use super::*;
use crate::status::{DENIED, LOCK_RANGE};

const READ_LT: u32 = 1;
const WRITE_LT: u32 = 2;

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
