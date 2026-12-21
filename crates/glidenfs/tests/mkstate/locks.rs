//! LOCKT denial ranges (RFC 8881 §18.11).
use crate::{
    ops::{MAX, Out, READ_LT, WRITE_LT, granted, lock_new, lockt, open_fh},
    wire::{Client, How, Res},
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
