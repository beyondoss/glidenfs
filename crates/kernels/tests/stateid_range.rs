//! The stateid and byte-range kernels at the values the RFC names.

use glidenfs_kernels::{
    range::{Range, conflicts, denied, range, subtract},
    stateid::{Seqid, check, next},
};

/// RFC 8881 §8.2.2: zero means current; lower is OLD_STATEID, greater
/// BAD_STATEID; past NFS4_UINT32_MAX "one (not zero) is the next seqid value".
#[test]
fn a_seqid_is_current_old_or_bad() {
    let table = [
        (0, 7, Seqid::Current),
        (7, 7, Seqid::Current),
        (6, 7, Seqid::Old),
        (8, 7, Seqid::Bad),
        (u32::MAX, 1, Seqid::Old),
        (1, u32::MAX, Seqid::Bad),
    ];
    for (sent, current, want) in table {
        assert_eq!(check(sent, current), want, "{sent} against {current}");
    }
    assert_eq!(next(u32::MAX), 1);
}

/// RFC 8881 §18.10.3: "The server MUST return NFS4ERR_INVAL" for a zero
/// length, or when "the sum of length and offset exceeds NFS4_UINT64_MAX"
/// for a length other than all ones, which runs to end of file.
#[test]
fn ranges_follow_the_wire_rules() {
    let r = |offset, length| range(offset, length, true).map(|r| (r.lo, r.hi));
    assert_eq!(r(0, 0), None);
    assert_eq!(r(2, u64::MAX - 1), None);
    assert_eq!(r(10, u64::MAX), Some((10, u64::MAX)));
    assert_eq!(r(0, 4), Some((0, 3)));
    let held = |lo, hi, write| Range { lo, hi, write };
    assert!(!conflicts(held(0, 3, true), held(4, 7, true)));
    assert!(conflicts(held(0, 3, false), held(3, 3, true)));
    assert!(!conflicts(held(0, 3, false), held(0, 3, false)));
    assert_eq!(
        subtract(held(0, 9, true), held(3, 5, false)),
        (Some(held(0, 2, true)), Some(held(6, 9, true)))
    );
    // A finite range as long as "to end of file" is reported in part.
    let whole = held(0, u64::MAX - 1, true);
    assert_eq!(denied(whole, held(0, 0, true)), (0, u64::MAX - 1));
}
