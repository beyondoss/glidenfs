//! The stateid and byte-range kernels at the values the RFC names.

use glidenfs_kernels::{
    range::{Range, conflicts, denied, lowest_start, range, span, subtract},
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

/// Locks are indexed by their length class and first byte (§18.10.3 names a
/// lock by offset and length). A held lock that shares a byte with the one
/// asked for must not start below where its class is searched, or two owners
/// would hold the same byte. `mut_lowest_start_skips`.
#[test]
fn no_overlapping_range_starts_below_the_search() {
    let edges = [0_u64, 1, 2, 3, 4, 7, 8, 9, 100, u64::MAX - 1, u64::MAX];
    let all: Vec<Range> = edges
        .iter()
        .flat_map(|&lo| edges.iter().map(move |&hi| (lo, hi)))
        .filter(|(lo, hi)| lo <= hi)
        .map(|(lo, hi)| Range {
            lo,
            hi,
            write: true,
        })
        .collect();
    for &held in &all {
        let class = span(held);
        assert!(held.hi - held.lo <= class, "{held:?}");
        for &want in all.iter().filter(|w| w.lo <= held.hi && held.lo <= w.hi) {
            assert!(
                lowest_start(want, class) <= held.lo,
                "{held:?} under {want:?}"
            );
        }
    }
}
