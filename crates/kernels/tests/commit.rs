//! Independently derived from RFC 8881 tables 12 and 14 and RFC 5662.
use glidenfs_kernels::commit::storage_error;

const ALLOWED: [u32; 19] = include!("../../../verify/fixtures/commit-errors.in");

#[test]
fn storage_failures_stay_within_commit_errors() {
    // All Linux errno values and NFSv4.1 status codes, plus a non-enum extreme.
    for code in (0..=u32::from(u16::MAX)).chain([u32::MAX]) {
        assert!(ALLOWED.contains(&storage_error(code, false)));
        assert_eq!(storage_error(code, true), 5);
    }
    for code in [5, 13, 21, 70, 10006, 10008, 10029, 10083] {
        assert_eq!(storage_error(code, false), code);
    }
    assert_eq!(storage_error(1, false), 13);
    assert_eq!(storage_error(0, false), 10006);
}

#[test]
fn only_an_observed_flush_may_cover_an_outstanding_commit() {
    use glidenfs_kernels::commit::{Batch, Target, select};
    for taken in [0, 1, u64::MAX - 1, u64::MAX] {
        for target in [Target::Empty, Target::Waiting(taken)] {
            assert_eq!(select(target, taken, false), Batch::Sync);
            assert_eq!(
                select(target, taken, true),
                Batch::Detach(taken.wrapping_add(1))
            );
        }
        for target in [Target::InFlight, Target::Waiting(taken.wrapping_sub(1))] {
            for dirty in [false, true] {
                assert_eq!(select(target, taken, dirty), Batch::Covered);
            }
        }
    }
}
