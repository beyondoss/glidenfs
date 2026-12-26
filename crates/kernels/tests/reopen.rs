//! What becomes of an open the server would not let be reclaimed, against RFC
//! 8881 §§8.4.2.1 and 8.4.3, independent of the Verus proof.
use glidenfs_kernels::reopen::{Refused, reclaim_refused};

const NO_GRACE: u32 = 10033;
const RECLAIM_BAD: u32 = 10034;
const RECLAIM_CONFLICT: u32 = 10035;

#[test]
fn an_unlocked_open_the_server_will_not_reclaim_is_opened_again() {
    for status in [NO_GRACE, RECLAIM_BAD, RECLAIM_CONFLICT] {
        assert_eq!(reclaim_refused(status, false), Refused::Reopen, "{status}");
    }
}

/// §8.4.3: the range may be another's by now.
#[test]
fn a_locked_open_is_not_opened_again() {
    for status in [NO_GRACE, RECLAIM_BAD, RECLAIM_CONFLICT] {
        assert_eq!(reclaim_refused(status, true), Refused::Lost, "{status}");
    }
}

/// A file that is gone, or a caller who may no longer open it (NFS4ERR_STALE,
/// NFS4ERR_ACCESS, NFS4ERR_SHARE_DENIED), is not tried again.
#[test]
fn a_refusal_of_the_file_loses_the_open() {
    for status in [13, 70, 10015] {
        assert_eq!(reclaim_refused(status, false), Refused::Lost, "{status}");
    }
}
