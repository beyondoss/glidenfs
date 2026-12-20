//! RECLAIM_COMPLETE and reclaim admission against RFC 8881 18.51.3 and
//! 18.16.3, independent of the Verus proof. Run with `mut_complete_twice` or
//! `mut_reclaim_after_complete` to see each rule go red.
use glidenfs_kernels::grace::{Admission, Completion, Kind, Request, Standing, admit, complete};

#[test]
fn second_global_reclaim_complete_is_complete_already() {
    assert_eq!(complete(false), Completion::Done);
    assert_eq!(complete(true), Completion::Already);
}

#[test]
fn no_reclaim_is_accepted_after_the_clients_reclaim_complete() {
    for record in [None, Some(Kind::Participant), Some(Kind::Eligible)] {
        for pending in [false, true] {
            for waiting in [false, true] {
                assert_eq!(
                    admit(
                        Standing {
                            record,
                            complete: true,
                            pending,
                            waiting,
                        },
                        Request::Reclaim,
                    ),
                    Admission::NoGrace,
                    "{record:?} pending {pending} waiting {waiting}"
                );
            }
        }
    }
}

#[test]
fn an_eligible_pending_client_reclaims_only_before_completing() {
    let before = admit(
        Standing {
            record: Some(Kind::Eligible),
            complete: false,
            pending: true,
            waiting: true,
        },
        Request::Reclaim,
    );
    assert_eq!(before, Admission::Reclaim);
}
