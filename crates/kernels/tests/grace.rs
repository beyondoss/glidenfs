//! RECLAIM_COMPLETE and reclaim admission against RFC 8881 18.51.3 and
//! 18.16.3, independent of the Verus proof. Run with `mut_complete_twice` or
//! `mut_reclaim_after_complete` to see each rule go red.
use glidenfs_kernels::grace::{
    Admission, Completion, Io, Kind, Place, Request, Standing, Under, admit, complete, forfeit, io,
    place, reclaim_needed,
};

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

// RFC 8881 18.46.3: "Until the client sends a global RECLAIM_COMPLETE, every
// SEQUENCE operation will return SEQ4_STATUS_RESTART_RECLAIM_NEEDED." Only a
// client with reclaim authority has anything to reclaim. Run with
// `mut_reclaim_flag_never` or `mut_reclaim_flag_after_complete` to see it red.
#[test]
fn restart_reclaim_needed_is_exactly_an_eligible_pending_client_before_completing() {
    for record in [None, Some(Kind::Participant), Some(Kind::Eligible)] {
        for complete in [false, true] {
            for pending in [false, true] {
                for waiting in [false, true] {
                    let who = Standing {
                        record,
                        complete,
                        pending,
                        waiting,
                    };
                    assert_eq!(
                        reclaim_needed(who),
                        record == Some(Kind::Eligible) && pending && !complete,
                        "{who:?}"
                    );
                }
            }
        }
    }
}

// RFC 8881 8.4.3 edge condition 1: after the server grants a conflicting lock
// for B, "the server must reject a reclaim from client A with NFS4ERR_NO_GRACE".
// A's record, however it stood, must then admit no reclaim and must still be
// there for grace to wait on. Run with `mut_forfeit_keeps_authority` to see it
// red.
#[test]
fn a_forfeited_record_admits_no_reclaim_and_stays() {
    for before in [None, Some(Kind::Participant), Some(Kind::Eligible)] {
        let after = forfeit(before);
        assert_eq!(after.is_some(), before.is_some(), "{before:?}");
        for pending in [false, true] {
            for waiting in [false, true] {
                let who = Standing {
                    record: after,
                    complete: false,
                    pending,
                    waiting,
                };
                assert_eq!(
                    admit(who, Request::Reclaim),
                    Admission::NoGrace,
                    "{before:?} pending {pending} waiting {waiting}"
                );
            }
        }
        assert_eq!(forfeit(after), after, "forfeit is final");
    }
}

// RFC 8881 8.4.2.1: "the server must reject READ and WRITE operations ... with
// an error of NFS4ERR_GRACE, unless it can guarantee that these may be done
// safely". Safe under an open or lock stateid held in grace; never refused
// once grace is over. Run with `mut_grace_no_state_runs` or
// `mut_grace_held_waits` to see it red.
#[test]
fn io_waits_in_grace_exactly_when_it_runs_under_no_held_state() {
    for (waiting, under, expected) in [
        (true, Under::State, Io::Run),
        (true, Under::NoState, Io::Wait),
        (false, Under::State, Io::Run),
        (false, Under::NoState, Io::Run),
    ] {
        assert_eq!(io(waiting, under), expected, "{waiting} {under:?}");
    }
}

/// §8.4.3: the book records the clients that may reclaim. A place is one an
/// owner holds already or a free one; else it is waited for only while grace
/// may still give one up. `mut_place_overfills` turns this red.
#[test]
fn a_full_book_gives_a_new_owner_no_place() {
    // (held, known, unclaimed, limit) and the verdict.
    for (held, known, unclaimed, limit, verdict) in [
        (0, false, false, 1, Place::Take),
        (1, false, false, 2, Place::Take),
        (2, true, false, 2, Place::Take),
        (2, true, true, 2, Place::Take),
        (2, false, true, 2, Place::Wait),
        (2, false, false, 2, Place::Full),
        (3, false, false, 2, Place::Full),
    ] {
        assert_eq!(
            place(held, known, unclaimed, limit),
            verdict,
            "{held} of {limit}, known {known}, unclaimed {unclaimed}"
        );
    }
}
