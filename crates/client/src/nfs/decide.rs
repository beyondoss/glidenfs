//! What becomes of a call, decided from what came back. No I/O.
use glidenfs_wire::{
    status::{BAD_SESSION, DELAY, GRACE, MISORDERED, OK, RETRY_UNCACHED_REP, STALE_CLIENT},
    xdr::Status,
};

/// Whether running a request twice is harmless.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Reading, or writing the same bytes to the same place.
    Repeatable,
    /// A second run would answer or do something else: create, remove,
    /// rename, link, open, lock.
    Once,
}

/// What came back from one transmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Seen {
    /// Nothing: the connection failed.
    Nothing,
    /// SEQUENCE did not accept the request.
    Refused(Status),
    /// It did, and the COMPOUND ended with this status.
    Ran(Status),
}

/// The next step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Next {
    /// Hand the reply to the caller.
    Finish,
    /// Reconnect and send the same bytes under the same sequence.
    Reconnect,
    /// Wait, then send the same bytes under the same sequence.
    ResendLater,
    /// Wait, then send the request under the next sequence.
    AgainLater,
    /// The server expects the sequence before this one: the request that had
    /// it never arrived.
    StepBack,
    /// The server no longer has the session.
    Recover,
    /// It ran and the reply was not kept: a repeatable request runs again.
    Unknown,
}

pub(super) fn next(seen: Seen, class: Class) -> Next {
    match seen {
        Seen::Nothing => Next::Reconnect,
        Seen::Refused(DELAY) => Next::ResendLater,
        Seen::Refused(MISORDERED) => Next::StepBack,
        Seen::Refused(BAD_SESSION | STALE_CLIENT) => Next::Recover,
        // §8.4.2.1: GRACE and DELAY say the operation did not happen.
        Seen::Ran(DELAY | GRACE) => Next::AgainLater,
        Seen::Ran(RETRY_UNCACHED_REP) => match class {
            Class::Repeatable => Next::AgainLater,
            Class::Once => Next::Unknown,
        },
        Seen::Refused(OK) | Seen::Refused(_) | Seen::Ran(_) => Next::Finish,
    }
}

/// Whether a request may be sent again under a new session. `unanswered`: an
/// earlier transmission got no answer, so the server that is gone may have
/// run it.
pub(super) fn may_repeat(class: Class, unanswered: bool) -> bool {
    class == Class::Repeatable || !unanswered
}

#[cfg(test)]
mod tests {
    use super::*;
    use glidenfs_wire::status::{DENIED, NOENT};

    /// A table of RFC 8881 §2.10.6 and §8.4.2: a unit test, as no server can
    /// be made to say most of these on demand.
    #[test]
    fn what_came_back_decides_the_next_step() {
        use Class::{Once, Repeatable};
        for (seen, class, expected) in [
            (Seen::Nothing, Once, Next::Reconnect),
            (Seen::Refused(DELAY), Once, Next::ResendLater),
            (Seen::Refused(MISORDERED), Once, Next::StepBack),
            (Seen::Refused(BAD_SESSION), Once, Next::Recover),
            (Seen::Ran(GRACE), Once, Next::AgainLater),
            (Seen::Ran(DELAY), Repeatable, Next::AgainLater),
            (Seen::Ran(RETRY_UNCACHED_REP), Once, Next::Unknown),
            (Seen::Ran(RETRY_UNCACHED_REP), Repeatable, Next::AgainLater),
            (Seen::Ran(DENIED), Once, Next::Finish),
            (Seen::Ran(NOENT), Repeatable, Next::Finish),
            (Seen::Ran(OK), Once, Next::Finish),
        ] {
            assert_eq!(next(seen, class), expected, "{seen:?} {class:?}");
        }
        // Only a request that may have run and is not repeatable is in doubt.
        assert!(may_repeat(Once, false) && may_repeat(Repeatable, true));
        assert!(!may_repeat(Once, true));
    }
}
