//! What becomes of a call, decided from what came back. No I/O.
use glidenfs_wire::{
    status::{
        BAD_SESSION, CONN_NOT_BOUND_TO_SESSION, DEAD_SESSION, DELAY, FALSE_RETRY, GRACE,
        MISORDERED, RETRY_UNCACHED_REP, STALE_CLIENT,
    },
    xdr::Status,
};

/// Whether running a request twice is harmless.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Reading.
    Repeatable,
    /// Writing the same bytes to the same place: harmless alone, but a second
    /// run would undo what another client did after the first. The server is
    /// asked to keep the reply, and it runs again only once that is lost.
    Write,
    /// A second run would answer or do something else: create, remove,
    /// rename, link, open, lock.
    Once,
}

impl Class {
    /// Whether it may run twice when nothing else will do.
    pub(super) fn repeatable(self) -> bool {
        self != Self::Once
    }

    /// Whether the server is to keep the reply.
    pub(super) fn kept(self) -> bool {
        self != Self::Repeatable
    }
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
    /// It did, and the change in it ran. Only the attributes asked for after
    /// it are put off: a file with a name in a folder lent to another may be.
    Changed,
}

/// How far a slot is taken back: more processes than ever die in a row while
/// the server cannot be reached.
const FURTHEST: u16 = 4096;

/// How a request's sequence relates to the one it was first sent under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// Unchanged.
    AsSent,
    /// This many less: the server said MISORDERED each time.
    Back(u16),
    /// One more again: another request ran under the earlier one.
    Forward,
}

/// The next step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Next {
    /// Hand the reply to the caller.
    Finish,
    /// Reconnect and send the same bytes under the same sequence.
    Reconnect,
    /// Later, send the same bytes under the same sequence.
    ResendLater,
    /// The request did not run: send it again, later, under the next sequence.
    AgainLater,
    /// It ran and the reply was not kept: a repeatable request runs again.
    Again,
    /// The server expects the sequence before this one: the request that had
    /// it never arrived.
    StepBack,
    /// After stepping back the server said FALSE_RETRY: another request ran
    /// under that sequence, and this one did not. Send it under the next.
    StepForward,
    /// The server no longer has the session.
    Recover,
    /// It ran and the reply was not kept: a repeatable request runs again.
    Unknown,
}

pub(super) fn next(seen: Seen, class: Class, step: Step) -> Next {
    // It ran, and its reply was not kept.
    let uncached = match class {
        Class::Repeatable | Class::Write => Next::Again,
        Class::Once => Next::Unknown,
    };
    match seen {
        Seen::Nothing => Next::Reconnect,
        // Every error RFC 8881 §15.2 lists for SEQUENCE (§18.46.3).
        Seen::Refused(status) => match status {
            DELAY => Next::ResendLater,
            // Each process that died with a request that never arrived left the
            // server one more behind. Going back comes to the one it expects
            // before any that it has run.
            MISORDERED if step != Step::Forward && step != Step::Back(FURTHEST) => Next::StepBack,
            // What ran under the sequence stepped back to was not this
            // request: it was still on its way when this one was refused.
            FALSE_RETRY if matches!(step, Step::Back(_)) => Next::StepForward,
            // A new connection is associated with the session by its first
            // request (§2.10.3.1: the client asks for SP4_NONE).
            CONN_NOT_BOUND_TO_SESSION => Next::Reconnect,
            // The session or the client is gone. STALE_CLIENTID is not on
            // SEQUENCE's list and means the same.
            BAD_SESSION | DEAD_SESSION | STALE_CLIENT => Next::Recover,
            RETRY_UNCACHED_REP => uncached,
            // The request is one this server will not take (BADSLOT, BADXDR,
            // too big and the like): it would be refused again.
            _ => Next::Finish,
        },
        Seen::Changed => Next::Finish,
        // §8.4.2.1: GRACE and DELAY say the operation did not happen.
        Seen::Ran(DELAY | GRACE) => Next::AgainLater,
        // §18.46.4: the operation that returns it was not performed.
        Seen::Ran(DEAD_SESSION) => Next::Recover,
        Seen::Ran(RETRY_UNCACHED_REP) => uncached,
        Seen::Ran(_) => Next::Finish,
    }
}

/// Whether a request may be sent again under a new session. `unanswered`: an
/// earlier transmission got no answer, so the server that is gone may have
/// run it.
pub(super) fn may_repeat(class: Class, unanswered: bool) -> bool {
    class.repeatable() || !unanswered
}

#[cfg(test)]
mod tests {
    use super::*;
    use glidenfs_wire::status::{
        BAD_HIGH_SLOT, BAD_XDR, BADSLOT, DENIED, NOENT, OK, REP_TOO_BIG, REP_TOO_BIG_TO_CACHE,
        REQ_TOO_BIG, SEQUENCE_POS, TOO_MANY_OPS,
    };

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
            (Seen::Refused(DEAD_SESSION), Once, Next::Recover),
            (Seen::Refused(STALE_CLIENT), Once, Next::Recover),
            (Seen::Ran(DEAD_SESSION), Once, Next::Recover),
            (
                Seen::Refused(CONN_NOT_BOUND_TO_SESSION),
                Once,
                Next::Reconnect,
            ),
            (Seen::Refused(RETRY_UNCACHED_REP), Once, Next::Unknown),
            (Seen::Refused(RETRY_UNCACHED_REP), Repeatable, Next::Again),
            (Seen::Refused(BADSLOT), Once, Next::Finish),
            (Seen::Refused(BAD_HIGH_SLOT), Once, Next::Finish),
            (Seen::Refused(BAD_XDR), Once, Next::Finish),
            (Seen::Refused(REP_TOO_BIG), Once, Next::Finish),
            (Seen::Refused(REP_TOO_BIG_TO_CACHE), Once, Next::Finish),
            (Seen::Refused(REQ_TOO_BIG), Once, Next::Finish),
            (Seen::Refused(SEQUENCE_POS), Once, Next::Finish),
            (Seen::Refused(TOO_MANY_OPS), Once, Next::Finish),
            (Seen::Refused(FALSE_RETRY), Once, Next::Finish),
            (Seen::Ran(GRACE), Once, Next::AgainLater),
            (Seen::Ran(DELAY), Repeatable, Next::AgainLater),
            (Seen::Ran(RETRY_UNCACHED_REP), Once, Next::Unknown),
            (Seen::Ran(RETRY_UNCACHED_REP), Repeatable, Next::Again),
            (Seen::Ran(DENIED), Once, Next::Finish),
            (Seen::Ran(NOENT), Repeatable, Next::Finish),
            (Seen::Ran(OK), Once, Next::Finish),
        ] {
            let next = next(seen, class, Step::AsSent);
            assert_eq!(next, expected, "{seen:?} {class:?}");
        }
        // Only after a step back does FALSE_RETRY say that another request ran
        // under the sequence.
        for (refused, step, expected) in [
            (MISORDERED, Step::Back(1), Next::StepBack),
            (MISORDERED, Step::Back(FURTHEST), Next::Finish),
            (MISORDERED, Step::Forward, Next::Finish),
            (FALSE_RETRY, Step::Back(1), Next::StepForward),
            (FALSE_RETRY, Step::Forward, Next::Finish),
        ] {
            assert_eq!(next(Seen::Refused(refused), Once, step), expected);
        }
        // Only a request that may have run and is not repeatable is in doubt.
        assert!(may_repeat(Once, false) && may_repeat(Repeatable, true));
        assert!(!may_repeat(Once, true));
    }
}
