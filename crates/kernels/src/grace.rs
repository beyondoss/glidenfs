//! Eligibility to reclaim and admission of new state during server restart.
use vstd::prelude::*;

verus! {

/// The on-disk record for one client incarnation. Preserve the V2 discriminants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    /// Wait for this client at restart, without granting reclaim authority.
    Participant = 0,
    /// This incarnation may reclaim while it is pending.
    Eligible = 1,
}

/// A decision while holding the recovery book lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// No reclaim authority for this request.
    NoGrace,
    /// Ordinary state cannot be granted yet.
    Wait,
    /// A completed client must have a durable record.
    Inconsistent,
    /// Reclaim under the lock and extend grace only on success.
    Reclaim,
    /// Durably promote before publishing the first new state.
    First,
    /// Ordinary state for an already eligible client.
    Ordinary,
}

/// A completed client with recovered state can retain its authority after
/// expiry. Completing alone never promotes a participant.
pub fn completion(previous: Option<Kind>, has_state: bool) -> (record: Kind)
    ensures
        record is Eligible <==> (previous == Some(Kind::Eligible) || (previous is None && has_state)),
        previous == Some(Kind::Participant) ==> record is Participant,
{
    match previous {
        Some(k) => k,
        None if has_state => Kind::Eligible,
        None => Kind::Participant,
    }
}

/// The outcome of a client's RECLAIM_COMPLETE (RFC 8881 18.51.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    /// First global completion: the client's reclaim window closes.
    Done,
    /// A second one: NFS4ERR_COMPLETE_ALREADY.
    Already,
}

/// Decide a global RECLAIM_COMPLETE from whether the client already sent one.
pub fn complete(already: bool) -> (result: Completion)
    ensures
        result is Already <==> already,
{
    #[cfg(feature = "mut_complete_twice")]
    {
        return Completion::Done;
    }
    if already {
        Completion::Already
    } else {
        Completion::Done
    }
}

/// Completing removes one record from the set of clients grace waits for, so
/// grace ends once every pending client completes or is withdrawn at the
/// deadline: the ranking is the size of that set.
pub proof fn completion_ranks(pending: Set<int>, record: int)
    requires
        pending.contains(record),
    ensures
        pending.remove(record).len() < pending.len(),
{
    broadcast use vstd::set::group_set_lemmas;
}

/// Decide for a confirmed client after checking the deadline and storage fence.
pub fn admit(record: Option<Kind>, complete: bool, pending: bool, waiting: bool, reclaim: bool)
    -> (result: Admission)
    ensures
        reclaim && complete ==> result is NoGrace,
        result is Reclaim <==> (reclaim && !complete && pending && record == Some(Kind::Eligible)),
        result is NoGrace <==> (reclaim && (complete || !pending || record != Some(Kind::Eligible))),
        result is Wait <==> (!reclaim && (!complete || waiting)),
        result is First <==> (!reclaim && complete && !waiting && record == Some(Kind::Participant)),
        result is Ordinary <==> (!reclaim && complete && !waiting && record == Some(Kind::Eligible)),
        result is Inconsistent <==> (!reclaim && complete && !waiting && record is None),
{
    let open = !complete;
    #[cfg(feature = "mut_reclaim_after_complete")]
    let open = true;
    if reclaim {
        if open && pending && matches!(record, Some(Kind::Eligible)) {
            Admission::Reclaim
        } else {
            Admission::NoGrace
        }
    } else if !complete || waiting {
        Admission::Wait
    } else {
        match record {
            Some(Kind::Eligible) => Admission::Ordinary,
            Some(Kind::Participant) => Admission::First,
            None => Admission::Inconsistent,
        }
    }
}

}
