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

/// Decide for a confirmed client after checking the deadline and storage fence.
pub fn admit(record: Option<Kind>, complete: bool, pending: bool, waiting: bool, reclaim: bool)
    -> (result: Admission)
    ensures
        result is Reclaim <==> (reclaim && !complete && pending && record == Some(Kind::Eligible)),
        result is NoGrace <==> (reclaim && (complete || !pending || record != Some(Kind::Eligible))),
        result is Wait <==> (!reclaim && (!complete || waiting)),
        result is First <==> (!reclaim && complete && !waiting && record == Some(Kind::Participant)),
        result is Ordinary <==> (!reclaim && complete && !waiting && record == Some(Kind::Eligible)),
        result is Inconsistent <==> (!reclaim && complete && !waiting && record is None),
{
    if reclaim {
        if !complete && pending && matches!(record, Some(Kind::Eligible)) {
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
