//! RFC 8881 §8.3 and §8.4.3, courtesy clients. A client whose lease lapsed
//! while it held state stays a courtesy client: it keeps its state until
//! another client's request conflicts with it, the hold time runs out, or
//! the pool of courtesy clients needs room.
//!
//! §8.3: "If the client ID's lease has expired when the server receives a
//! SEQUENCE operation, the server MAY renew the lease; this depends on
//! whether any state was revoked as a result of the client's failure to
//! renew the lease before expiration."
//!
//! §8.4.3: "the server may free all locks held for the client or it may
//! allow the lock state to remain for a considerable period, subject to the
//! constraint that if a request for a conflicting lock is made, locks
//! associated with an expired lease do not prevent such a conflicting lock
//! from being granted but MUST be revoked as necessary so as to avoid
//! interfering with such conflicting requests."
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
// Verus proves every index below is in bounds (loop invariants), and its
// slice specs name `len()`, not `is_empty()`.
#![allow(clippy::indexing_slicing, clippy::len_zero)]
use vstd::prelude::*;

verus! {

/// Longest a client keeps state after its lease lapsed, in seconds (24 h).
/// §8.4.3 bounds it only as "a considerable period".
pub const MAX_HOLD: u64 = 86_400;

/// Where a client's lease stands. `since` is when the lease lapsed.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Standing {
    /// The lease is current, or the client holds nothing worth keeping.
    Active,
    /// The lease lapsed `since` seconds after the server started and the
    /// client's state was kept.
    Courtesy { since: u64 },
    /// The client was discarded. Nothing leaves this standing.
    Expired,
}

/// What happened to a client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// The lease lapsed at `at`. `room` says whether the pool of courtesy
    /// clients could take one more.
    Lapse { at: u64, room: bool },
    /// A SEQUENCE succeeded on the client's session (§18.46.3).
    Renewed,
    /// Another client's request conflicts with this client's state.
    Conflict,
    /// Time passed: the periodic scan ran.
    Tick,
}

/// What the caller does with the client's state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Nothing,
    /// Keep the state and the pool slot.
    Keep,
    /// Return to service with exactly the state held, nothing dropped.
    Resume,
    /// Revoke the state in conflict and let the request go ahead.
    Revoke,
    /// The state stays and the conflicting request is refused.
    Deny,
    /// Drop the client and all its state.
    Discard,
}

/// The new standing and what to do about it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Outcome {
    pub standing: Standing,
    pub action: Action,
}

/// Whether a hold that began at `since` has used up `MAX_HOLD` by `now`.
pub open spec fn aged(since: u64, now: u64) -> bool {
    now as int >= since as int + MAX_HOLD as int
}

/// Seconds of hold left at `now`; the ranking of the liveness lemma.
pub open spec fn remaining(since: u64, now: u64) -> int {
    if aged(since, now) { 0 } else { since as int + MAX_HOLD as int - now as int }
}

/// Liveness (fairness axiom: the periodic scan runs at least once after
/// `since + MAX_HOLD`, which the registry schedules): the hold left falls as
/// time passes and is zero once the cap is reached, so a courtesy client does
/// not outlive the cap.
pub proof fn hold_ends(since: u64, earlier: u64, later: u64)
    requires earlier < later, !aged(since, earlier),
    ensures remaining(since, later) < remaining(since, earlier),
{
}

/// One transition. `now` is seconds since the server started.
pub fn step(standing: Standing, event: Event, now: u64) -> (out: Outcome)
    ensures
        // §8.4.3: a courtesy client's state never blocks a conflicting
        // request. It is revoked as necessary and the request proceeds.
        (standing is Courtesy && event is Conflict)
            ==> (out.action is Revoke && out.standing == standing),
        standing is Courtesy ==> !(out.action is Deny),
        // An active client's state blocks, as before.
        (standing is Active && event is Conflict)
            ==> (out.action is Deny && out.standing is Active),
        // No state past the cap: a tick at or after `since + MAX_HOLD`
        // discards, and a courtesy client that survives a tick is within it.
        (standing is Courtesy && event is Tick && aged(standing->Courtesy_since, now))
            ==> (out.standing is Expired && out.action is Discard),
        (standing is Courtesy && event is Tick && !aged(standing->Courtesy_since, now))
            ==> (out.standing == standing && out.action is Keep),
        // Resume restores exactly the state it held: it returns the client to
        // service and names no revocation or discard.
        (standing is Courtesy && event is Renewed)
            ==> (out.standing is Active && out.action is Resume),
        // A lapse takes a pool slot when there is room and discards when not.
        (standing is Active && event is Lapse && event->Lapse_room)
            ==> (out.standing == (Standing::Courtesy { since: event->Lapse_at })
                && out.action is Keep),
        (standing is Active && event is Lapse && !event->Lapse_room)
            ==> (out.standing is Expired && out.action is Discard),
        // A second lapse changes nothing.
        (standing is Courtesy && event is Lapse)
            ==> (out.standing == standing && out.action is Keep),
        // Expired is final.
        standing is Expired ==> (out.standing is Expired && out.action is Nothing),
{
    #[cfg(feature = "mut_courtesy_blocks_conflict")]
    match standing {
        Standing::Courtesy { .. } => match event {
            Event::Conflict => return Outcome { standing, action: Action::Deny },
            _ => {},
        },
        _ => {},
    }
    #[cfg(feature = "mut_courtesy_never_ages")]
    match standing {
        Standing::Courtesy { .. } => match event {
            Event::Tick => return Outcome { standing, action: Action::Keep },
            _ => {},
        },
        _ => {},
    }
    #[cfg(feature = "mut_courtesy_resume_discards")]
    match standing {
        Standing::Courtesy { .. } => match event {
            Event::Renewed => {
                return Outcome { standing: Standing::Expired, action: Action::Discard };
            },
            _ => {},
        },
        _ => {},
    }
    match standing {
        Standing::Expired => Outcome { standing, action: Action::Nothing },
        Standing::Active => match event {
            Event::Lapse { at, room } => {
                if room {
                    Outcome { standing: Standing::Courtesy { since: at }, action: Action::Keep }
                } else {
                    Outcome { standing: Standing::Expired, action: Action::Discard }
                }
            },
            Event::Renewed | Event::Tick => Outcome { standing, action: Action::Nothing },
            Event::Conflict => Outcome { standing, action: Action::Deny },
        },
        Standing::Courtesy { since } => match event {
            Event::Lapse { .. } => Outcome { standing, action: Action::Keep },
            Event::Renewed => Outcome { standing: Standing::Active, action: Action::Resume },
            Event::Conflict => Outcome { standing, action: Action::Revoke },
            Event::Tick => {
                if now >= since && now - since >= MAX_HOLD {
                    Outcome { standing: Standing::Expired, action: Action::Discard }
                } else {
                    Outcome { standing, action: Action::Keep }
                }
            },
        },
    }
}

/// The courtesy client to expire when the pool is full: the one whose lease
/// lapsed first. `since[i]` is when courtesy client `i` lapsed. The first of
/// equal ones wins, so the caller lists existing clients before a newcomer.
pub fn oldest(since: &[u64]) -> (victim: Option<usize>)
    ensures
        since.len() == 0 <==> victim is None,
        // Liveness: a full pool always names someone to expire.
        victim is Some ==> (victim->Some_0 < since.len() && forall|i: int|
            0 <= i < since.len() ==> since@[victim->Some_0 as int] <= #[trigger] since@[i]),
{
    if since.len() == 0 {
        return None;
    }
    let mut best = 0;
    let mut i = 1;
    while i < since.len()
        invariant
            1 <= i <= since.len(),
            best < i,
            forall|j: int| 0 <= j < i ==> since@[best as int] <= #[trigger] since@[j],
        decreases since.len() - i,
    {
        #[cfg(feature = "mut_courtesy_newest")]
        let better = since[i] > since[best];
        #[cfg(not(feature = "mut_courtesy_newest"))]
        let better = since[i] < since[best];
        if better {
            best = i;
        }
        i += 1;
    }
    Some(best)
}

} // verus!
