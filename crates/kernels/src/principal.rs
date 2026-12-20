//! Which principal may act on a client record (RFC 8881 sections 18.35.4
//! and 18.36.4, and verify/isolation-design.md 3.2). Production and the
//! tests call these functions; nothing restates the table.
//!
//! The caller's principal comes from [`crate::admission`]. A record holds the
//! principal that established it. Comparing them is [`crate::admission::same_principal`].
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
// Verus proves every index below is in bounds (loop invariants), and its
// slice specs name `len()`, not `is_empty()`.
#![allow(clippy::indexing_slicing, clippy::len_zero)]
use vstd::prelude::*;

verus! {

/// What the server holds for the confirmed record with this client owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Held {
    /// The caller is the principal that established the record.
    pub same_principal: bool,
    /// The request carries the record's verifier.
    pub same_verifier: bool,
    /// The record has state (sessions, opens, locks) and an unexpired lease.
    pub live: bool,
}

/// The EXCHANGE_ID scenario (section 18.35.4 numbering in the variants).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exchange {
    /// Cases 1 and 4: add a new unconfirmed record, replacing the owner's
    /// unconfirmed one.
    New,
    /// Case 2: the retry or trunking probe gets the confirmed record's id.
    Reuse,
    /// Case 5: a restart by the same principal; a new unconfirmed record
    /// beside the confirmed one.
    Restart,
    /// Case 3, no live state: delete the old record and its state now, then
    /// add a new unconfirmed record.
    Replace,
    /// Case 3, live state: NFS4ERR_CLID_INUSE, nothing changes.
    InUse,
    /// Case 6: the update of an unchanged record.
    Update,
    /// Case 7: NFS4ERR_NOENT.
    NoEnt,
    /// Case 8: NFS4ERR_NOT_SAME.
    NotSame,
    /// Case 9: NFS4ERR_PERM, nothing changes.
    Perm,
}

/// Decide EXCHANGE_ID for a request that is (`update`) or is not an update
/// of a confirmed record, given the confirmed record for its owner, if any.
pub fn exchange(confirmed: Option<Held>, update: bool) -> (r: Exchange)
    ensures
        // The whole table, one row per result.
        r is New <==> (!update && confirmed is None),
        r is Reuse <==> (!update && confirmed is Some
            && confirmed->Some_0.same_principal && confirmed->Some_0.same_verifier),
        r is Restart <==> (!update && confirmed is Some
            && confirmed->Some_0.same_principal && !confirmed->Some_0.same_verifier),
        r is Replace <==> (!update && confirmed is Some
            && !confirmed->Some_0.same_principal && !confirmed->Some_0.live),
        r is InUse <==> (!update && confirmed is Some
            && !confirmed->Some_0.same_principal && confirmed->Some_0.live),
        r is NoEnt <==> (update && confirmed is None),
        r is NotSame <==> (update && confirmed is Some && !confirmed->Some_0.same_verifier),
        r is Perm <==> (update && confirmed is Some && confirmed->Some_0.same_verifier
            && !confirmed->Some_0.same_principal),
        r is Update <==> (update && confirmed is Some && confirmed->Some_0.same_verifier
            && confirmed->Some_0.same_principal),
        // Isolation: another principal never reuses, restarts, updates or
        // replaces a record that has live state.
        (confirmed is Some && !confirmed->Some_0.same_principal && confirmed->Some_0.live)
            ==> (r is InUse || r is NoEnt || r is NotSame || r is Perm),
        // No self-lockout: the owning principal is never refused for its
        // principal.
        (confirmed is Some && confirmed->Some_0.same_principal)
            ==> !(r is InUse || r is Perm || r is Replace),
{
    match confirmed {
        None => if update { Exchange::NoEnt } else { Exchange::New },
        Some(h) => if update {
            if !h.same_verifier {
                Exchange::NotSame
            } else if !h.same_principal {
                Exchange::Perm
            } else {
                Exchange::Update
            }
        } else if h.same_principal {
            if h.same_verifier { Exchange::Reuse } else { Exchange::Restart }
        } else {
            #[cfg(feature = "mut_principal_ignored")]
            return if h.same_verifier { Exchange::Reuse } else { Exchange::Restart };
            #[cfg(feature = "mut_replace_live")]
            return Exchange::Replace;
            if h.live { Exchange::InUse } else { Exchange::Replace }
        },
    }
}

/// CREATE_SESSION against a record established by `same_principal` or not
/// (section 18.36.4 phase 3, "Unsuccessful Confirmation"). Checked before the
/// sequence slot, so that a foreign principal can neither confirm a record
/// nor read a cached CREATE_SESSION reply.
pub fn create_session(same_principal: bool) -> (proceed: bool)
    ensures proceed == same_principal,
{
    #[cfg(feature = "mut_principal_ignored")]
    return true;
    same_principal
}

/// DESTROY_CLIENTID against a record established by `same_principal` or not
/// (RFC 8881 18.50.3, 15.1.6.4 "a principal that was not allowed to modify
/// that piece of state"). Checked before the busy test, so that a foreign
/// principal learns nothing about the record.
pub fn destroy_client(same_principal: bool) -> (proceed: bool)
    ensures proceed == same_principal,
{
    #[cfg(feature = "mut_principal_ignored")]
    return true;
    same_principal
}

/// Most unconfirmed records one export holds. They carry no state and
/// RFC 8881 18.35.4 lets a server drop one not confirmed within a lease, so a
/// full table drops one instead of refusing every later owner.
pub const PENDING_TOTAL: usize = 1024;

/// Whose unconfirmed record goes to make room for one more. `counts[i]` is
/// how many unconfirmed records principal `i` holds and `total` is their sum.
/// A table with room drops nothing. A full table drops one record of the
/// principal holding the most, so a flood by one principal sheds its own
/// records first and never a record of a principal that holds fewer.
pub fn pending_victim(counts: &[usize], total: usize) -> (victim: Option<usize>)
    ensures
        total < PENDING_TOTAL ==> victim is None,
        // Liveness: a full table always names someone to shed.
        (total >= PENDING_TOTAL && counts.len() > 0) ==> victim is Some,
        // The principal named holds at least as many as every other.
        victim is Some ==> (victim->Some_0 < counts.len() && forall|i: int|
            0 <= i < counts.len() ==> #[trigger] counts@[i] <= counts@[victim->Some_0 as int]),
{
    if total < PENDING_TOTAL || counts.len() == 0 {
        return None;
    }
    let mut best = 0;
    let mut i = 1;
    while i < counts.len()
        invariant
            1 <= i <= counts.len(),
            best < i,
            forall|j: int| 0 <= j < i ==> #[trigger] counts@[j] <= counts@[best as int],
        decreases counts.len() - i,
    {
        #[cfg(feature = "mut_pending_smallest")]
        let better = counts[i] < counts[best];
        #[cfg(not(feature = "mut_pending_smallest"))]
        let better = counts[i] > counts[best];
        if better {
            best = i;
        }
        i += 1;
    }
    Some(best)
}

} // verus!
