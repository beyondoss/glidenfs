//! Who may use a listener (verify/isolation-design.md section 3.1). One
//! decision, one place: nothing else produces a [`Principal`].
//!
//! A listener holds one [`Grant`]. `Attested` names the peer addresses the
//! host guarantees on one host-owned per-tenant path (the address the
//! connection arrived on). Evidence of the other kind is denied. AUTH_SYS
//! bodies are client-asserted, so they never select a principal.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
// Verus proves every index below is in bounds (loop invariants).
#![allow(clippy::indexing_slicing)]
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The RPC credential flavor an RPC carried. The AUTH_SYS body never matters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flavor {
    /// AUTH_SYS (flavor 1).
    Sys,
}

/// What the server observed about the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    /// Nothing authenticated.
    Nothing,
    /// The local address the connection arrived on (the listener's path) and
    /// the transport peer address, both IPv4 as big-endian integers.
    Path {
        /// The address the connection arrived on.
        local: u32,
        /// The transport peer address.
        peer: u32,
    },
}

/// One listener's grant. Never empty in production: an empty set denies all.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Grant {
    /// The one host-owned path and the peers the host attests on it.
    Attested {
        /// The listener address the host assigned to this tenant alone.
        path: u32,
        /// The peers the host guarantees on that path.
        peers: Vec<u32>,
    },
}

/// The authenticated caller, byte-comparable and never parsed.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Principal {
    /// Attested transport peer.
    Peer(u32),
}

/// The admission verdict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Proceed as this principal.
    Admit(Principal),
    /// No reply bytes for the transport.
    Deny,
}

/// Whether the grant admits this evidence under this flavor.
pub open spec fn admits(grant: Grant, evidence: Evidence, flavor: Flavor) -> bool {
    match grant {
        Grant::Attested { path, peers } => match (evidence, flavor) {
            (Evidence::Path { local, peer }, Flavor::Sys) => local == path && peers@.contains(peer),
            _ => false,
        },
    }
}

/// An admitted principal is the evidence's own name or peer, nothing else.
pub open spec fn is_caller(decision: Decision, evidence: Evidence) -> bool {
    match (decision, evidence) {
        (Decision::Admit(Principal::Peer(who)), Evidence::Path { local, peer }) => who == peer,
        (Decision::Deny, _) => true,
        _ => false,
    }
}

/// The grant lists nobody.
pub open spec fn empty(grant: Grant) -> bool {
    match grant {
        Grant::Attested { peers, .. } => peers@.len() == 0,
    }
}

/// Evidence of the kind this grant uses, for an RPC of the flavor it uses.
pub open spec fn right_kind(grant: Grant, evidence: Evidence, flavor: Flavor) -> bool {
    match grant {
        Grant::Attested { .. } => evidence is Path && flavor is Sys,
    }
}

/// The evidence arrived on this grant's path.
pub open spec fn on_path(grant: Grant, evidence: Evidence) -> bool {
    match (grant, evidence) {
        (Grant::Attested { path, .. }, Evidence::Path { local, .. }) => local == path,
        _ => false,
    }
}

/// Whether two principals are the same caller.
pub open spec fn same_spec(a: Principal, b: Principal) -> bool {
    match (a, b) {
        (Principal::Peer(x), Principal::Peer(y)) => x == y,
    }
}

/// Byte-comparable principal equality.
pub fn same_principal(a: &Principal, b: &Principal) -> (r: bool)
    ensures r == same_spec(*a, *b),
{
    match (a, b) {
        (Principal::Peer(x), Principal::Peer(y)) => *x == *y,
    }
}

/// Whether `peer` is one of `peers`.
fn has_peer(peers: &[u32], peer: u32) -> (r: bool)
    ensures r == peers@.contains(peer),
{
    let mut i = 0;
    while i < peers.len()
        invariant
            i <= peers.len(),
            forall|j: int| 0 <= j < i ==> peers@[j] != peer,
        decreases peers.len() - i,
    {
        if peers[i] == peer {
            return true;
        }
        i += 1;
    }
    false
}

/// Admit a caller or deny it. Default deny: only the one evidence kind that
/// matches the grant and flavor, and a member of the grant, is admitted.
pub fn admit(grant: &Grant, evidence: Evidence, flavor: Flavor) -> (decision: Decision)
    ensures
        // (c) Frame: the verdict is this function of this one grant. No
        // other listener's grant, and no state, is an input.
        (decision is Admit) == admits(*grant, evidence, flavor),
        // (a) The admitted principal is the caller, and it is a member.
        is_caller(decision, evidence),
        // (b) Default deny: evidence of the wrong kind, another path and
        // an empty set all deny.
        (!right_kind(*grant, evidence, flavor)) ==> decision is Deny,
        (evidence is Path && !on_path(*grant, evidence)) ==> decision is Deny,
        empty(*grant) ==> decision is Deny,
        // (d) Liveness: every member with valid evidence is admitted.
        (right_kind(*grant, evidence, flavor) && admits(*grant, evidence, flavor))
            ==> decision is Admit,
{
    match grant {
        Grant::Attested { path, peers } => match (evidence, flavor) {
            (Evidence::Path { local, peer }, Flavor::Sys) => {
                let here = local == *path;
                if here && has_peer(peers.as_slice(), peer) {
                    Decision::Admit(Principal::Peer(peer))
                } else {
                    Decision::Deny
                }
            },
            _ => Decision::Deny,
        },
    }
}

/// Most connections one source address may hold open on any listener.
/// Linux `nconnect` opens up to 16 per mount, so 32 leaves a client two
/// mounts of headroom. A grant names up to 1,024 peers, so
/// without this one admitted peer could take all of an export's connections
/// (verify/isolation-design.md 3.3).
pub const CONNECTIONS_PER_SOURCE: usize = 32;

/// Connections per listener that have not yet made an authenticated RPC.
pub const PRE_AUTH_POOL: usize = 16;
/// Most of that pool one source address may hold. Taken before the pool.
pub const PRE_AUTH_PER_SOURCE: usize = 4;

/// Whether a source address already holding `from_source` pre-authentication
/// connections may hold one more.
pub fn may_preauth_from(from_source: usize) -> (ok: bool)
    ensures
        ok <==> from_source < PRE_AUTH_PER_SOURCE,
        // Liveness: a source holding nothing is accepted, and one that
        // closes a connection can open another.
        from_source == 0 ==> ok,
        from_source + 1 == PRE_AUTH_PER_SOURCE ==> ok,
{
    from_source < PRE_AUTH_PER_SOURCE
}

/// Whether the listener's pre-authentication pool, holding `in_pool`, has
/// room for one more.
pub fn may_preauth_pool(in_pool: usize) -> (ok: bool)
    ensures
        ok <==> in_pool < PRE_AUTH_POOL,
        in_pool == 0 ==> ok,
{
    in_pool < PRE_AUTH_POOL
}

/// Liveness: whatever one source address holds, within its cap, the pool
/// still has room for another address. Silence from one address cannot stop
/// any other from authenticating.
pub proof fn one_source_leaves_the_pool_room(held_by_source: nat)
    requires held_by_source <= PRE_AUTH_PER_SOURCE,
    ensures held_by_source < PRE_AUTH_POOL,
{
}

/// Whether one more connection may be accepted from a source address that
/// already holds `from_source` on this listener. An attested peer is one of
/// up to 64, so this and the per-export connection floors, not the grant,
/// bound what one address can hold.
pub fn may_connect(from_source: usize) -> (ok: bool)
    ensures
        ok <==> from_source < CONNECTIONS_PER_SOURCE,
        // Liveness: a source holding nothing is always accepted; a source
        // that closes one connection can open one again.
        from_source == 0 ==> ok,
        from_source + 1 == CONNECTIONS_PER_SOURCE ==> ok,
{
    from_source < CONNECTIONS_PER_SOURCE
}

/// The frame: members other than the caller never change the verdict.
/// Adding an address that is not the caller's to a grant leaves the
/// decision alone.
pub proof fn other_members_are_irrelevant(peers: Seq<u32>, extra: u32, peer: u32)
    requires extra != peer,
    ensures peers.push(extra).contains(peer) == peers.contains(peer),
{
    let longer = peers.push(extra);
    if longer.contains(peer) {
        let i = choose|i: int| 0 <= i < longer.len() && longer[i] == peer;
        if i == peers.len() as int {
            assert(longer[i] == extra);
        }
        assert(peers[i] == peer);
    }
    if peers.contains(peer) {
        let i = choose|i: int| 0 <= i < peers.len() && peers[i] == peer;
        assert(longer[i] == peers[i]);
    }
}

} // verus!
