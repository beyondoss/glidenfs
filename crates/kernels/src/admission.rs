//! Who may use a listener (verify/isolation-design.md section 3.1). One
//! decision, one place: nothing else produces a [`Principal`].
//!
//! A listener holds one [`Grant`]. `Krb5i` names the machine principals
//! allowed to complete an RPCSEC_GSS context. `Attested` names the peer
//! addresses the host guarantees on one host-owned per-tenant path (the
//! address the connection arrived on). Evidence of the other kind, or an
//! RPC credential flavor the grant does not use, is denied. AUTH_SYS
//! bodies are client-asserted, so they never select a principal.
//!
//! A `Krb5i` grant also names which RPCSEC_GSS services the export accepts
//! (RFC 2203 §5, RFC 8881 §§2.2.1.1.1.1, 2.6.3.1). A server must implement
//! krb5, krb5i and krb5p, but each export chooses which it accepts. A call
//! under a service the export refuses is not an RPC error: session operations
//! still work and every operation that sets the current filehandle answers
//! NFS4ERR_WRONGSEC unless SECINFO or SECINFO_NO_NAME follows, which lists
//! exactly the accepted services. The default accepts integrity and privacy
//! and refuses authentication only. [`judge`] is the one decision for every
//! call, so who may call and how are never two parallel checks.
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
    /// RPCSEC_GSS (flavor 6).
    Gss,
}

/// What the server observed about the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence<'a> {
    /// Nothing authenticated.
    Nothing,
    /// The exported source name of a completed GSS context.
    Name(&'a [u8]),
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
    /// Exported GSS names of the machine principals.
    Krb5i {
        /// Permitted machine principals.
        principals: Vec<Vec<u8>>,
        /// The RPCSEC_GSS services this export accepts.
        services: Services,
    },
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
    /// Exported GSS source name.
    Gss(Vec<u8>),
    /// Attested transport peer.
    Peer(u32),
}

/// The admission verdict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Proceed as this principal.
    Admit(Principal),
    /// No reply bytes for the transport, a uniform reject for GSS.
    Deny,
}

/// RFC 2203 §5: rpc_gss_svc_none (krb5).
pub const NONE: u32 = 1;
/// RFC 2203 §5: rpc_gss_svc_integrity (krb5i).
pub const INTEGRITY: u32 = 2;
/// RFC 2203 §5: rpc_gss_svc_privacy (krb5p).
pub const PRIVACY: u32 = 3;

/// The services one export accepts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Services {
    pub none: bool,
    pub integrity: bool,
    pub privacy: bool,
}

impl Services {
    /// Integrity and privacy.
    pub fn standard() -> (s: Services)
        ensures
            !s.allows(NONE) && s.allows(INTEGRITY) && s.allows(PRIVACY),
    {
        Services { none: false, integrity: true, privacy: true }
    }

    /// True when the export accepts at least one service.
    pub open spec fn nonempty(self) -> bool {
        self.none || self.integrity || self.privacy
    }

    /// Only the three defined services are ever accepted, and only if enabled.
    pub open spec fn allows(self, service: u32) -> bool {
        (service == NONE && self.none) || (service == INTEGRITY && self.integrity) || (service
            == PRIVACY && self.privacy)
    }

    /// The decision production calls for every GSS DATA call.
    pub fn accepts(self, service: u32) -> (b: bool)
        ensures
            b == self.allows(service),
            // No service number outside RFC 2203's three is accepted.
            b ==> service == NONE || service == INTEGRITY || service == PRIVACY,
            // An export that accepts nothing refuses everything.
            !self.nonempty() ==> !b,
    {
        (service == NONE && self.none) || (service == INTEGRITY && self.integrity) || (service
            == PRIVACY && self.privacy)
    }
}

/// Whether `name` is one of `names`.
pub open spec fn has_name(names: Seq<Vec<u8>>, name: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < names.len() && (#[trigger] names[i])@ == name
}

/// Whether the grant admits this evidence under this flavor.
pub open spec fn admits(grant: Grant, evidence: Evidence, flavor: Flavor) -> bool {
    match grant {
        Grant::Krb5i { principals, .. } => match (evidence, flavor) {
            (Evidence::Name(name), Flavor::Gss) => has_name(principals@, name@),
            _ => false,
        },
        Grant::Attested { path, peers } => match (evidence, flavor) {
            (Evidence::Path { local, peer }, Flavor::Sys) => local == path && peers@.contains(peer),
            _ => false,
        },
    }
}

/// An admitted principal is the evidence's own name or peer, nothing else.
pub open spec fn is_caller(decision: Decision, evidence: Evidence) -> bool {
    match (decision, evidence) {
        (Decision::Admit(Principal::Gss(who)), Evidence::Name(name)) => who@ == name@,
        (Decision::Admit(Principal::Peer(who)), Evidence::Path { local, peer }) => who == peer,
        (Decision::Deny, _) => true,
        _ => false,
    }
}

/// The grant lists nobody.
pub open spec fn empty(grant: Grant) -> bool {
    match grant {
        Grant::Krb5i { principals, .. } => principals@.len() == 0,
        Grant::Attested { peers, .. } => peers@.len() == 0,
    }
}

/// Evidence of the kind this grant uses, for an RPC of the flavor it uses.
pub open spec fn right_kind(grant: Grant, evidence: Evidence, flavor: Flavor) -> bool {
    match grant {
        Grant::Krb5i { .. } => evidence is Name && flavor is Gss,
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

/// Byte-for-byte equality.
fn same(a: &[u8], b: &[u8]) -> (r: bool)
    ensures r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

/// An owned copy of `a`.
fn copy(a: &[u8]) -> (v: Vec<u8>)
    ensures v@ == a@,
{
    let mut v = Vec::new();
    let mut i = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            v@ == a@.take(i as int),
        decreases a.len() - i,
    {
        v.push(a[i]);
        assert(a@.take((i + 1) as int) =~= a@.take(i as int).push(a@[i as int]));
        i += 1;
    }
    assert(a@.take(a.len() as int) =~= a@);
    v
}

/// Whether two principals are the same caller.
pub open spec fn same_spec(a: Principal, b: Principal) -> bool {
    match (a, b) {
        (Principal::Gss(x), Principal::Gss(y)) => x@ == y@,
        (Principal::Peer(x), Principal::Peer(y)) => x == y,
        _ => false,
    }
}

/// Byte-comparable principal equality. A GSS name never equals a peer.
pub fn same_principal(a: &Principal, b: &Principal) -> (r: bool)
    ensures r == same_spec(*a, *b),
{
    match (a, b) {
        (Principal::Gss(x), Principal::Gss(y)) => same(x.as_slice(), y.as_slice()),
        (Principal::Peer(x), Principal::Peer(y)) => *x == *y,
        _ => false,
    }
}

/// Whether `name` is one of `names`.
fn member(names: &[Vec<u8>], name: &[u8]) -> (r: bool)
    ensures r == has_name(names@, name@),
{
    let mut i = 0;
    while i < names.len()
        invariant
            i <= names.len(),
            forall|j: int| 0 <= j < i ==> (#[trigger] names@[j])@ != name@,
        decreases names.len() - i,
    {
        if same(names[i].as_slice(), name) {
            return true;
        }
        i += 1;
    }
    false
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
pub fn admit(grant: &Grant, evidence: Evidence<'_>, flavor: Flavor) -> (decision: Decision)
    ensures
        // (c) Frame: the verdict is this function of this one grant. No
        // other listener's grant, and no state, is an input.
        (decision is Admit) == admits(*grant, evidence, flavor),
        // (a) The admitted principal is the caller, and it is a member.
        is_caller(decision, evidence),
        // (b) Default deny: an AUTH_SYS RPC on a Kerberos grant, a GSS RPC
        // on an attested one, evidence of the wrong kind, another path and
        // an empty set all deny.
        (!right_kind(*grant, evidence, flavor)) ==> decision is Deny,
        (grant is Attested && evidence is Path && !on_path(*grant, evidence)) ==> decision is Deny,
        empty(*grant) ==> decision is Deny,
        // (d) Liveness: every member with valid evidence is admitted.
        (right_kind(*grant, evidence, flavor) && admits(*grant, evidence, flavor))
            ==> decision is Admit,
{
    match grant {
        Grant::Krb5i { principals, .. } => match (evidence, flavor) {
            (Evidence::Name(name), Flavor::Gss) => {
                #[cfg(feature = "mut_admit_any_name")]
                return Decision::Admit(Principal::Gss(copy(name)));
                if member(principals.as_slice(), name) {
                    Decision::Admit(Principal::Gss(copy(name)))
                } else {
                    Decision::Deny
                }
            },
            _ => Decision::Deny,
        },
        Grant::Attested { path, peers } => match (evidence, flavor) {
            (Evidence::Path { local, peer }, Flavor::Sys) => {
                #[cfg(feature = "mut_admit_any_path")]
                let here = true;
                #[cfg(not(feature = "mut_admit_any_path"))]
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

/// What a call gets: a caller outside the grant is denied, a member calling
/// under a service the export refuses gets WRONGSEC on filehandle operations,
/// any other member call proceeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// Uniform reject (RFC 2203 §5.2.3.1), never an oracle for the grant.
    Deny,
    /// Run the call; each put-filehandle operation answers NFS4ERR_WRONGSEC.
    Wrongsec,
    /// Run the call.
    Allow,
}

/// Whether the grant refuses calls under this RPCSEC_GSS service. An attested
/// grant carries no GSS service: AUTH_SYS has none.
pub open spec fn refuses_service(grant: Grant, service: u32) -> bool {
    match grant {
        Grant::Krb5i { services, .. } => !services.allows(service),
        Grant::Attested { .. } => false,
    }
}

/// Whether the grant admits this evidence (the exec form of [`admits`]).
fn admitted(grant: &Grant, evidence: Evidence<'_>, flavor: Flavor) -> (b: bool)
    ensures b == admits(*grant, evidence, flavor),
{
    match grant {
        Grant::Krb5i { principals, .. } => match (evidence, flavor) {
            (Evidence::Name(name), Flavor::Gss) => member(principals.as_slice(), name),
            _ => false,
        },
        Grant::Attested { path, peers } => match (evidence, flavor) {
            (Evidence::Path { local, peer }, Flavor::Sys) => {
                local == *path && has_peer(peers.as_slice(), peer)
            },
            _ => false,
        },
    }
}

/// The decision production calls for every call on a context or connection
/// already established: who may call, and under which service. It allocates
/// nothing, so it costs a membership scan per call.
pub fn judge(grant: &Grant, evidence: Evidence<'_>, flavor: Flavor, service: u32) -> (v: Verdict)
    ensures
        // Default deny, exactly as [`admit`].
        (v is Deny) == !admits(*grant, evidence, flavor),
        // A member under a refused service is never allowed.
        (v is Wrongsec) == (admits(*grant, evidence, flavor) && refuses_service(*grant, service)),
        (v is Allow) == (admits(*grant, evidence, flavor) && !refuses_service(*grant, service)),
        // (d) Liveness: a member under an accepted service is allowed.
        (admits(*grant, evidence, flavor) && !refuses_service(*grant, service)) ==> v is Allow,
        // Only the three services of RFC 2203 §5 are allowed on a Kerberos grant.
        (grant is Krb5i && v is Allow) ==> (service == NONE || service == INTEGRITY || service
            == PRIVACY),
{
    if !admitted(grant, evidence, flavor) {
        return Verdict::Deny;
    }
    #[cfg(feature = "mut_judge_ignores_service")]
    return Verdict::Allow;
    match grant {
        Grant::Krb5i { services, .. } => {
            if services.accepts(service) {
                Verdict::Allow
            } else {
                Verdict::Wrongsec
            }
        },
        Grant::Attested { .. } => Verdict::Allow,
    }
}

/// The services a SECINFO answer lists: exactly those the grant accepts, or
/// `None` for a grant that has no GSS service.
pub fn offered(grant: &Grant) -> (s: Option<Services>)
    ensures
        match (grant, s) {
            (Grant::Krb5i { services, .. }, Some(offered)) => offered == *services,
            (Grant::Attested { .. }, None) => true,
            _ => false,
        },
{
    match grant {
        Grant::Krb5i { services, .. } => Some(*services),
        Grant::Attested { .. } => None,
    }
}

/// Most GSS contexts one export keeps negotiating at once.
pub const NEGOTIATING_PER_EXPORT: usize = 16;
/// Most of those one source address may hold.
pub const NEGOTIATING_PER_SOURCE: usize = 4;

/// Most connections one source address may hold open on any listener.
/// Linux `nconnect` opens up to 16 per mount, so 32 leaves a client two
/// mounts of headroom. A grant names up to 64 peers or principals, so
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
    #[cfg(feature = "mut_preauth_source_unbounded")]
    return true;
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

/// Most GSS contexts one export keeps, established or negotiating.
pub const CONTEXTS_PER_EXPORT: usize = 64;
/// Most established contexts one principal may hold on an export. A grant
/// names up to 64 principals, so without this one member could hold every
/// context and no other member could establish.
pub const ESTABLISHED_PER_PRINCIPAL: usize = 8;

/// Whether a principal already holding `held` established contexts on this
/// export may complete another.
pub fn may_establish(held: usize) -> (ok: bool)
    ensures
        ok <==> held < ESTABLISHED_PER_PRINCIPAL,
        // Liveness: a principal holding nothing can establish, and one that
        // loses a context can establish again.
        held == 0 ==> ok,
        held + 1 == ESTABLISHED_PER_PRINCIPAL ==> ok,
{
    #[cfg(feature = "mut_establish_unbounded")]
    return true;
    held < ESTABLISHED_PER_PRINCIPAL
}

/// Liveness: at its cap, one principal leaves room in the export's table
/// for another principal's context.
pub proof fn one_principal_leaves_the_table_room(held: nat)
    requires held <= ESTABLISHED_PER_PRINCIPAL,
    ensures held < CONTEXTS_PER_EXPORT,
{
}

/// Whether one more connection may be accepted from a source address that
/// already holds `from_source` on this listener. A Kerberos listener cannot
/// name a peer before its first signed RPC, and an attested peer is one of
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
    #[cfg(feature = "mut_connect_unbounded")]
    return true;
    from_source < CONNECTIONS_PER_SOURCE
}

/// Whether one more context may begin negotiating (RFC 2203 section 5.2.2),
/// given how many this export and this source address already have in
/// flight. Negotiation happens before authentication, so these caps, not
/// the grant, bound what an unauthenticated peer can hold. Established
/// contexts are not an input: an INIT can never displace one.
pub fn may_negotiate(in_export: usize, from_source: usize) -> (ok: bool)
    ensures
        ok <==> (in_export < NEGOTIATING_PER_EXPORT && from_source < NEGOTIATING_PER_SOURCE),
        // Liveness: an idle export always has room for a first context.
        (in_export == 0 && from_source == 0) ==> ok,
{
    #[cfg(feature = "mut_negotiate_unbounded")]
    return true;
    in_export < NEGOTIATING_PER_EXPORT && from_source < NEGOTIATING_PER_SOURCE
}

/// The frame: members other than the caller never change the verdict.
/// Adding a name that is not the caller's to a Kerberos grant, or an address
/// that is not the caller's to an attested one, leaves the decision alone.
pub proof fn other_members_are_irrelevant(
    principals: Seq<Vec<u8>>, extra: Vec<u8>, name: Seq<u8>,
)
    requires extra@ != name,
    ensures has_name(principals.push(extra), name) == has_name(principals, name),
{
    let longer = principals.push(extra);
    if has_name(longer, name) {
        let i = choose|i: int| 0 <= i < longer.len() && (#[trigger] longer[i])@ == name;
        if i == principals.len() as int {
            assert(longer[i] == extra);
        }
        assert(i < principals.len() as int);
        assert(principals[i]@ == name);
    }
    if has_name(principals, name) {
        let i = choose|i: int| 0 <= i < principals.len() && (#[trigger] principals[i])@ == name;
        assert(longer[i] == principals[i]);
    }
}

} // verus!
