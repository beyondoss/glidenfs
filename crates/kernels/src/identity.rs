//! Who a request acts as (design: real file owners, sections 4.3 and 4.4).
//! [`credentials`] is the only producer of a caller's [`Credentials`].
//!
//! Nothing calls it yet. Step 1 carries [`Credentials`] through admission;
//! step 10 calls [`credentials`] once per COMPOUND.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
// Verus proves every index below is in bounds (loop invariants).
#![allow(clippy::indexing_slicing)]
use crate::admission::Principal;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The uid and gid of AUTH_NONE callers and of squashed root.
pub const NOBODY: u32 = 65_534;
/// The id that owns the server's private files. No window holds it, and
/// neither does `u32::MAX`, which `setresuid` reads as "leave unchanged".
pub const PRIVATE: u32 = 4_294_967_294;

/// A user, its primary group and its supplementary groups.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Credentials {
    /// Effective user id.
    pub uid: u32,
    /// Effective group id.
    pub gid: u32,
    /// Supplementary groups, in the order they arrived.
    pub groups: Vec<u32>,
}

/// What the RPC header claimed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wire<'a> {
    /// AUTH_NONE, or a flavor without ids.
    Anonymous,
    /// An AUTH_SYS body.
    Sys {
        /// The claimed uid.
        uid: u32,
        /// The claimed gid.
        gid: u32,
        /// The claimed supplementary groups.
        groups: &'a [u32],
    },
}

/// One export's identity configuration. Nothing a client sends changes it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Ids `0..window` exist in the export.
    pub window: u32,
    /// uid 0, gid 0 and group 0 become [`NOBODY`].
    pub root_squash: bool,
    /// Every caller acts as this user (`identity=uid:gid[:groups]`).
    pub forced: Option<Credentials>,
}

/// Why a request has no identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The uid or primary gid is outside the export's window.
    Unmapped,
}

/// Whether the export has this id.
pub open spec fn mapped(id: u32, window: u32) -> bool {
    id < window && id < PRIVATE
}

/// The id after root squash.
pub open spec fn squashed(id: u32, squash: bool) -> u32 {
    if squash && id == 0 { NOBODY } else { id }
}

/// The supplementary groups that survive: squashed, then those outside the
/// window dropped.
pub open spec fn kept(groups: Seq<u32>, window: u32, squash: bool) -> Seq<u32>
    decreases groups.len(),
{
    if groups.len() == 0 {
        Seq::<u32>::empty()
    } else {
        let rest = kept(groups.drop_last(), window, squash);
        let group = squashed(groups.last(), squash);
        if mapped(group, window) { rest.push(group) } else { rest }
    }
}

/// The ids chosen before squash and window: forced, else the wire's for an
/// attested peer.
pub open spec fn source(policy: Policy, principal: Principal, wire: Wire) -> (u32, u32, Seq<u32>) {
    match policy.forced {
        Some(forced) => (forced.uid, forced.gid, forced.groups@),
        None => match principal {
            Principal::Peer(_) => match wire {
                Wire::Anonymous => (NOBODY, NOBODY, Seq::<u32>::empty()),
                Wire::Sys { uid, gid, groups } => (uid, gid, groups@),
            },
        },
    }
}

/// `kept` holds exactly the in-window groups of its input: none dropped, none
/// invented.
pub proof fn kept_is_the_window(groups: Seq<u32>, window: u32, squash: bool)
    ensures
        forall|g: u32| #[trigger] kept(groups, window, squash).contains(g) ==> mapped(g, window)
            && exists|i: int| 0 <= i < groups.len() && squashed(#[trigger] groups[i], squash) == g,
        forall|i: int| 0 <= i < groups.len() && mapped(squashed(#[trigger] groups[i], squash), window)
            ==> kept(groups, window, squash).contains(squashed(groups[i], squash)),
    decreases groups.len(),
{
    if groups.len() > 0 {
        let init = groups.drop_last();
        let rest = kept(init, window, squash);
        let last = squashed(groups.last(), squash);
        let out = kept(groups, window, squash);
        kept_is_the_window(init, window, squash);
        assert forall|g: u32| #[trigger] out.contains(g) implies mapped(g, window)
            && exists|i: int| 0 <= i < groups.len() && squashed(#[trigger] groups[i], squash) == g by {
            let at = choose|at: int| 0 <= at < out.len() && out[at] == g;
            if at < rest.len() {
                assert(rest[at] == g);
                assert(rest.contains(g));
                let i = choose|i: int| 0 <= i < init.len() && squashed(#[trigger] init[i], squash) == g;
                assert(groups[i] == init[i]);
            } else {
                assert(squashed(groups[groups.len() - 1], squash) == g);
            }
        }
        assert forall|i: int| 0 <= i < groups.len() && mapped(squashed(#[trigger] groups[i], squash), window)
            implies out.contains(squashed(groups[i], squash)) by {
            let g = squashed(groups[i], squash);
            if i < init.len() {
                assert(init[i] == groups[i]);
                assert(rest.contains(g));
                let at = choose|at: int| 0 <= at < rest.len() && rest[at] == g;
                assert(out[at] == g);
            } else {
                assert(out[out.len() - 1] == g);
            }
        }
    }
}

/// Whether a caller acts under this policy with exactly the ids it claims.
pub open spec fn transparent(policy: Policy) -> bool {
    !policy.root_squash && policy.forced is None
}

/// Whether a folder of an export may be lent to a client. Under a grant the
/// server asks no permission and trusts the client's kernel: only right where
/// plain requests of that client are already judged on the ids it claims.
pub fn lends(policy: &Policy) -> (r: bool)
    ensures
        r == transparent(*policy),
        // No id the client claims is changed or replaced.
        r ==> forall|uid: u32, gid: u32, groups: &[u32]|
            #![trigger source(*policy, Principal::Peer(0), Wire::Sys { uid, gid, groups })]
            squashed(uid, policy.root_squash) == uid && squashed(gid, policy.root_squash) == gid
                && source(*policy, Principal::Peer(0), Wire::Sys { uid, gid, groups })
                == (uid, gid, groups@),
{
    !policy.root_squash && policy.forced.is_none()
}

fn squash_id(id: u32, squash: bool) -> (r: u32)
    ensures r == squashed(id, squash),
{
    if squash && id == 0 { NOBODY } else { id }
}

fn is_mapped(id: u32, window: u32) -> (r: bool)
    ensures r == mapped(id, window),
{
    id < window && id < PRIVATE
}

fn supplementary(groups: &[u32], window: u32, squash: bool) -> (out: Vec<u32>)
    ensures out@ == kept(groups@, window, squash),
{
    let mut out: Vec<u32> = Vec::with_capacity(groups.len());
    let mut i = 0;
    while i < groups.len()
        invariant
            i <= groups.len(),
            out@ == kept(groups@.take(i as int), window, squash),
        decreases groups.len() - i,
    {
        let group = squash_id(groups[i], squash);
        let keep = is_mapped(group, window);
        proof {
            let next = groups@.take(i + 1);
            assert(next.drop_last() =~= groups@.take(i as int));
            assert(next.last() == groups@[i as int]);
        }
        if keep {
            out.push(group);
        }
        i += 1;
    }
    assert(groups@.take(groups@.len() as int) =~= groups@);
    out
}

/// The identity of one request, once, at admission.
pub fn credentials(policy: &Policy, principal: &Principal, wire: Wire<'_>) -> (r: Result<Credentials, Refusal>)
    ensures
        // The verdict is this function of the three arguments alone.
        ({
            let (uid, gid, groups) = source(*policy, *principal, wire);
            let uid = squashed(uid, policy.root_squash);
            let gid = squashed(gid, policy.root_squash);
            if mapped(uid, policy.window) && mapped(gid, policy.window) {
                r matches Ok(c) && c.uid == uid && c.gid == gid
                    && c.groups@ == kept(groups, policy.window, policy.root_squash)
            } else {
                r == Err::<Credentials, Refusal>(Refusal::Unmapped)
            }
        }),
        // Nothing outside the window, so never the private id or -1.
        r matches Ok(c) ==> mapped(c.uid, policy.window) && mapped(c.gid, policy.window)
            && forall|g: u32| #[trigger] c.groups@.contains(g) ==> mapped(g, policy.window),
        // Squash never yields root, forced or not.
        r matches Ok(c) ==> policy.root_squash ==> c.uid != 0 && c.gid != 0 && !c.groups@.contains(0),
        // A forced identity ignores the wire and the principal.
        r matches Ok(c) ==> (policy.forced matches Some(f) ==> c.uid == squashed(f.uid, policy.root_squash)
            && c.gid == squashed(f.gid, policy.root_squash)
            && c.groups@ == kept(f.groups@, policy.window, policy.root_squash)),
        // Only out-of-window groups are dropped.
        r matches Ok(c) ==> ({
            let groups = source(*policy, *principal, wire).2;
            forall|i: int| 0 <= i < groups.len()
                && mapped(squashed(#[trigger] groups[i], policy.root_squash), policy.window)
                ==> c.groups@.contains(squashed(groups[i], policy.root_squash))
        }),
        // Completeness: every in-window AUTH_SYS credential of an attested peer
        // on an unforced export is accepted unchanged, root included unless
        // the export squashes it.
        policy.forced is None ==> (wire matches Wire::Sys { uid, gid, groups } ==>
            (mapped(uid, policy.window) && mapped(gid, policy.window)
                && (forall|i: int| 0 <= i < groups@.len() ==> mapped(#[trigger] groups@[i], policy.window))
                && (policy.root_squash ==> uid != 0 && gid != 0 && !groups@.contains(0)))
            ==> (r matches Ok(c) && c.uid == uid && c.gid == gid && c.groups@ == groups@)),
{
    let none: &[u32] = &[];
    let forced = policy.forced.as_ref();
    let (uid, gid, groups) = match forced {
        Some(forced) => (forced.uid, forced.gid, forced.groups.as_slice()),
        None => match principal {
            Principal::Peer(_) => match wire {
                Wire::Anonymous => (NOBODY, NOBODY, none),
                Wire::Sys { uid, gid, groups } => (uid, gid, groups),
            },
        },
    };
    let uid = squash_id(uid, policy.root_squash);
    let gid = squash_id(gid, policy.root_squash);
    let refused = !is_mapped(uid, policy.window) || !is_mapped(gid, policy.window);
    if refused {
        return Err(Refusal::Unmapped);
    }
    let groups_out = supplementary(groups, policy.window, policy.root_squash);
    proof {
        kept_is_the_window(groups@, policy.window, policy.root_squash);
        kept_of_mapped(groups@, policy.window, policy.root_squash);
    }
    Ok(Credentials { uid, gid, groups: groups_out })
}

/// Groups that are all in the window, none needing squash, pass unchanged.
pub proof fn kept_of_mapped(groups: Seq<u32>, window: u32, squash: bool)
    ensures
        (forall|i: int| 0 <= i < groups.len() ==> mapped(#[trigger] groups[i], window))
            && (squash ==> !groups.contains(0))
            ==> kept(groups, window, squash) == groups,
    decreases groups.len(),
{
    if groups.len() > 0 && (forall|i: int| 0 <= i < groups.len() ==> mapped(#[trigger] groups[i], window))
        && (squash ==> !groups.contains(0))
    {
        let init = groups.drop_last();
        assert forall|i: int| 0 <= i < init.len() implies mapped(#[trigger] init[i], window) by {
            assert(init[i] == groups[i]);
        }
        if squash {
            assert(!init.contains(0)) by {
                if init.contains(0) {
                    let at = choose|at: int| 0 <= at < init.len() && init[at] == 0;
                    assert(groups[at] == 0);
                }
            }
            assert(groups.last() != 0) by {
                assert(groups[groups.len() - 1] == groups.last());
            }
        }
        assert(mapped(groups[groups.len() - 1], window));
        kept_of_mapped(init, window, squash);
        assert(init.push(groups.last()) =~= groups);
    }
}

/// The host ids the server has: volume ids `0..count` are host ids
/// `base..base + count`, and [`PRIVATE`] is `base + count`. Every volume's
/// mount is idmapped by it, so what the server reads from a file and what it
/// asks the kernel for are host ids, and everything above the disk is volume
/// ids. The server runs in the host's user namespace, whose kernel has no
/// backstop for an id past the window: the private id right after it is
/// mapped. These translations are that check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    base: u32,
    count: u32,
}

/// Whether `base` and `count` make a window: the overflow id the kernel shows
/// for an id that has no mapping ([`NOBODY`]) lies below it, and the private
/// id's host id is below `u32::MAX`, "leave unchanged".
pub open spec fn window_fits(base: int, count: int) -> bool {
    base > NOBODY && count >= 1 && base + count < PRIVATE
}

impl Window {
    /// Every window is made by [`Window::new`].
    #[verifier::type_invariant]
    spec fn fits(self) -> bool {
        window_fits(self.base as int, self.count as int)
    }

    /// The first host id.
    pub closed spec fn start(self) -> int {
        self.base as int
    }

    /// How many ids a volume has.
    pub closed spec fn len(self) -> int {
        self.count as int
    }

    /// The host id of the volume's user or group `id`, if the volume has it.
    pub open spec fn host_of(self, id: u32) -> Option<u32> {
        if id < self.len() { Some((self.start() + id) as u32) } else { None }
    }

    /// The window of `count` ids from `base`, if it is one.
    pub fn new(base: u32, count: u32) -> (r: Option<Window>)
        ensures
            r is Some <==> window_fits(base as int, count as int),
            r matches Some(w) ==> w.start() == base && w.len() == count,
    {
        if base > NOBODY && count >= 1 && base < PRIVATE && count < PRIVATE - base {
            Some(Window { base, count })
        } else {
            None
        }
    }

    /// The first host id.
    pub fn base(&self) -> (r: u32)
        ensures r == self.start(),
    {
        self.base
    }

    /// How many ids a volume has: `0..count()`.
    pub fn count(&self) -> (r: u32)
        ensures r == self.len(),
    {
        self.count
    }

    /// The host id of [`PRIVATE`]: no user of any volume.
    pub fn private_host(&self) -> (r: u32)
        ensures
            r == self.start() + self.len(),
            r < PRIVATE,
            forall|id: u32| #[trigger] self.host_of(id) != Some(r),
    {
        proof {
            use_type_invariant(self);
        }
        self.base + self.count
    }

    /// The host id to ask the kernel for when a volume's user or group `id`
    /// is named: `None` for an id the volume does not have, the private id
    /// among them.
    pub fn to_host(&self, id: u32) -> (r: Option<u32>)
        ensures
            r == self.host_of(id),
            // Liveness partner of the refusal: every id of the volume has a
            // host id.
            id < self.len() ==> r is Some,
            r matches Some(host) ==> self.start() <= host < self.start() + self.len()
                && host != u32::MAX,
    {
        proof {
            use_type_invariant(self);
        }
        if id < self.count {
            Some(self.base + id)
        } else {
            None
        }
    }

    /// The volume id of the host id `host`: `None` for every id that is no
    /// user or group of a volume, the private id's and the overflow id an
    /// unmapped one shows as among them.
    pub fn from_host(&self, host: u32) -> (r: Option<u32>)
        ensures
            r matches Some(id) ==> self.host_of(id) == Some(host),
            r is None ==> forall|id: u32| #[trigger] self.host_of(id) != Some(host),
    {
        proof {
            use_type_invariant(self);
        }
        if host >= self.base && host - self.base < self.count {
            Some(host - self.base)
        } else {
            None
        }
    }

    /// The host id a thread takes to be `id`: a user of the volume, or the
    /// owner of the server's private files.
    pub fn thread_id(&self, id: u32) -> (r: Option<u32>)
        ensures
            id == PRIVATE ==> r == Some((self.start() + self.len()) as u32),
            id != PRIVATE ==> r == self.host_of(id),
    {
        proof {
            use_type_invariant(self);
        }
        if id == PRIVATE {
            Some(self.private_host())
        } else {
            self.to_host(id)
        }
    }
}

/// Two ids of a volume have two host ids, and none is the private one or an
/// id below the window, the host's root among them.
pub proof fn window_keeps_apart(w: Window, a: u32, b: u32)
    ensures
        w.host_of(a) is Some && w.host_of(a) == w.host_of(b) ==> a == b,
        w.host_of(a) matches Some(h) ==> h >= w.start(),
{
    use_type_invariant(w);
}

} // verus!
