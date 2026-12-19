//! RFC 8881 §§9.7 and 18.16.3, OPEN base share reservations.
use vstd::prelude::*;

verus! {

/// Base share bits after separating delegation preferences.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Modes {
    /// READ, WRITE or BOTH.
    pub access: u32,
    /// NONE, READ, WRITE or BOTH.
    pub deny: u32,
}

impl Modes {
    /// The aggregate for an empty file state.
    pub open spec fn empty() -> Modes { Modes { access: 0, deny: 0 } }

    /// Aggregate state in the published share check.
    pub open spec fn union(self, other: Modes) -> Modes {
        Modes { access: self.access | other.access, deny: self.deny | other.deny }
    }

    /// RFC 8881 §9.7 applied to the entire set of previous opens.
    pub open spec fn compatible(self, held: Modes) -> bool {
        (self.access & held.deny) == 0 && (self.deny & held.access) == 0
    }
}

/// Under the opens lock, feed all grants on this file, including our own.
/// The proof tracks their union and our own prior grants without storing
/// either history at runtime.
pub struct Scan {
    request: Modes,
    result: Modes,
}

impl Scan {
    /// Relate this scan to any compatible prefix, tracking all grants
    /// and the requesting owner's grants separately.
    pub closed spec fn prefix(&self, r: Modes, seen: Modes, owned: Modes) -> bool {
        self.request == r && r.compatible(seen) && self.result == r.union(owned)
    }

    /// Check base masks before any filesystem effects.
    pub fn new(request: Modes) -> (scan: Option<Self>)
        ensures
            scan is Some <==> (1 <= request.access <= 3 && request.deny <= 3),
            scan is Some ==> scan.unwrap().prefix(request, Modes::empty(), Modes::empty()),
    {
        //= rfc8881.txt#section-9.7
        //# if (request.access == 0) {
        //#   return (NFS4ERR_INVAL)
        if request.access == 0 || request.access > 3 || request.deny > 3 {
            return None;
        }
        assert((request.access & 0u32) == 0 && (request.deny & 0u32) == 0
            && (request.access | 0u32) == request.access && (request.deny | 0u32) == request.deny)
            by (bit_vector);
        Some(Scan { request, result: request })
    }

    /// Return false on conflict. The caller must stop and refuse this OPEN.
    pub fn add(&mut self, held: Modes, same: bool) -> (accepted: bool)
        ensures
            !accepted ==> *final(self) == *old(self),
            forall|r: Modes, seen: Modes, owned: Modes|
                #[trigger] old(self).prefix(r, seen, owned) ==> (
                    accepted == r.compatible(seen.union(held))
                    && (accepted ==> final(self).prefix(r, seen.union(held),
                        if same { owned.union(held) } else { owned }))
                ),
    {
        proof {
            assert forall|r: Modes, seen: Modes, owned: Modes|
                #[trigger] self.prefix(r, seen, owned) implies (
                    r.compatible(held) == r.compatible(seen.union(held))
                    && self.result.union(held) == r.union(owned.union(held))
                ) by {
                distribute(r.access, seen.deny, held.deny);
                distribute(r.deny, seen.access, held.access);
                associate(r.access, owned.access, held.access);
                associate(r.deny, owned.deny, held.deny);
            }
        }
        //= rfc8881.txt#section-9.7
        //# if ((request.access & file_state.deny)) ||
        //#    (request.deny & file_state.access)) {
        //#   return (NFS4ERR_SHARE_DENIED)
        if self.request.access & held.deny != 0 || self.request.deny & held.access != 0 {
            return false;
        }
        if same {
            self.result.access |= held.access;
            self.result.deny |= held.deny;
        }
        //= rfc8881.txt#section-9.7
        //# return (NFS4ERR_OK);
        true
    }

    /// Modes to install for this open-owner when the entire scan succeeds.
    pub fn granted(&self) -> (modes: Modes)
        ensures forall|r: Modes, seen: Modes, owned: Modes|
            #[trigger] self.prefix(r, seen, owned) ==> modes == r.union(owned),
    {
        self.result
    }
}

proof fn distribute(a: u32, b: u32, c: u32)
    ensures (a & (b | c)) == 0 <==> ((a & b) == 0 && (a & c) == 0),
{
    assert((a & (b | c)) == 0 <==> ((a & b) == 0 && (a & c) == 0)) by (bit_vector);
}

proof fn associate(a: u32, b: u32, c: u32)
    ensures ((a | b) | c) == (a | (b | c)),
{
    assert(((a | b) | c) == (a | (b | c))) by (bit_vector);
}

}
