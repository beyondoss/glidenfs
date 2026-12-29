//! Which of a volume's calls may run. One server has one set of threads for
//! every volume, so what one volume may hold of them is bounded here.
//!
//! An NFS request holds one of `requests` slots from the moment it is read
//! until it is answered, a parked one (waiting for a holder to give a folder
//! back) included, but at most `parked` of them park. Ownership calls have
//! `owners` slots of their own that no request can take: a volume full of
//! requests waiting for a give-back still receives the give-back.
//!
//! The caller holds the volume's lock from a decision to the state it returns.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// What one volume may hold at once.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Caps {
    /// NFS requests in flight.
    pub requests: u32,
    /// Of those, the ones that may be parked.
    pub parked: u32,
    /// Ownership calls in flight.
    pub owners: u32,
}

/// The server's caps.
pub const CAPS: Caps = Caps { requests: 64, parked: 32, owners: 4 };

/// Requests not parked that must be in flight before their age can show a
/// stuck volume: fewer hold few threads, and one slow flush is no stuck disk.
pub const STUCK_LEAST: u32 = 8;

/// A volume is stuck once all of that many requests are older than this.
pub const STUCK_MILLIS: u64 = 1000;

/// What one volume holds.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Held {
    pub requests: u32,
    pub parked: u32,
    pub owners: u32,
}

/// What becomes of a call that asks to run.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Verdict {
    /// It holds a slot now.
    Run,
    /// Keep it, and read no more of its connection, until a slot returns.
    Hold,
    /// Answer it DELAY at once.
    Delay,
}

pub open spec fn wf(h: Held, caps: Caps) -> bool {
    &&& h.requests <= caps.requests
    &&& h.parked <= h.requests
    &&& h.parked <= caps.parked
    &&& h.owners <= caps.owners
}

/// The verdict on an NFS request. `stuck`: see [`stuck`]. `full`: the machine
/// has no thread to spare. `holder`: its connection also carries ownership
/// calls, so it must go on being read.
pub open spec fn verdict(h: Held, caps: Caps, stuck: bool, full: bool, holder: bool) -> Verdict {
    if stuck || full {
        Verdict::Delay
    } else if h.requests < caps.requests {
        Verdict::Run
    } else if holder {
        Verdict::Delay
    } else {
        Verdict::Hold
    }
}

/// An NFS request asks to run.
pub fn request(h: Held, caps: Caps, stuck: bool, full: bool, holder: bool) -> (r: (Held, Verdict))
    requires wf(h, caps),
    ensures
        wf(r.0, caps),
        r.1 == verdict(h, caps, stuck, full, holder),
        r.1 == Verdict::Run ==> r.0 == (Held { requests: (h.requests + 1) as u32, ..h }),
        r.1 != Verdict::Run ==> r.0 == h,
        // A holder's connection is never left unread.
        holder ==> r.1 != Verdict::Hold,
{
    if stuck || full {
        (h, Verdict::Delay)
    } else if h.requests < caps.requests {
        (Held { requests: h.requests + 1, ..h }, Verdict::Run)
    } else if holder {
        (h, Verdict::Delay)
    } else {
        (h, Verdict::Hold)
    }
}

/// An ownership call asks to run. Requests, however many and however parked,
/// have no say in it.
pub fn owner(h: Held, caps: Caps) -> (r: (Held, Verdict))
    requires wf(h, caps),
    ensures
        wf(r.0, caps),
        r.1 == (if h.owners < caps.owners { Verdict::Run } else { Verdict::Hold }),
        r.1 == Verdict::Run ==> r.0 == (Held { owners: (h.owners + 1) as u32, ..h }),
        r.1 != Verdict::Run ==> r.0 == h,
{
    if h.owners < caps.owners {
        (Held { owners: h.owners + 1, ..h }, Verdict::Run)
    } else {
        (h, Verdict::Hold)
    }
}

/// A request in flight is about to wait for a holder; `false`: too many do,
/// and it is answered DELAY instead.
pub fn park(h: Held, caps: Caps) -> (r: (Held, bool))
    requires wf(h, caps), h.parked < h.requests,
    ensures
        wf(r.0, caps),
        r.1 == (h.parked < caps.parked),
        r.1 ==> r.0 == (Held { parked: (h.parked + 1) as u32, ..h }),
        !r.1 ==> r.0 == h,
{
    if h.parked < caps.parked {
        (Held { parked: h.parked + 1, ..h }, true)
    } else {
        (h, false)
    }
}

/// A parked request waits no longer.
pub fn unpark(h: Held, _caps: Caps) -> (r: Held)
    requires wf(h, _caps), h.parked > 0,
    ensures wf(r, _caps), r == (Held { parked: (h.parked - 1) as u32, ..h }),
{
    Held { parked: h.parked - 1, ..h }
}

/// A request that is not parked was answered.
pub fn answered(h: Held, _caps: Caps) -> (r: Held)
    requires wf(h, _caps), h.parked < h.requests,
    ensures wf(r, _caps), r == (Held { requests: (h.requests - 1) as u32, ..h }),
{
    Held { requests: h.requests - 1, ..h }
}

/// An ownership call was answered.
pub fn owner_answered(h: Held, _caps: Caps) -> (r: Held)
    requires wf(h, _caps), h.owners > 0,
    ensures wf(r, _caps), r == (Held { owners: (h.owners - 1) as u32, ..h }),
{
    Held { owners: h.owners - 1, ..h }
}

/// Whether the volume takes no new request: `running` requests are in flight
/// and not parked, and the newest of them started `newest` milliseconds ago.
pub fn stuck(running: u32, newest: u64) -> (r: bool)
    ensures r == (running >= STUCK_LEAST && newest >= STUCK_MILLIS),
{
    running >= STUCK_LEAST && newest >= STUCK_MILLIS
}

/// Liveness: what is held runs once one slot of its kind returns, unless the
/// volume or the machine is then told to wait, which answers it.
pub proof fn held_runs_after_an_answer(h: Held, caps: Caps)
    requires wf(h, caps), h.parked < h.requests, caps.requests > 0,
    ensures
        verdict(Held { requests: (h.requests - 1) as u32, ..h }, caps, false, false, false)
            == Verdict::Run,
{
}

} // verus!
