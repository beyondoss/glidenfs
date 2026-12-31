//! What the holder owes the server.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::call::runs_under;
use super::call::under;
#[cfg(verus_keep_ghost)]
use super::locks::binds;
use super::locks::locked;
#[cfg(verus_keep_ghost)]
use super::log::has_unsent;
use super::log::unsent;
use super::{Clock, Holder, log_end};
#[cfg(verus_keep_ghost)]
use super::{Held, end, inv, unwaited};
use crate::ownership::{Boot, GrantId, Millis, Position};

verus! {

/// A sync at least this often while something applied is not yet durable.
pub const SYNC_MS: u64 = 1_000;

/// Why a sync is asked for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Why {
    /// An fsync, or a call, waits for a position.
    Wanted,
    /// A grant is being taken back.
    TakeBack,
    /// The log is half full.
    HalfFull,
    /// The oldest applied change has waited [`SYNC_MS`].
    Old,
}

/// Something to send.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Due {
    /// HELLO, with the boot and where its log ends.
    Hello { boot: Boot, tail: Position },
    /// Send entries `from ..= upto`, in order, each under its own number,
    /// without waiting for replies. The server takes them one position at a
    /// time and answers where it is.
    Entries { from: Position, upto: Position },
    /// Make everything up to `upto` durable; the server waits until it has
    /// run.
    Sync { upto: Position, why: Why },
    /// Have the guest kernel write back what it holds of the grant's files,
    /// and say [`super::Event::Drained`] once that is answered. The liveness
    /// of a take back rests on it ending.
    Drain { number: GrantId },
    /// Give the server the opens and locks under the grant.
    Adopt { number: GrantId },
    GiveBack { number: GrantId },
    /// Renew the lease.
    Renew,
}

/// Whether the owner link sends `due`, or with `None` asks for a folder, of a
/// session whose opens and locks are `reclaimed` or not all yet. Before they
/// are it says who this is and that it lives, and nothing more. HELLO is never
/// held back: a reclaim of a file in a folder lent to this mount waits until
/// the server has heard it.
pub fn link_sends(reclaimed: bool, due: Option<Due>) -> (sends: bool)
    ensures
        sends <==> reclaimed || due matches Some(Due::Hello { .. }) || due matches Some(
            Due::Renew,
        ),
{
    reclaimed || matches!(due, Some(Due::Hello { .. }) | Some(Due::Renew))
}

/// Whether a process that starts reclaims before it lets its owner link run.
/// Only with no session `held` by an earlier one, when there is nothing to
/// reclaim: one left half reclaimed waits for the link, or the first call.
pub fn connect_reclaims(held: bool) -> (first: bool)
    ensures
        first <==> !held,
{
    !held
}

pub open spec fn adopts(dues: Seq<Due>, number: u64) -> bool {
    exists|i: int|
        0 <= i < dues.len() && (#[trigger] dues[i] matches Due::Adopt { number: n } && n.0
            == number)
}

/// Which grant's ADOPT is sent: by turns, the next after the one last refused,
/// else the first. The server may keep one waiting for another holder that
/// waits for the next of these.
pub fn adopt_turn(dues: &Vec<Due>, refused: Option<GrantId>) -> (turn: Option<GrantId>)
    ensures
        turn matches Some(t) ==> adopts(dues@, t.0),
        turn is None ==> forall|n: u64| !adopts(dues@, n),
        forall|n: u64|
            #![trigger adopts(dues@, n)]
            adopts(dues@, n) ==> (turn matches Some(t) && match refused {
                Some(r) => (n > r.0 ==> r.0 < t.0 && t.0 <= n) && (n <= r.0 && t.0 <= r.0 ==> t.0 <= n),
                None => t.0 <= n,
            }),
{
    let after = match refused {
        Some(r) => r.0,
        None => 0,
    };
    let mut later: Option<GrantId> = None;
    let mut first: Option<GrantId> = None;
    let mut i: usize = 0;
    while i < dues.len()
        invariant
            i <= dues.len(),
            after == (match refused {
                Some(r) => r.0,
                None => 0,
            }),
            first matches Some(t) ==> adopts(dues@, t.0),
            later matches Some(t) ==> adopts(dues@, t.0) && (refused is Some ==> t.0 > after),
            forall|k: int|
                0 <= k < i ==> (#[trigger] dues@[k] matches Due::Adopt { number: n } ==> {
                    &&& first matches Some(f) && f.0 <= n.0
                    &&& refused is Some && n.0 > after ==> (later matches Some(l) && l.0 <= n.0)
                    &&& refused is None ==> (later matches Some(l) && l.0 <= n.0)
                }),
        decreases dues.len() - i,
    {
        if let Due::Adopt { number } = dues[i] {
            assert(adopts(dues@, number.0));
            let lower = match first {
                Some(f) => number.0 < f.0,
                None => true,
            };
            if lower {
                first = Some(number);
            }
            let past = match refused {
                Some(_) => number.0 > after,
                None => true,
            };
            let sooner = match later {
                Some(l) => number.0 < l.0,
                None => true,
            };
            if past && sooner {
                later = Some(number);
            }
        }
        i += 1;
    }
    match later {
        Some(turn) => Some(turn),
        None => first,
    }
}

/// `a + b`, or the last millisecond there is.
pub open spec fn later(a: u64, b: u64) -> int {
    if a + b > u64::MAX {
        u64::MAX as int
    } else {
        a + b
    }
}

pub open spec fn taken_back(h: Holder) -> bool {
    exists|i: int| 0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).recalled is Some
}

pub open spec fn half_full(h: Holder) -> bool {
    h.entries@.len() >= h.cap_entries / 2 || h.bytes >= h.cap_bytes / 2
}

/// Nothing but its age will ask for a sync of what has run.
pub open spec fn only_age(h: Holder) -> bool {
    h.wanted.0 <= h.base.0 && h.applied.0 > h.base.0 && !taken_back(h) && !half_full(h)
}

pub open spec fn sync_at(h: Holder, now: int) -> Option<Due> {
    if h.wanted.0 > h.base.0 {
        let upto = if h.wanted.0 < h.written.0 { h.wanted } else { h.written };
        if upto.0 > h.base.0 {
            Some(Due::Sync { upto, why: Why::Wanted })
        } else {
            None
        }
    } else if h.applied.0 <= h.base.0 {
        None
    } else if taken_back(h) {
        Some(Due::Sync { upto: h.applied, why: Why::TakeBack })
    } else if half_full(h) {
        Some(Due::Sync { upto: h.applied, why: Why::HalfFull })
    } else if now >= later(h.synced_at.0, SYNC_MS) {
        Some(Due::Sync { upto: h.applied, why: Why::Old })
    } else {
        None
    }
}

/// From when the lease is renewed: a third of it before the holder stops
/// trusting it.
pub open spec fn renew_from(h: Holder) -> int {
    if h.until.0 > h.lease.0 / 3 {
        h.until.0 - h.lease.0 / 3
    } else {
        0
    }
}

/// What one grant being taken back owes. Only what the server has can be
/// opened there.
pub open spec fn grant_due(h: Holder, g: Held, now: int) -> Seq<Due> {
    match g.recalled {
        Some(_) => if !unwaited(g) {
            seq![Due::Drain { number: g.number }]
        } else if has_unsent(h.entries@, g.number) {
            seq![]
        } else if !g.adopted {
            seq![Due::Adopt { number: g.number }]
        } else if now >= g.lent_at.0 + h.lend.0 && !runs_under(h.crossings@, g.node@) && !binds(
            h.locks@,
            g.number,
        ) {
            seq![Due::GiveBack { number: g.number }]
        } else {
            seq![]
        },
        None => seq![],
    }
}

/// What the first `n` grants owe.
pub open spec fn grants_due(h: Holder, n: int, now: int) -> Seq<Due>
    decreases n,
{
    if n <= 0 {
        seq![]
    } else {
        grants_due(h, n - 1, now) + grant_due(h, h.grants@[n - 1], now)
    }
}

/// Everything owed at `now`, apart from HELLO.
pub open spec fn owed(h: Holder, now: int) -> Seq<Due> {
    let entries = if h.applied.0 < h.written.0 {
        seq![Due::Entries { from: Position((h.applied.0 + 1) as u64), upto: h.written }]
    } else {
        seq![]
    };
    let sync = match sync_at(h, now) {
        Some(sync) => seq![sync],
        None => seq![],
    };
    let renew = if h.grants@.len() > 0 && now >= renew_from(h) {
        seq![Due::Renew]
    } else {
        seq![]
    };
    entries + sync + renew + grants_due(h, h.grants@.len() as int, now)
}

/// Whether anything can be owed at all.
pub open spec fn speaks(h: Holder, clock: Clock) -> bool {
    !h.lost && clock.generation == h.generation
}

/// What [`due`] lists.
pub open spec fn due_at(h: Holder, clock: Clock) -> Seq<Due> {
    if !speaks(h, clock) {
        seq![]
    } else if h.rejoining {
        seq![Due::Hello { boot: h.boot, tail: Position(end(h) as u64) }]
    } else {
        owed(h, clock.now.0 as int)
    }
}

/// Between two times with none of the thresholds between them, the grants owe
/// the same.
proof fn grants_same(h: Holder, n: int, a: int, b: int)
    requires
        0 <= n <= h.grants@.len(),
        forall|i: int|
            #![trigger h.grants@[i]]
            0 <= i < n ==> grant_due(h, h.grants@[i], a) == grant_due(h, h.grants@[i], b),
    ensures
        grants_due(h, n, a) == grants_due(h, n, b),
    decreases n,
{
    if n > 0 {
        grants_same(h, n - 1, a, b);
        assert(grant_due(h, h.grants@[n - 1], a) == grant_due(h, h.grants@[n - 1], b));
    }
}

/// Time only adds to what the grants owe.
proof fn grants_grow(h: Holder, n: int, a: int, b: int)
    requires
        0 <= n <= h.grants@.len(),
        a <= b,
    ensures
        grants_due(h, n, a).len() <= grants_due(h, n, b).len(),
        (exists|i: int|
            0 <= i < n && grant_due(h, #[trigger] h.grants@[i], a).len() < grant_due(
                h,
                h.grants@[i],
                b,
            ).len()) ==> grants_due(h, n, a).len() < grants_due(h, n, b).len(),
    decreases n,
{
    if n > 0 {
        grants_grow(h, n - 1, a, b);
        let g = h.grants@[n - 1];
        assert(grant_due(h, g, a).len() <= grant_due(h, g, b).len());
    }
}

fn returning(h: &Holder) -> (result: bool)
    ensures
        result == taken_back(*h),
{
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] h.grants@[k]).recalled is None,
        decreases h.grants.len() - i,
    {
        if h.grants[i].recalled.is_some() {
            return true;
        }
        i += 1;
    }
    false
}

/// What should be made durable now, if anything.
fn sync_of(h: &Holder, now: u64) -> (result: Option<Due>)
    requires
        inv(*h),
    ensures
        result == sync_at(*h, now as int),
{
    if h.wanted.0 > h.base.0 {
        let upto = if h.wanted.0 < h.written.0 { h.wanted } else { h.written };
        return if upto.0 > h.base.0 { Some(Due::Sync { upto, why: Why::Wanted }) } else { None };
    }
    if h.applied.0 <= h.base.0 {
        return None;
    }
    let why = if returning(h) {
        Why::TakeBack
    } else if h.entries.len() as u64 >= h.cap_entries / 2 || h.bytes >= h.cap_bytes / 2 {
        Why::HalfFull
    } else if now >= h.synced_at.0.saturating_add(SYNC_MS) {
        Why::Old
    } else {
        return None;
    };
    Some(Due::Sync { upto: h.applied, why })
}

#[allow(clippy::collapsible_if)] // Verus has no let chains.
/// Everything the holder owes the server. Sent again until answered, so a lost
/// message needs no record.
pub fn due(h: &Holder, clock: Clock) -> (result: Vec<Due>)
    requires
        inv(*h),
    ensures
        h.lost || clock.generation != h.generation ==> result@.len() == 0,
        forall|i: int|
            0 <= i < result@.len() ==> (#[trigger] result@[i] matches Due::Entries { from, upto }
                ==> from.0 == h.applied.0 + 1 && upto == h.written),
        result@ == due_at(*h, clock),
{
    let mut due = Vec::new();
    if h.lost || clock.generation != h.generation {
        return due;
    }
    if h.rejoining {
        due.push(Due::Hello { boot: h.boot, tail: log_end(h) });
        return due;
    }
    if h.applied.0 < h.written.0 {
        due.push(Due::Entries { from: Position(h.applied.0 + 1), upto: h.written });
    }
    if let Some(sync) = sync_of(h, clock.now.0) {
        due.push(sync);
    }
    // A third of the lease after the request that last extended it.
    if h.grants.len() > 0 && clock.now.0.saturating_add(h.lease.0 / 3) >= h.until.0 {
        due.push(Due::Renew);
    }
    let ghost head = due@;
    let ghost now = clock.now.0 as int;
    assert(head + grants_due(*h, 0, now) =~= head);
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            now == clock.now.0,
            due@ == head + grants_due(*h, i as int, now),
            forall|k: int|
                0 <= k < due@.len() ==> (#[trigger] due@[k] matches Due::Entries { from, upto }
                    ==> from.0 == h.applied.0 + 1 && upto == h.written),
        decreases h.grants.len() - i,
    {
        let grant = &h.grants[i];
        let ghost before = due@;
        if grant.recalled.is_some() {
            // Only what the server has can be opened there.
            if !grant.drained && grant.opens > 0 {
                due.push(Due::Drain { number: grant.number });
            } else if !unsent(&h.entries, grant.number) {
                if !grant.adopted {
                    due.push(Due::Adopt { number: grant.number });
                } else if h.lend.0 <= clock.now.0 && grant.lent_at.0 <= clock.now.0 - h.lend.0 && !under(
                    &h.crossings,
                    &grant.node,
                ) && !locked(&h.locks, grant.number) {
                    due.push(Due::GiveBack { number: grant.number });
                }
            }
        }
        assert(due@ =~= before + grant_due(*h, h.grants@[i as int], now));
        assert(due@ =~= head + grants_due(*h, i + 1, now));
        i += 1;
    }
    assert(due@ =~= owed(*h, now));
    due
}

/// The earlier of `best` and `at`, if `at` is still to come.
fn sooner(best: Option<Millis>, at: u64, now: u64) -> (result: Option<Millis>)
    requires
        best matches Some(t) ==> t.0 > now,
    ensures
        result matches Some(t) ==> t.0 > now && (t.0 == at || result == best) && (at > now ==> t.0
            <= at),
        result matches Some(t) ==> (best matches Some(b) ==> t.0 <= b.0),
        result is None ==> best is None && at <= now,
{
    if at <= now {
        return best;
    }
    match best {
        Some(t) if t.0 <= at => best,
        _ => Some(Millis(at)),
    }
}

/// When [`due`] next lists something else if only time passes; None: never.
/// A holder sleeps until then, or until an event.
#[allow(clippy::collapsible_if)] // Verus has no let chains.
pub fn next_due(h: &Holder, clock: Clock) -> (result: Option<Millis>)
    requires
        inv(*h),
    ensures
        forall|m: u64|
            clock.now.0 <= m && (result matches Some(t) ==> m < t.0) ==> #[trigger] due_at(
                *h,
                Clock { now: Millis(m), ..clock },
            ) == due_at(*h, clock),
        // And no earlier than it must: then it does list something else.
        result matches Some(t) ==> clock.now.0 < t.0 && due_at(*h, Clock { now: t, ..clock })
            != due_at(*h, clock),
{
    if h.lost || clock.generation != h.generation || h.rejoining {
        return None;
    }
    let now = clock.now.0;
    let mut best: Option<Millis> = None;
    let age = h.synced_at.0.saturating_add(SYNC_MS);
    let ages = h.wanted.0 <= h.base.0 && h.applied.0 > h.base.0 && !returning(h) && !((
    h.entries.len() as u64) >= h.cap_entries / 2 || h.bytes >= h.cap_bytes / 2);
    if ages {
        best = sooner(best, age, now);
    }
    let renew = h.until.0.saturating_sub(h.lease.0 / 3);
    if h.grants.len() > 0 {
        best = sooner(best, renew, now);
    }
    let ghost first = best;
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            now == clock.now.0,
            best matches Some(t) ==> t.0 > now,
            best matches Some(t) ==> (first matches Some(f) ==> t.0 <= f.0),
            best is None ==> first is None,
            // Every grant seen so far owes the same until `best`.
            forall|k: int, m: int|
                #![trigger grant_due(*h, h.grants@[k], m)]
                0 <= k < i && now <= m <= u64::MAX && (best matches Some(t) ==> m < t.0)
                    ==> grant_due(
                    *h,
                    h.grants@[k],
                    m,
                ) == grant_due(*h, h.grants@[k], now as int),
            // `best` is the first threshold or one where some grant owes more.
            best matches Some(t) ==> best == first || exists|k: int|
                0 <= k < i && grant_due(*h, #[trigger] h.grants@[k], now as int).len() < grant_due(
                    *h,
                    h.grants@[k],
                    t.0 as int,
                ).len(),
        decreases h.grants.len() - i,
    {
        let grant = &h.grants[i];
        let ghost before = best;
        if grant.recalled.is_some() {
            // One held back by a request or a lock is let go by an event.
            if (grant.drained || grant.opens == 0) && grant.adopted && !unsent(&h.entries, grant.number) && !under(&h.crossings, &grant.node)
                && !locked(&h.locks, grant.number) && grant.lent_at.0 <= u64::MAX - h.lend.0 {
                let back = grant.lent_at.0 + h.lend.0;
                best = sooner(best, back, now);
                proof {
                    if best != before {
                        assert(grant_due(*h, h.grants@[i as int], now as int).len() == 0);
                        assert(grant_due(*h, h.grants@[i as int], back as int).len() == 1);
                    }
                }
            }
        }
        i += 1;
    }
    proof {
        let n = h.grants@.len() as int;
        assert forall|m: u64|
            now <= m && (best matches Some(t) ==> m < t.0) implies #[trigger] due_at(
            *h,
            Clock { now: Millis(m), ..clock },
        ) == due_at(*h, clock) by {
            assert(sync_at(*h, m as int) == sync_at(*h, now as int));
            assert(h.grants@.len() > 0 ==> ((m >= renew_from(*h)) == (now >= renew_from(*h))));
            grants_same(*h, n, m as int, now as int);
        }
        if let Some(t) = best {
            grants_grow(*h, n, now as int, t.0 as int);
            assert(due_at(*h, Clock { now: t, ..clock }).len() > due_at(*h, clock).len());
        }
    }
    best
}

}
