//! Stateright drives [`Turns`] against sandboxes that try to keep every slot.
//!
//! Principal 0 is honest: it asks before each unit of time passes (the
//! fairness axiom: a waiting owner asks at least once a lease). The others may
//! at any point ask, finish, or do neither, so they can take a slot and never
//! finish, ask again the moment they are dropped, or wait in line without
//! taking their turn. Time passing drops what has been held for a lease, as
//! the server's tick does: every stale one, whatever else its owner is doing
//! (`drop_stale_names` in the server releases under its table lock alone).
//!
//! The server may begin to work on a holder's names (its last page: `work`),
//! and a log may end (`retain`). The names are then in memory until the work
//! ends, so the slot stays with them: a second axiom ends the work within
//! [`WORK`] units, longer than a lease. A holder that gets further is renewed
//! (`renew`: the server after its lookup, and after each change of the repeat),
//! which gives it a lease more, as often as it likes: how long a log is is its
//! holder's to say. What bounds it is the kernel's [`HOLD_LEASES`].
//!
//! Bounds: two slots, one honest sandbox with one owner and three others, a
//! lease of two units, work of three. Time stops once the honest one is served
//! or has waited past [`BOUND`].
use glidenfs_kernels::{
    ownership::{Millis, OwnerId, Principal},
    turns::{FORGIVEN_LEASES, HOLD_LEASES, Turns},
};
use stateright::{Checker, Model, Property};
use std::collections::BTreeMap;

const SLOTS: usize = 2;
const OTHERS: u8 = 3;
const LEASE: Millis = Millis(2);
/// Units of time the server's work may take: past a lease.
const WORK: u64 = 3;
/// Units of time the honest one may wait. A slot is held for at most a lease
/// before its first renewal, [`HOLD_LEASES`] after it, and the work going on at
/// either end; that, for each of the others and for itself.
const BOUND: u64 = (OTHERS as u64 + 1) * ((1 + HOLD_LEASES) * LEASE.0 + 2 * WORK);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct World {
    turns: Turns,
    now: u64,
    /// Whose names the server is working on, and since when: they are in its
    /// memory.
    working: BTreeMap<u8, u64>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Action {
    Ask(u8),
    Finish(u8),
    /// The server begins on the names of a holder.
    Work(u8),
    /// One gets further: its lookup is done, or a change of its repeat ran.
    Renew(u8),
    /// The log of one ends.
    End(u8),
    Tick,
}

fn owner(n: u8) -> OwnerId {
    OwnerId(u128::from(n))
}

fn claim(turns: &mut Turns, n: u8, now: u64) {
    turns.claim(owner(n), Principal(u64::from(n)), Millis(now), LEASE);
}

fn holds(w: &World, n: u8) -> bool {
    w.turns.held().iter().any(|turn| turn.owner == owner(n))
}

fn served(w: &World) -> bool {
    w.turns.held().iter().any(|turn| turn.owner == owner(0))
}

struct Line;

impl Model for Line {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        vec![World {
            turns: Turns::new(SLOTS),
            now: 0,
            working: BTreeMap::new(),
        }]
    }

    fn actions(&self, w: &World, actions: &mut Vec<Action>) {
        if served(w) || w.now > BOUND {
            return;
        }
        for n in 1..=OTHERS {
            actions.extend([Action::Ask(n), Action::End(n)]);
            // One being worked on is in the server's call: it sends nothing
            // that would finish it.
            if !w.working.contains_key(&n) {
                actions.extend([Action::Finish(n), Action::Work(n)]);
            }
            if holds(w, n) {
                actions.push(Action::Renew(n));
            }
        }
        actions.push(Action::Tick);
    }

    fn next_state(&self, w: &World, action: Action) -> Option<World> {
        let mut next = w.clone();
        match action {
            Action::Ask(n) => claim(&mut next.turns, n, next.now),
            Action::Finish(n) => next.turns.release(owner(n)),
            Action::Work(n) => {
                if next.turns.work(owner(n), Millis(next.now), LEASE) {
                    next.working.insert(n, next.now);
                }
            }
            Action::Renew(n) => {
                if next.turns.renew(owner(n), Millis(next.now)) {
                    next.working.remove(&n);
                }
            }
            Action::End(n) => {
                let gone = owner(n);
                next.turns.retain(|o| *o != gone);
            }
            Action::Tick => {
                claim(&mut next.turns, 0, next.now);
                // Served on asking: no time passes.
                if !served(&next) {
                    next.now += 1;
                    // Work that has taken its time ends, and frees its slot.
                    let now = next.now;
                    for (&n, &since) in &w.working {
                        if now >= since + WORK {
                            next.working.remove(&n);
                            next.turns.release(owner(n));
                        }
                    }
                    for stale in next.turns.stale(Millis(now), LEASE) {
                        next.turns.release(stale);
                    }
                }
            }
        }
        (next != *w).then_some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "a waiting owner is served within the bound",
                |_, w: &World| served(w) || w.now <= BOUND,
            ),
            Property::always("no more are held than there are slots", |_, w: &World| {
                w.turns.held().len() <= SLOTS
            }),
            Property::always("a sandbox holds or waits once", |_, w: &World| {
                let all: Vec<_> = w.turns.held().iter().chain(w.turns.waiting()).collect();
                all.iter()
                    .enumerate()
                    .all(|(i, a)| all.iter().skip(i + 1).all(|b| a.principal != b.principal))
            }),
            Property::always("names in memory have their slot", |_, w: &World| {
                w.working
                    .keys()
                    .all(|&n| w.turns.held().iter().any(|turn| turn.owner == owner(n)))
            }),
            Property::sometimes("a renewed holder is past a lease", |_, w: &World| {
                w.turns
                    .held()
                    .iter()
                    .any(|turn| turn.since.is_some_and(|since| w.now > since.0 + LEASE.0))
            }),
            Property::sometimes("work outlasts a lease", |_, w: &World| {
                w.working.values().any(|&since| w.now >= since + LEASE.0)
            }),
            Property::sometimes("the honest one waits and is served", |_, w: &World| {
                served(w) && w.now > 0
            }),
        ]
    }
}

#[test]
fn a_waiting_owner_is_served_within_a_bound() {
    let checker = Line.checker().spawn_bfs().join();
    checker.assert_properties();
}

/// Audit 12 C1: a holder renewed every lease without end loses its slot all the
/// same, [`HOLD_LEASES`] after the first.
#[test]
fn a_renewed_holder_is_taken_back() {
    let mut turns = Turns::new(1);
    assert!(turns.claim(owner(1), Principal(1), Millis(0), LEASE));
    let end = HOLD_LEASES * LEASE.0;
    for now in 0..end {
        assert!(turns.renew(owner(1), Millis(now)));
        assert!(turns.stale(Millis(now), LEASE).is_empty(), "{now}");
    }
    assert!(turns.renew(owner(1), Millis(end)));
    assert_eq!(turns.stale(Millis(end), LEASE), [owner(1)]);
    assert!(!turns.claim(owner(1), Principal(1), Millis(end), LEASE));
    assert!(!turns.work(owner(1), Millis(end), LEASE));
}

/// The lease of [`Twins`]: one unit, so that forgiveness ends within it.
const TWIN_LEASE: Millis = Millis(1);

/// Two owners of one sandbox, which has one slot between them (audit 13 L13-3,
/// C13-2). Either asks, finishes or does neither, in any order, so one can take
/// every turn. Time passing drops what has been held for a lease.
struct Twins;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Pair {
    turns: Turns,
    now: u64,
    /// When each was first refused, by the model's own count.
    first: [Option<u64>; 2],
    broken: bool,
    /// The last ask was of one whose sibling had the slot.
    behind_sibling: Option<bool>,
}

impl Model for Twins {
    type State = Pair;
    type Action = Action;

    fn init_states(&self) -> Vec<Pair> {
        vec![Pair {
            turns: Turns::new(1),
            now: 0,
            first: [None; 2],
            broken: false,
            behind_sibling: None,
        }]
    }

    fn actions(&self, w: &Pair, actions: &mut Vec<Action>) {
        if w.now > FORGIVEN_LEASES * TWIN_LEASE.0 + 1 {
            return;
        }
        for n in 0..2 {
            actions.extend([Action::Ask(n), Action::Finish(n)]);
        }
        actions.push(Action::Tick);
    }

    fn next_state(&self, w: &Pair, action: Action) -> Option<Pair> {
        let mut next = w.clone();
        next.behind_sibling = None;
        let now = Millis(w.now);
        match action {
            Action::Ask(n) => {
                if !next.turns.claim(owner(n), Principal(1), now, TWIN_LEASE) {
                    let sibling = next.turns.held().iter().any(|t| t.owner != owner(n));
                    let forgiven = next.turns.forgive(owner(n), now, TWIN_LEASE);
                    // n is 0 or 1 (see actions), so the slot is always there.
                    let slot = next.first.get_mut(usize::from(n))?;
                    let first = *slot.get_or_insert(w.now);
                    next.broken |= forgiven != (w.now < first + FORGIVEN_LEASES * TWIN_LEASE.0);
                    next.behind_sibling = sibling.then_some(forgiven);
                }
            }
            Action::Finish(n) => next.turns.release(owner(n)),
            Action::Tick => {
                next.now += 1;
                for stale in next.turns.stale(Millis(next.now), TWIN_LEASE) {
                    next.turns.release(stale);
                }
            }
            Action::Work(_) | Action::Renew(_) | Action::End(_) => return None,
        }
        (next != *w).then_some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "a waiting owner is forgiven for so long from its first wait, and no longer",
                |_, w: &Pair| !w.broken,
            ),
            Property::sometimes("one behind its sibling is forgiven", |_, w: &Pair| {
                w.behind_sibling == Some(true)
            }),
            Property::sometimes("one behind its sibling is counted", |_, w: &Pair| {
                w.behind_sibling == Some(false)
            }),
        ]
    }
}

#[test]
fn a_sibling_keeps_no_owner_forgiven() {
    let checker = Twins.checker().spawn_bfs().join();
    checker.assert_properties();
}
