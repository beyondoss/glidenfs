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
//! Bounds: two slots, one honest sandbox with one owner and three others, a
//! lease of two units. Time stops once the honest one is served or has waited
//! past [`BOUND`].
use glidenfs_kernels::{
    ownership::{Millis, OwnerId, Principal},
    turns::Turns,
};
use stateright::{Checker, Model, Property};

const SLOTS: usize = 2;
const OTHERS: u8 = 3;
const LEASE: Millis = Millis(2);
/// Units of time the honest one may wait: two leases for each of the others
/// and for itself.
const BOUND: u64 = (OTHERS as u64 + 1) * 2 * LEASE.0;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct World {
    turns: Turns,
    now: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Action {
    Ask(u8),
    Finish(u8),
    Tick,
}

fn owner(n: u8) -> OwnerId {
    OwnerId(u128::from(n))
}

fn claim(turns: &mut Turns, n: u8, now: u64) {
    turns.claim(owner(n), Principal(u64::from(n)), Millis(now), LEASE);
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
        }]
    }

    fn actions(&self, w: &World, actions: &mut Vec<Action>) {
        if served(w) || w.now > BOUND {
            return;
        }
        for n in 1..=OTHERS {
            actions.extend([Action::Ask(n), Action::Finish(n)]);
        }
        actions.push(Action::Tick);
    }

    fn next_state(&self, w: &World, action: Action) -> Option<World> {
        let mut next = w.clone();
        match action {
            Action::Ask(n) => claim(&mut next.turns, n, next.now),
            Action::Finish(n) => next.turns.release(owner(n)),
            Action::Tick => {
                claim(&mut next.turns, 0, next.now);
                // Served on asking: no time passes.
                if !served(&next) {
                    next.now += 1;
                    for stale in next.turns.stale(Millis(next.now), LEASE) {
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
