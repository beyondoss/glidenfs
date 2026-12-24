//! Stateright drives `ownership::server::step`, `ownership::holder::call` and
//! `ownership::holder::step` against two holders, one plain NFS client, a server disk, a network that
//! loses, repeats and reorders, and a platform that pauses, resumes, copies
//! and stops.
//!
//! The tree is the folder `d` with the file `f` and the folder `e` with the
//! file `g`, and a second folder for another name of `f`. Each scenario
//! allows a few of the faults, a few times each, with at most three messages
//! in flight.
//!
//! Liveness: from every state where someone waits, a fair run (holders send,
//! messages arrive, holders ask to own again at once, time passes) serves
//! them within a bounded number of rounds.
//!
//! What is left out is listed in `ownership`'s header.
#![allow(clippy::indexing_slicing, reason = "the model's own fixed tables")]
use std::collections::BTreeSet;

mod scenarios;
mod transitions;
mod world;

use glidenfs_kernels::ownership::{
    holder::{self, Answer, Clock, Due, Holder, Kind, Saved},
    server,
};
use stateright::{Checker, Expectation, Model, Property};

use world::{Action, At, Change, Msg, Paused, Scenario, World};

struct Owned(Scenario);

/// Messages in flight at once: enough for any two to cross.
const IN_FLIGHT: usize = 3;
/// Rounds of the fair run: enough for two leases to pass.
const ROUNDS: usize = 10;

impl Owned {
    /// The second holder of a copy scenario does not run before the copy.
    fn unborn(&self, w: &World, h: usize) -> bool {
        h == 1 && self.0.copies > 0 && w.left.copies == self.0.copies
    }

    fn holder_actions(&self, w: &World, h: usize, out: &mut Vec<Action>) {
        let (s, side) = (&self.0, &w.holders[h]);
        if self.unborn(w, h) {
            return;
        }
        if side.dead {
            out.push(Action::Report(h));
            return;
        }
        if side.paused != Paused::No {
            out.push(Action::Resume(h));
            return;
        }
        if side.asked > 0 && !side.announced {
            out.extend(s.asks[h].iter().map(|&at| Action::Ask(h, at)));
        }
        for &at in s.files[h] {
            if w.left.writes > 0 {
                out.push(Action::Write(h, at));
                if s.borders {
                    out.push(Action::Border(h, at));
                }
            }
        }
        if w.left.fsyncs > 0 && side.want < holder::log_end(&side.h) {
            out.push(Action::Fsync(h));
        }
        if !side.locked && !side.announced && side.taken < s.locks[h] {
            out.push(Action::Lock(h));
        }
        if side.locked && !side.revoked {
            out.push(Action::Unlock(h));
        }
        if side.revoked {
            out.push(Action::Heard(h));
        }
        if side.generation != side.h.generation {
            out.push(Action::Wake(h));
        }
        if side.h.written < holder::log_end(&side.h) {
            out.push(Action::Written(h));
        }
        if side.h.lost && !side.locked {
            out.push(Action::Clear(h));
        }
        let due = owed(&side.h, w.clock(h));
        out.extend(due.into_iter().map(|d| Action::Pump(h, d)));
    }

    fn platform_actions(&self, w: &World, h: usize, out: &mut Vec<Action>) {
        let side = &w.holders[h];
        let present = !self.0.asks[h].is_empty() && !self.unborn(w, h);
        if w.left.deaths > 0 && present && !side.dead {
            out.push(Action::Die(h));
        }
        if w.left.crashes > 0 && present && side.paused == Paused::No {
            out.push(Action::Crash(h));
        }
        if w.left.reboots > 0 && present && side.paused == Paused::No && !side.announced {
            out.push(Action::Reboot(h, true));
            out.push(Action::Reboot(h, false));
        }

        if w.left.pauses > 0 && present && side.paused == Paused::No && !side.announced {
            out.push(Action::Announce(h));
            out.push(Action::Pause(h));
        }
        if side.announced && side.paused == Paused::No {
            let owner = w.owner(h);
            let none = !w.server.grants.iter().any(|g| g.owner == owner);
            if none && side.h.grants.is_empty() {
                out.push(Action::Slept(h));
            }
            out.push(Action::Bound(h));
        }
    }

    /// One round of a fair run.
    fn round(&self, w: &mut World) {
        let s = &self.0;
        let go = |w: &mut World, action: Action| {
            if let Some(next) = w.apply(s, action) {
                *w = next;
            }
            // A writer that never stops never leaves its log empty.
            for h in 0..2 {
                if s.nonstop
                    && !s.files[h].is_empty()
                    && w.holders[h].h.entries.is_empty()
                    && let Some(next) = w.apply(s, Action::Write(h, s.files[h][0]))
                {
                    *w = next;
                }
            }
        };
        for h in 0..2 {
            if w.holders[h].paused != Paused::No || self.unborn(w, h) {
                continue;
            }
            if w.holders[h].generation != w.holders[h].h.generation {
                go(w, Action::Wake(h));
            }
            if w.holders[h].locked && !w.holders[h].revoked {
                go(w, Action::Unlock(h));
            }
            go(w, Action::Written(h));
            for due in owed(&w.holders[h].h, w.clock(h)) {
                go(w, Action::Pump(h, due));
            }
        }
        while let Some(&(owner, _)) = w.running.first() {
            go(w, Action::Finish(owner, true));
        }
        while let Some(&(owner, upto, disk)) = w.flushes.first() {
            go(w, Action::Flushed(owner, upto, disk));
        }
        for number in w.server.recalled.clone() {
            if let Some(h) = w
                .server
                .grants
                .iter()
                .find(|g| g.number == number)
                .map(|g| g.owner)
            {
                go(w, Action::Recall(World::holder_of(h), number));
            }
        }
        for msg in w.net.clone() {
            if msg
                .for_holder()
                .is_none_or(|h| w.holders[h].paused == Paused::No)
            {
                go(w, Action::Deliver(msg));
            }
        }
        if !w.known {
            go(w, Action::Reclaim);
        }
        // A greedy holder asks again as soon as it has given back, ahead of
        // the waiter's retry.
        for h in 0..2 {
            let side = &w.holders[h];
            if side.paused != Paused::No || self.unborn(w, h) || side.announced {
                continue;
            }
            if side.h.grants.is_empty() {
                for &at in s.asks[h] {
                    w.holders[h].asked = w.holders[h].asked.max(1);
                    go(w, Action::Ask(h, at));
                }
            }
        }
        for msg in w.net.clone() {
            if matches!(msg, Msg::Ask { .. } | Msg::Granted { .. }) {
                go(w, Action::Deliver(msg));
            }
        }
        go(w, Action::Try);
        for owner in lapsed(w) {
            go(w, Action::LeaseEnd(owner));
        }
        go(w, Action::Tick);
    }

    /// Whether the fair run gets `done` to hold.
    fn eventually(&self, from: &World, done: impl Fn(&World) -> bool) -> bool {
        let mut w = from.clone();
        for _ in 0..ROUNDS {
            if done(&w) {
                return true;
            }
            self.round(&mut w);
        }
        done(&w)
    }
}

/// R3 and R2: a holder that would answer alone has seen every other change,
/// and no one else would answer for the same file.
fn exclusive(m: &Owned, w: &World) -> bool {
    let s = &m.0;
    let alone = |h: usize, at: At| {
        w.holders[h].paused == Paused::No && w.answer(s, h, at, Kind::Read).1 == Answer::Local
    };
    let used = [At::D, At::F, At::E, At::G, At::Link];
    used.into_iter().all(|at| {
        let file = w.file(at);
        let shared = used.into_iter().any(|b| w.file(b) == file && alone(1, b));
        let delegated = w.delegated.is_some_and(|d| w.file(d) == file);
        !(alone(0, at) && shared)
            && (0..2).all(|h| {
                if !alone(h, at) {
                    return true;
                }
                // The holder's copy is as old as the newest grant over it: it
                // is dropped whenever one of those goes.
                let names = World::names(s, at).0;
                let newest = w.holders[h]
                    .h
                    .grants
                    .iter()
                    .filter(|g| names.iter().any(|n| n.starts_with(&g.node)))
                    .map(|g| g.number)
                    .max();
                let stale = newest.is_some_and(|number| w.dirty.contains(&(number, file)));
                !(stale || delegated || w.holders[h].revoked && file == At::F)
            })
    })
}

/// Owners whose lease has run out and who still hold something.
fn lapsed(w: &World) -> BTreeSet<u64> {
    w.server
        .grants
        .iter()
        .map(|g| g.owner)
        .filter(|o| !w.ended.contains(o) && w.lease.get(o).is_none_or(|&until| w.now >= until))
        .collect()
}

/// What a holder owes, its range of entries one position at a time: any of
/// them may be on the wire.
fn owed(h: &Holder, clock: Clock) -> Vec<Due> {
    holder::due(h, clock)
        .into_iter()
        .flat_map(|due| match due {
            Due::Entries { from, upto } => (from..=upto)
                .map(|seq| Due::Entries { from: seq, upto })
                .collect(),
            other => vec![other],
        })
        .collect()
}

/// F3: what a running change writes to is still its owner's.
fn running_owned(m: &Owned, w: &World) -> bool {
    w.running.iter().all(|(owner, change)| {
        let names = World::names(&m.0, change.at).0;
        w.server
            .grants
            .iter()
            .any(|g| g.owner == *owner && names.iter().any(|n| n.starts_with(&g.node)))
    })
}

/// R1 and R4: what a holder counts as saved is durable, and the server has a
/// prefix of the holder's changes, in order.
fn saved_and_ordered(_: &Owned, w: &World) -> bool {
    (0..2).all(|h| {
        let side = &w.holders[h];
        let by = h as u64;
        let mine = |c: &&Change| c.by == by && c.epoch == side.epoch;
        let there: Vec<_> = w.disk.iter().filter(mine).collect();
        let made: Vec<_> = side.history.iter().filter(mine).collect();
        let ordered = made.starts_with(&there);
        let base = usize::try_from(side.h.base - side.skipped).unwrap_or(usize::MAX);
        let durable = &w.disk[..w.synced];
        let kept = side
            .history
            .iter()
            .take(base)
            .all(|c| durable.contains(c) || w.cut.contains(&c.id));
        let synced = holder::saved(&side.h, side.want) != Saved::Yes || side.want <= side.h.base;
        ordered && kept && synced
    })
}

/// After a reboot a holder knows no grant; what it kept is still its own
/// while the server has the grant it was made under.
fn resendable(w: &World, h: usize) -> bool {
    w.holders[h].h.entries.iter().any(|e| {
        let mut grants = w.server.grants.iter();
        grants.any(|g| g.owner == w.owner(h) && g.number == e.number)
    })
}

/// Lost work is never silent: a change not on the server's disk is still in
/// the log, and the holder either still owns what it was made under or says it
/// is lost. A sandbox that died took its programs with it.
fn never_silent(_: &Owned, w: &World) -> bool {
    w.holders.iter().enumerate().all(|(h, side)| {
        let waiting = side
            .history
            .iter()
            .any(|c| c.by == h as u64 && !w.disk.contains(c));
        // Between a reboot and the server's word, and before a copy is told,
        // the log is not yet what the programs saw.
        side.dead
            || side.kept.is_some()
            || side.generation != side.h.generation
            || side.history.len() as u64 + side.skipped == holder::log_end(&side.h)
                && (!waiting || side.h.lost || !side.h.grants.is_empty() || resendable(w, h))
    })
}

/// Whether `h`'s program could still do I/O believing it holds the lock.
fn acts_locked(m: &Owned, w: &World, h: usize) -> bool {
    let side = &w.holders[h];
    // Under a lock only its grant protects, its I/O goes through the grant;
    // otherwise the server's lock is what it relies on.
    let protected = if side.h.locks.is_empty() {
        w.lock == Some(h)
    } else {
        w.answer(&m.0, h, At::F, Kind::Read).1 != Answer::Wait
    };
    side.locked && !side.revoked && !side.h.lost && side.paused == Paused::No && protected
}

/// R5: one party can act under the lock, and a holder whose lock was given to
/// another meanwhile never acts under it again.
fn one_lock(m: &Owned, w: &World) -> bool {
    let holding = (0..2).filter(|&h| acts_locked(m, w, h)).count();
    holding + usize::from(w.plain_locked) <= 1
        && (0..2).all(|h| !(w.holders[h].stolen && acts_locked(m, w, h)))
}

/// A lock a program holds is at the server, or listed by its holder, or the
/// holder says it is lost.
fn lock_never_silent(_: &Owned, w: &World) -> bool {
    w.holders.iter().enumerate().all(|(h, side)| {
        !side.locked
            || side.revoked
            || side.dead
            || side.h.lost
            || w.lock == Some(h)
            || !side.h.locks.is_empty() && !side.h.grants.is_empty()
    })
}

/// R6: a sleeper that was announced owns nothing.
fn clean_sleep(_: &Owned, w: &World) -> bool {
    w.holders.iter().enumerate().all(|(h, side)| {
        side.paused != Paused::Clean || !w.server.grants.iter().any(|g| g.owner == w.owner(h))
    })
}

/// R8: room was promised for every holder that owns something.
fn room(m: &Owned, w: &World) -> bool {
    server::promised(&w.server.grants, u64::MAX) <= m.0.room
}

/// The cap slows the writer.
fn capped(m: &Owned, w: &World) -> bool {
    w.holders
        .iter()
        .all(|side| side.h.entries.len() as u64 <= m.0.cap)
}

/// Every waiter is served.
fn served(m: &Owned, w: &World) -> bool {
    let plain = w.waiting.is_none() || m.eventually(w, |w| w.waiting.is_none());
    let fsyncs = (0..2).all(|h| {
        let side = &w.holders[h];
        side.paused != Paused::No
            || holder::saved(&side.h, side.want) != Saved::NotYet
            || m.eventually(w, |w| {
                holder::saved(&w.holders[h].h, w.holders[h].want) != Saved::NotYet
            })
    });
    let renames = (0..2).all(|h| {
        w.holders[h].paused != Paused::No
            || w.holders[h].blocked.is_none()
            || m.eventually(w, |w| w.holders[h].blocked.is_none())
    });
    plain && fsyncs && renames
}

/// An announced pause completes without the bound while nothing fails.
fn gives_back(m: &Owned, w: &World) -> bool {
    (0..2).all(|h| {
        let side = &w.holders[h];
        !side.announced
            || side.paused != Paused::No
            || m.eventually(w, |w| {
                w.holders[h].h.lost || !w.server.grants.iter().any(|g| g.owner == w.owner(h))
            })
    })
}

impl Model for Owned {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        vec![World::new(&self.0)]
    }

    fn actions(&self, w: &World, out: &mut Vec<Action>) {
        for h in 0..2 {
            self.holder_actions(w, h, out);
            self.platform_actions(w, h, out);
        }
        for msg in &w.net {
            if msg
                .for_holder()
                .is_some_and(|h| w.holders[h].paused != Paused::No)
            {
                continue;
            }
            out.push(Action::Deliver(msg.clone()));
            if w.left.dups > 0 {
                out.push(Action::Dup(msg.clone()));
            }
            if w.left.drops > 0 {
                out.push(Action::Drop(msg.clone()));
            }
        }
        for g in &w.server.grants {
            let h = World::holder_of(g.owner);
            if w.server.recalled.contains(&g.number) {
                out.push(Action::Recall(h, g.number));
            }
        }
        if w.waiting.is_some() {
            out.push(Action::Try);
        } else {
            let todo = self
                .0
                .plain
                .iter()
                .enumerate()
                .filter(|(i, _)| w.todo & (1 << i) != 0);
            out.extend(todo.map(|(_, &u)| Action::Want(u)));
        }
        if w.delegated.is_some() || w.plain_locked {
            out.push(Action::Done);
        }
        if w.left.ticks > 0 {
            out.push(Action::Tick);
        }
        if w.left.restarts > 0 {
            out.push(Action::Restart);
        }
        if w.left.drifts > 0 {
            out.push(Action::Drift);
        }
        out.extend(lapsed(w).into_iter().map(Action::LeaseEnd));
        if let Some(&(owner, _)) = w.running.first() {
            out.push(Action::Finish(owner, true));
            if w.left.fails > 0 {
                out.push(Action::Finish(owner, false));
            }
        }
        for &(owner, upto, disk) in &w.flushes {
            out.push(Action::Flushed(owner, upto, disk));
        }
        if !w.known {
            out.push(Action::Reclaim);
        }
        if w.left.copies > 0 {
            out.push(Action::Copy);
        }
    }

    fn next_state(&self, w: &World, action: Action) -> Option<World> {
        w.apply(&self.0, action)
    }

    fn within_boundary(&self, w: &World) -> bool {
        w.net.len() <= IN_FLIGHT
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("nothing forbidden happened", |_, w: &World| {
                w.broken.is_none()
            }),
            Property::always("one owner, and it has seen everything", exclusive),
            Property::always("saved is durable and in order", saved_and_ordered),
            Property::always("a running change is its owner's", running_owned),
            Property::always("lost work is never silent", never_silent),
            Property::always("one lock holder", one_lock),
            Property::always("a lock is never silently gone", lock_never_silent),
            Property::always("an announced sleeper owns nothing", clean_sleep),
            Property::always("room was promised", room),
            Property::always("the cap holds", capped),
            Property::always("every waiter is served", served),
            Property::always("an announced pause completes", gives_back),
            Property::sometimes(LOCAL, |_, w: &World| !w.holders[0].history.is_empty()),
            Property::sometimes(DURABLE, |_, w: &World| w.holders[0].h.base > 0),
            Property::sometimes(STREAMED, |_, w: &World| {
                let changes = w
                    .net
                    .iter()
                    .filter(|m| matches!(m, Msg::Change { owner: 0, .. }));
                changes.count() > 1
            }),
            Property::sometimes(RETURNED, |_, w: &World| {
                w.holders[0].h.base > 0 && w.server.grants.is_empty() && w.cut.is_empty()
            }),
            Property::sometimes(SERVED, |m: &Owned, w: &World| {
                w.waiting.is_none() && usize::from(w.todo) + 1 < (1 << m.0.plain.len())
            }),
            Property::sometimes(TWO, |_, w: &World| {
                w.server
                    .grants
                    .iter()
                    .any(|g| World::holder_of(g.owner) == 0)
                    && w.server
                        .grants
                        .iter()
                        .any(|g| World::holder_of(g.owner) == 1)
            }),
            Property::sometimes(CUT, |_, w: &World| !w.cut.is_empty()),
            Property::sometimes(LOST, |_, w: &World| w.holders.iter().any(|s| s.h.lost)),
            Property::sometimes(REVOKED, |_, w: &World| w.holders[0].revoked),
            Property::sometimes(ALONE, |_, w: &World| !w.holders[0].h.locks.is_empty()),
            Property::sometimes(HANDED, |_, w: &World| {
                w.holders[0].locked && w.lock == Some(0) && w.server.recalled.len() == 1
            }),
            Property::sometimes(FULL, |m: &Owned, w: &World| {
                w.holders[0].h.entries.len() as u64 == m.0.cap
            }),
        ]
    }
}

const LOCAL: &str = "a change is answered alone";
const DURABLE: &str = "a change becomes durable";
const STREAMED: &str = "two changes are on the wire at once";
const RETURNED: &str = "a grant is given back with its changes";
const SERVED: &str = "the plain client is served";
const TWO: &str = "two holders own at once";
const CUT: &str = "a holder is cut off with changes unsent";
const LOST: &str = "a holder reports loss";
const REVOKED: &str = "a lock is revoked";
const ALONE: &str = "a lock is held without the server";
const HANDED: &str = "a local lock is taken at the server on recall";
const FULL: &str = "the log reaches its cap";

/// Explore `scenario`, require every rule to hold and every witness to be
/// reached.
fn check(scenario: Scenario, witnesses: &[&str]) {
    let checker = Owned(scenario)
        .checker()
        .threads(std::thread::available_parallelism().map_or(1, usize::from))
        .target_state_count(LIMIT)
        .spawn_bfs()
        .join();
    println!(
        "OWNERSHIP states={} unique={} depth={}",
        checker.state_count(),
        checker.unique_state_count(),
        checker.max_depth()
    );
    let mut broken = Vec::new();
    let mut reached = Vec::new();
    for (name, path) in checker.discoveries() {
        if checker.model().property(name).expectation == Expectation::Sometimes {
            reached.push(name);
        } else {
            let why = path.last_state().broken;
            println!("RED {name} {why:?}: {:?}", path.into_actions());
            broken.push(name);
        }
    }
    let unreached: Vec<_> = witnesses.iter().filter(|w| !reached.contains(w)).collect();
    println!("OWNERSHIP broken={broken:?} unreached={unreached:?}");
    assert!(broken.is_empty(), "a property is broken");
    assert!(unreached.is_empty(), "the scenario is vacuous");
    assert!(checker.state_count() < LIMIT, "the scenario did not close");
}

/// A scenario that grows past this has lost its bound.
const LIMIT: usize = 30_000_000;
