//! Stateright drives `ownership::server::step`, `ownership::holder::call` and
//! `ownership::holder::step` against two or three holders, one plain NFS
//! client, a server disk, a network that loses, repeats and reorders, and a
//! platform that pauses, resumes, copies and stops.
//!
//! The tree is the folder `d` with the file `f` and the folder `e` with the
//! file `g`, and a second folder for another name of `f`. Each scenario
//! allows a few of the faults, a few times each, with at most three messages
//! in flight.
//!
//! Liveness: from every state where someone waits, a fair run (holders send,
//! messages arrive, holders ask to own again at once, time passes) serves
//! them within a bounded number of rounds. That time passes is the
//! assumption a holder that never answers a recall (`mute`) needs: it is
//! overdue a lease after someone waits, and ended a lease later.
//!
//! Two take backs may wait for one another. A restarted server's holders
//! reclaim their opens and locks as any client's request, and an ADOPT of a
//! file it cannot place asks as one does: each may be told to wait for the
//! other's grant. The liveness rule finds a circle of them. During grace an
//! ADOPT is no new state and waits for no other grant, or a reclaim that waits
//! for its grant would wait for it.
//!
//! What each transition stands for in the code is in `INVENTORY.md`, and what
//! is left out of the kernels in `ownership`'s header. A third holder is in
//! two scenarios. Also left out: a sandbox's death closing what it had open;
//! the order in which the server's sweep reads the grants and the opens (one
//! step here, as under the owner's log); which names a walk puts in an index
//! (here all of them; `index_model.rs` has a change beside a walk); the
//! holder's lookup after the server cannot place its change; and the waits for
//! a grant since gone, which run out by themselves.
#![allow(clippy::indexing_slicing, reason = "the model's own fixed tables")]
use std::{
    collections::BTreeSet,
    sync::{Condvar, Mutex, PoisonError},
    time::Duration,
};

mod rules;
mod scenarios;
mod transitions;
mod world;

use glidenfs_kernels::ownership::{
    COOL_MS, GrantId, LockId, Millis, NodeId, Position,
    asks::Asks,
    holder::{self, Answer, Clock, Due, Holder, Kind, Saved, adopt_turn, link_sends},
    index::{Walk, wants_step},
    room::Takes,
    server,
};
use stateright::{Checker, Expectation, HasDiscoveries, Model, Property};

use world::{
    Action, At, CRASHED_BETWEEN, Change, Claim, Flight, HOLDERS, IDS, Item, Keep, MOUNTED_BETWEEN,
    MOVED_BETWEEN, Msg, Paused, Scenario, Side, World, id_of, oid,
};

struct Owned(Scenario);

/// Messages in flight at once: enough for any two to cross.
const IN_FLIGHT: usize = 3;
/// Rounds of the fair run: enough for two leases to pass.
const ROUNDS: usize = 10;

impl Owned {
    /// The second holder of a copy scenario does not run before the copy.
    fn unborn(&self, w: &World, h: usize) -> bool {
        h >= self.0.holders() || h == 1 && self.0.copies > 0 && w.left.copies == self.0.copies
    }

    /// The world with [`Scenario::lent`] lent, and each holder's file opened.
    fn start(&self) -> World {
        let s = &self.0;
        let mut w = World::new(s);
        if s.lent.is_empty() {
            return w;
        }
        // Somebody lately used a file in `D` which no scenario names.
        w.server.cooled.push(server::Cooled {
            node: [0, 1, 9].into_iter().map(NodeId).collect(),
            whole: false,
            until: Millis(COOL_MS),
        });
        let go = |w: &mut World, action: Action| {
            if let Some(next) = w.apply(s, action) {
                *w = next;
            }
        };
        let lend = |w: &mut World, h: usize, at: At| {
            w.holders[h].asked = 1;
            go(w, Action::Ask(h, at));
            while let Some(msg) = w.net.first().cloned() {
                go(w, Action::Deliver(msg));
            }
        };
        for &(h, at) in s.lent {
            lend(&mut w, h, at);
        }
        assert_eq!(w.server.grants.len(), s.lent.len(), "not all were lent");
        for h in 0..s.holders() {
            if s.opens && s.opens_of(h).is_some() {
                go(&mut w, Action::Open(h));
                assert!(w.holders[h].under.is_some(), "not opened under a grant");
            }
        }
        // The file is deleted while open, and the server takes it over as the
        // grant goes back: then it is lent again.
        for &(h, at) in s.lent {
            if !s.deleted(h) {
                continue;
            }
            go(&mut w, Action::Unlink(h, s.opened_by(h)));
            let number = w
                .server
                .grants
                .iter()
                .find(|g| g.node == at.node())
                .map(|g| g.number);
            assert!(number.is_some(), "not lent");
            if let Some(number) = number {
                w.server.recalled.push(number);
                go(&mut w, Action::Recall(h, number.0));
            }
            for _ in 0..40 {
                for due in sends(&w.holders[h], w.clock(h)) {
                    go(&mut w, Action::Pump(h, due));
                }
                while let Some(msg) = w.net.first().cloned() {
                    go(&mut w, Action::Deliver(msg));
                }
            }
            assert!(!w.owns(w.owner(h)), "the grant did not go back");
            assert!(
                !w.handed.is_empty(),
                "the deleted file is not at the server"
            );
            // Only the first: a file with no name, open at the server for
            // one client, lies anywhere, so the next is lent nothing more.
            lend(&mut w, h, at);
            assert_eq!(w.owns(w.owner(h)), h == 0, "lent again");
        }
        w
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
        // Nothing is borrowed before HELLO is answered.
        if side.asked > 0 && !side.announced && !side.greet && asks_for_folders(side) {
            out.extend(
                s.asks(h)
                    .iter()
                    .filter(|at| holder::may_ask(&side.h, &at.node()))
                    .map(|&at| Action::Ask(h, at)),
            );
        }
        for &at in s.files(h) {
            if w.left.writes > 0 {
                out.push(Action::Write(h, at));
                if s.borders && side.blocked.is_none() {
                    out.push(Action::Border(h, at));
                }
            }
            if w.left.unlinks > 0 {
                out.push(Action::Unlink(h, at));
            }
        }
        // A loss leaves nothing of an open file to close.
        if s.shuts && !side.h.lost && w.deleted_open(h).next().is_some() {
            out.push(Action::Shut(h));
        }
        if s.shuts
            && !side.h.lost
            && !side.no_session
            && side.h.grants.is_empty()
            && w.deleted_open(h).any(|c| w.handed.contains(&c.id))
        {
            out.push(Action::ShutHanded(h));
        }
        for &at in s.files(h) {
            // A store is through a mapping, which holds its file open, under
            // a grant that is not yet asked back. Only `f` is opened.
            let mapped = at == At::F
                && side.open
                && side
                    .h
                    .grants
                    .iter()
                    .any(|g| g.recalled.is_none() && Some(g.number) == side.under);
            if w.left.stores > 0 && side.mapped.is_none() && mapped {
                out.push(Action::Store(h, at));
            }
        }
        if side.mapped.is_some() {
            out.push(Action::Back(h));
        }
        for &at in s.files(h) {
            if s.looks {
                out.push(Action::Look(h, at));
            }
        }
        if w.left.full > 0
            && !side.h.grants.is_empty()
            && side.h.written.0 < holder::log_end(&side.h).0
        {
            out.push(Action::DiskFull(h));
        }
        if !side.half.is_empty() {
            out.push(Action::GiveAgain(h));
        }
        if side.reopen && side.half.is_empty() {
            out.push(Action::Reopen(h));
        }
        if s.opens && s.opens_of(h).is_some() && !side.open && !side.announced {
            out.push(Action::Open(h));
        }
        if s.reopens && side.open && side.mapped.is_none() && !side.announced {
            out.push(Action::Close(h));
        }
        if w.left.fsyncs > 0 && side.want < holder::log_end(&side.h).0 {
            out.push(Action::Fsync(h));
        }
        if !side.locked && !side.announced && side.taken < s.locks(h) {
            out.push(Action::Lock(h));
        }
        if side.locked && !side.no_session && (side.half.is_empty() || w.lock != Some(h)) {
            out.push(Action::Unlock(h));
            // Only for a lock taken alone: the server's are not listed.
            if !side.h.locks.is_empty() {
                out.push(Action::Relock(h));
                out.push(Action::Narrow(h));
            }
        }
        if side.no_session {
            out.push(Action::Heard(h));
        }
        if side.generation != side.h.generation {
            out.push(Action::Wake(h));
            if s.no_word {
                out.push(Action::NoWord(h));
            }
        }
        if side.h.written.0 < holder::log_end(&side.h).0 {
            out.push(Action::Written(h));
        }
        if side.h.lost && !side.locked {
            out.push(Action::Clear(h));
        }
        if side.awaited.is_some() && side.paused == Paused::No {
            out.push(Action::Answer(h));
        }
        let due = sends(side, w.clock(h));
        out.extend(due.into_iter().map(|d| Action::Pump(h, d)));
        if side.paused == Paused::No && !side.no_session && side.half.is_empty() && w.ready(h) {
            if !s.unanswered {
                out.push(Action::Execute(h));
            } else if side.flight == Flight::Unsent && !side.again {
                out.push(Action::Send(h));
            }
        }
        // What the server has, it runs whatever became of the worker; an
        // answer is taken by the worker that waits for it.
        if side.flight == Flight::Sent {
            out.push(Action::Execute(h));
        }
        if side.flight == Flight::Ran && !side.again {
            out.push(Action::Returned(h));
            if w.holds_back(h) {
                out.push(Action::PutOff(h));
            }
        }
        if side.again {
            out.push(Action::Replay(h));
        }
        if side.anew && !side.greet && !side.no_session {
            out.push(Action::Notice(h));
        }
    }

    fn platform_actions(&self, w: &World, h: usize, out: &mut Vec<Action>) {
        let side = &w.holders[h];
        let present = !self.0.asks(h).is_empty() && !self.unborn(w, h);
        if w.left.deaths > 0 && present && !side.dead {
            out.push(Action::Die(h));
        }
        if w.left.crashes > 0 && present && side.paused == Paused::No {
            out.push(Action::Crash(h));
        }
        // A sandbox put to sleep may be stopped, and booted again.
        let up = side.paused == Paused::No || side.announced;
        if w.left.reboots > 0 && present && !side.dead && up {
            out.push(Action::Reboot(h, true));
            out.push(Action::Reboot(h, false));
        }
        if w.left.remounts > 0 && present && side.paused == Paused::No {
            out.push(Action::Remount(h));
        }
        let can = !side.anew && !side.no_session && side.paused == Paused::No;
        if w.left.forgets > 0 && present && can {
            out.push(Action::Forget(h));
        }

        if w.left.pauses > 0 && present && side.paused == Paused::No && !side.announced {
            // The server has to hear it, on a session.
            if !side.no_session {
                out.push(Action::Announce(h));
            }
            out.push(Action::Pause(h));
        }
        if w.left.restores > 0 && h == 0 && !side.dead && side.paused == Paused::No {
            out.push(if w.snapshot.is_none() {
                Action::Snapshot
            } else {
                Action::Restore
            });
        }
        if side.announced && side.paused == Paused::No {
            let none = !w.owns(w.owner(h));
            if none && side.h.grants.is_empty() {
                out.push(Action::Slept(h));
            }
            out.push(Action::Bound(h));
        }
    }

    /// One round of a fair run.
    fn round(&self, w: &mut World, asks: &mut [Asks<Duration>; HOLDERS], tick: bool) {
        let s = &self.0;
        let go = |w: &mut World, action: Action| {
            if let Some(next) = w.apply(s, action) {
                *w = next;
            }
            // A writer that never stops never leaves its log empty.
            for h in 0..w.holders.len() {
                if s.nonstop
                    && !s.files(h).is_empty()
                    && w.holders[h].h.entries.is_empty()
                    && let Some(next) = w.apply(s, Action::Write(h, s.files(h)[0]))
                {
                    *w = next;
                }
            }
        };
        for h in 0..w.holders.len() {
            if w.holders[h].paused != Paused::No || self.unborn(w, h) {
                continue;
            }
            if w.holders[h].generation != w.holders[h].h.generation {
                go(w, Action::Wake(h));
            }
            if w.holders[h].locked && !w.holders[h].no_session {
                go(w, Action::Unlock(h));
            }
            if w.holders[h].no_session {
                go(w, Action::Heard(h));
            }
            if w.holders[h].anew {
                go(w, Action::Notice(h));
            }
            go(w, Action::GiveAgain(h));
            go(w, Action::Back(h));
            go(w, Action::Written(h));
            go(w, Action::Answer(h));
            for due in sends(&w.holders[h], w.clock(h)) {
                go(w, Action::Pump(h, due));
            }
        }
        go(w, Action::PlainReclaim);
        // The server walks what it wants indexed, a step a tick.
        if s.walks && w.index_wanted {
            for number in w
                .server
                .grants
                .iter()
                .map(|g| g.number.0)
                .collect::<Vec<_>>()
            {
                go(w, Action::Walk(number));
            }
        }
        while let Some(&(owner, ..)) = w.running.first() {
            go(w, Action::Finish(owner, true));
        }
        while let Some(&(owner, upto, disk)) = w.flushes.first() {
            go(w, Action::Flushed(owner, upto, disk, true));
        }
        go(w, Action::Moved);
        for number in w.server.recalled.clone() {
            if let Some(g) = w.server.grants.iter().find(|g| g.number == number) {
                let h = World::holder_of(id_of(g.owner));
                if !(w.holders[h].connecting || s.mute && h == 0) {
                    go(w, Action::Recall(h, number.0));
                }
            }
        }
        for h in 0..w.holders.len() {
            if w.holders[h].paused == Paused::No {
                go(w, Action::Replay(h));
                if s.unanswered && w.ready(h) && w.holders[h].flight == Flight::Unsent {
                    go(w, Action::Send(h));
                }
                if w.ready(h) && w.holders[h].half.is_empty() || w.holders[h].flight == Flight::Sent
                {
                    go(w, Action::Execute(h));
                }
                if w.holders[h].flight == Flight::Ran {
                    go(w, Action::Returned(h));
                }
            }
        }
        for (owner, number) in spent(w) {
            go(w, Action::Spent(owner, number));
        }
        for msg in w.net.clone() {
            if msg
                .for_holder()
                .is_none_or(|h| w.holders[h].paused == Paused::No)
                && !held_back(w, &msg)
            {
                go(w, Action::Deliver(msg));
            }
        }
        // Grace is long enough for everyone there to have said HELLO, and to
        // have reclaimed.
        if w.grace
            && w.holders
                .iter()
                .all(|side| !side.greet && side.half.is_empty() || side.paused != Paused::No)
            && w.plain_owed.is_empty()
        {
            go(w, Action::Reclaim);
        }
        // A greedy holder asks again as soon as it has given back, ahead of
        // the waiter's retry.
        for (h, ask) in asks.iter_mut().enumerate().take(w.holders.len()) {
            let side = &w.holders[h];
            if side.paused != Paused::No
                || self.unborn(w, h)
                || side.announced
                || side.greet
                || !asks_for_folders(side)
            {
                continue;
            }
            if side.h.grants.is_empty() {
                for &at in s.asks(h) {
                    // Its programs want the folder whether or not it is due.
                    w.holders[h].asked = w.holders[h].asked.max(1);
                    // As the client: the kernel says it may, then `Asks`.
                    let (held, node) = (&w.holders[h].h, at.node());
                    let now = Duration::from_millis(w.clock(h).now.0);
                    let (given, own) = (held.given.total(), held.given.own_call);
                    let due = holder::may_ask(held, &node)
                        && node
                            .last()
                            .is_some_and(|&folder| ask.due(folder, given, own, now));
                    if !due {
                        continue;
                    }
                    go(w, Action::Ask(h, at));
                }
            }
        }
        for msg in w.net.clone() {
            if matches!(msg, Msg::Ask { .. } | Msg::Granted { .. }) {
                go(w, Action::Deliver(msg));
            }
        }
        go(w, Action::Try(0));
        // A move that reads its name in a step of its own asks in the next.
        // And looks at the name again in a third.
        if s.raced || s.carried {
            go(w, Action::Try(0));
            go(w, Action::Try(0));
        }
        for owner in lapsed(w) {
            go(w, Action::Lapse(owner));
        }
        if tick {
            go(w, Action::Tick);
        }
    }

    /// Whether the fair run gets `done` to hold. In a calm scenario every
    /// holder answers, so it must get there without the server fencing one as
    /// overdue: that end would hide holders that wait on each other. Time
    /// passes there every third round, so an answer is well inside a lease,
    /// and there are three times the rounds: what a holder left under an
    /// owner it gave up still has to come back.
    fn eventually(&self, from: &World, done: impl Fn(&World) -> bool) -> bool {
        self.run(from, self.slow(), |w| done(w))
    }

    /// Every how many rounds of the fair run time passes. Where one take back
    /// waits for another's, the two take twice as long.
    fn slow(&self) -> usize {
        match (self.0.calm, self.0.unplaced_opens) {
            (false, _) => 1,
            (true, false) => 3,
            (true, true) => 6,
        }
    }

    /// Whether holder `h`, told to wait, is answered when its program asks
    /// again until it is. Each try is the kernel's own call and keeps what it
    /// leaves in the holder, as production does: a call that gives the
    /// holder's own grant back is what starts that.
    ///
    /// Time passes every third round in every scenario. A holder trusts its
    /// lease for two thirds of one after the request that extended it was
    /// sent, and the reply comes a round after the request: with time passing
    /// every round each try would find it just run out, whatever the holder
    /// does. Production renews with a third of the lease left and hears back
    /// well inside it.
    fn retried(&self, from: &World, h: usize, at: At, kind: Kind) -> bool {
        self.run(from, self.slow().max(3), |w| {
            let (next, answer) = w.answer(&self.0, h, at, kind);
            w.holders[h].h = next;
            answer != Answer::Wait || w.holders[h].no_session
        })
    }

    /// The fair run, time passing every `slow`th round.
    fn run(&self, from: &World, slow: usize, mut done: impl FnMut(&mut World) -> bool) -> bool {
        let mut w = from.clone();
        let mut asks = Default::default();
        let rounds = ROUNDS * slow;
        // And as long again after grace's deadline, where there is one.
        for round in 0..if self.0.expires { 2 * rounds } else { rounds } {
            if done(&mut w) {
                return true;
            }
            // Whose they are before it: a fenced holder gives its owner up as
            // soon as it hears.
            let owners = [oid(w.owner(0)), oid(w.owner(1))];
            self.round(&mut w, &mut asks, round % slow == slow - 1);
            // Where reclaimers may wait for one another, grace's deadline
            // ends it: after time for everyone who can reclaim to have.
            if self.0.expires
                && w.grace
                && round == rounds / 2
                && let Some(next) = w.apply(&self.0, Action::Reclaim)
            {
                w = next;
            }
            let mut logs = w.server.logs.iter();
            if self.0.calm && logs.any(|l| l.fenced.is_some() && owners.contains(&l.owner)) {
                return false;
            }
        }
        done(&mut w)
    }
}

/// R3 and R2: a holder that would answer alone has seen every other change,
/// and no one else would answer for the same file.
fn exclusive(m: &Owned, w: &World) -> bool {
    let s = &m.0;
    let alone = |h: usize, at: At| {
        w.holders[h].paused == Paused::No
            && !w.failed.contains(&w.owner(h))
            && w.answer(s, h, at, Kind::Read).1 == Answer::Local
    };
    let used = [At::D, At::F, At::E, At::G, At::Link];
    used.into_iter().all(|at| {
        let file = w.file(at);
        let shared = used.into_iter().any(|b| w.file(b) == file && alone(1, b));
        let delegated = w.delegated.is_some_and(|d| w.file(d) == file);
        !(alone(0, at) && shared)
            && (0..w.holders.len()).all(|h| {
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
                    .map(|g| g.number.0)
                    .max();
                let stale = newest.is_some_and(|number| w.dirty.contains(&(number, file)));
                !(stale || delegated || w.holders[h].no_session && file == At::F)
            })
    })
}

/// What a GRANT promised stays so: no folder lent has under it what another
/// client has open, locked or delegated at the server.
fn lent_apart(m: &Owned, w: &World) -> bool {
    w.server.grants.iter().all(|g| {
        let h = World::holder_of(id_of(g.owner));
        let used = w.used_by_others(&m.0, h);
        !used.into_iter().any(|at| w.lies(at).starts_with(&g.node))
    })
}

/// Owners whose lease has run out and who still hold something.
fn silent(w: &World) -> BTreeSet<u64> {
    w.server
        .grants
        .iter()
        .map(|g| id_of(g.owner))
        .filter(|&o| w.leased(o).is_none_or(|until| w.now >= until))
        .collect()
}

/// The grants of owner ids their holders gave up, which the link of each gives
/// back: nothing else does while the NFS client lives.
fn spent(w: &World) -> Vec<(u64, u64)> {
    w.server
        .grants
        .iter()
        .map(|g| (id_of(g.owner), g.number.0))
        .filter(|&(owner, _)| {
            let h = World::holder_of(owner);
            let side = &w.holders[h];
            owner != w.owner(h) && !side.dead && side.paused == Paused::No
        })
        .collect()
}

/// Owners whose lease has run out, who still hold something, and whom State
/// has not yet said so of.
fn lapsed(w: &World) -> BTreeSet<u64> {
    w.server
        .logs
        .iter()
        .filter(|l| !l.lapsed && !l.ending)
        .map(|l| id_of(l.owner))
        .filter(|&o| w.owns(o) && w.leased(o).is_none_or(|until| w.now >= until))
        .collect()
}

/// Whether `msg` is still with its sender: the link sends no GRANT or RELEASE before
/// every open and lock is given back to the server (`link_sends`).
fn held_back(w: &World, msg: &Msg) -> bool {
    // An owner given up asks without the gate (`Purpose::GivenUp`).
    matches!(msg, Msg::Release { owner, .. } | Msg::Ask { owner, .. }
    if !rules::may_send(
        w.holders[World::holder_of(*owner)].half.is_empty(),
        w.owner(World::holder_of(*owner)) != *owner,
        None,
    ))
}

/// Whether the holder's link asks for folders.
fn asks_for_folders(side: &Side) -> bool {
    !side.connecting && link_sends(side.half.is_empty(), None)
}

/// What the holder's link sends now: nothing while its process has yet to
/// start it.
fn sends(side: &Side, clock: Clock) -> Vec<Due> {
    let due = owed(&side.h, side.greet, clock);
    // One ADOPT at a time, by turns.
    let turn = adopt_turn(&due, side.adopt_refused.map(GrantId));
    due.into_iter()
        .filter(|&d| !side.connecting && link_sends(side.half.is_empty(), Some(d)))
        .filter(|&d| !matches!(d, Due::Adopt { number } if turn != Some(number)))
        .collect()
}

/// What a holder owes, its range of entries one position at a time: any of
/// them may be on the wire.
fn owed(h: &Holder, greet: bool, clock: Clock) -> Vec<Due> {
    // The first call on a new connection is HELLO.
    if greet && clock.generation == h.generation {
        let (boot, tail) = (h.boot, holder::log_end(h));
        return vec![Due::Hello { boot, tail }];
    }
    holder::due(h, clock)
        .into_iter()
        .flat_map(|due| match due {
            Due::Entries { from, upto } => (from.0..=upto.0)
                .map(|seq| Due::Entries {
                    from: Position(seq),
                    upto,
                })
                .collect(),
            other => vec![other],
        })
        .collect()
}

/// F3: what a running change writes to is still its owner's.
fn running_owned(m: &Owned, w: &World) -> bool {
    w.running.iter().all(|(owner, _, change, ..)| {
        let names = World::names(&m.0, change.at).0;
        w.server
            .grants
            .iter()
            .any(|g| g.owner == oid(*owner) && names.iter().any(|n| n.starts_with(&g.node)))
    })
}

/// R1 and R4: what a holder counts as saved is durable, and the server has a
/// prefix of the holder's changes, in order.
fn saved_and_ordered(_: &Owned, w: &World) -> bool {
    (0..w.holders.len()).all(|h| {
        let side = &w.holders[h];
        let by = h as u64;
        // What an original did past the snapshot is not its successor's.
        let mine = |c: &&Change| {
            c.by == by && c.epoch == side.epoch && (h != 0 || !w.ran_past.contains(&c.id))
        };
        let there: Vec<_> = w.disk.iter().filter(mine).collect();
        let made: Vec<_> = side.history.iter().filter(mine).collect();
        let ordered = made.starts_with(&there);
        let base = usize::try_from(side.h.base.0 - side.skipped).unwrap_or(usize::MAX);
        let durable = &w.disk[..w.synced];
        let kept = side
            .history
            .iter()
            .take(base)
            .all(|c| durable.contains(c) || w.cut.contains(&c.id));
        let synced =
            holder::saved(&side.h, Position(side.want)) != Saved::Yes || side.want <= side.h.base.0;
        ordered && kept && synced
    })
}

/// After a reboot a holder knows no grant; what it kept is still its own
/// while the server has the grant it was made under.
fn resendable(w: &World, h: usize) -> bool {
    w.holders[h].h.entries.iter().any(|e| {
        let mut grants = w.server.grants.iter();
        grants.any(|g| g.owner == oid(w.owner(h)) && g.number == e.number)
    })
}

/// Lost work is never silent: a change not on the server's disk is still in
/// the log, and the holder either still owns what it was made under or says it
/// is lost. A sandbox that died took its programs with it.
/// Whatever happens after, a clearing included, a file that was open when the
/// holder was lost is refused.
fn lost_files_gone(_: &Owned, w: &World) -> bool {
    w.holders
        .iter()
        .all(|side| !(side.open && side.broke) || holder::gone(side.since, side.h.losses))
}

fn never_silent(_: &Owned, w: &World) -> bool {
    w.holders.iter().enumerate().all(|(h, side)| {
        let waiting = side
            .history
            .iter()
            .any(|c| c.by == h as u64 && !w.disk.contains(c));
        // Between a reboot and the server's word, and before a copy is told,
        // the log is not yet what the programs saw.
        side.dead
            // A HELLO not yet answered, or changes it has still to send to a
            // server that no longer has its grants: the word is still to come.
            || side.greet
            || side.h.applied.0 < side.h.written.0 && !w.owns(w.owner(h))
            || side.kept.is_some()
            || side.generation != side.h.generation
            || side.history.len() as u64 + side.skipped == holder::log_end(&side.h).0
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
    side.locked && !side.no_session && !side.h.lost && side.paused == Paused::No && protected
}

/// R5: one party can act under the lock, and a holder whose lock was given to
/// another meanwhile never acts under it again.
fn one_lock(m: &Owned, w: &World) -> bool {
    let holding = (0..w.holders.len())
        .filter(|&h| acts_locked(m, w, h))
        .count();
    holding + usize::from(w.plain_locked) <= 1
        && (0..w.holders.len()).all(|h| !(w.holders[h].stolen && acts_locked(m, w, h)))
}

/// A lock a program holds is at the server, or listed by its holder, or the
/// holder says it is lost.
fn lock_never_silent(_: &Owned, w: &World) -> bool {
    w.holders.iter().enumerate().all(|(h, side)| {
        !side.locked
            || side.no_session
            || side.dead
            || side.h.lost
            // Grace ran out: its next reclaim is refused, and it is told.
            || side.refused && side.half.contains(&Item::Lock)
            || w.lock == Some(h)
            || !side.h.locks.is_empty() && !side.h.grants.is_empty()
    })
}

/// R6: a sleeper that was announced owns nothing.
fn clean_sleep(_: &Owned, w: &World) -> bool {
    w.holders
        .iter()
        .enumerate()
        .all(|(h, side)| side.paused != Paused::Clean || !w.owns(w.owner(h)))
}

/// R8: room was promised for every grant.
fn room(m: &Owned, w: &World) -> bool {
    w.server.grants.len() as u64 <= m.0.room
}

/// The server keeps no more deleted files for an owner than a GRANT counts
/// against, and keeps each of them once.
fn kept_within(m: &Owned, w: &World) -> bool {
    let kept = |c: &&Change| c.keep == Keep::One;
    w.disk.iter().filter(kept).all(|c| {
        let owner = c.by + IDS * u64::from(c.epoch);
        let once = w
            .disk
            .iter()
            .filter(|d| d.by == c.by && d.id == c.id && d.epoch == c.epoch);
        w.kept_by(owner) <= m.0.keeps_most && once.count() == 1
    })
}

/// A deleted file a program still has open keeps its name, unless the program
/// has been told it lost it.
fn open_kept(_: &Owned, w: &World) -> bool {
    (0..w.holders.len()).all(|h| {
        let side = &w.holders[h];
        let owner = w.owner(h);
        side.h.lost
            || side.dead
            || side.no_session
            || w.ended.contains(&owner)
            || w.failed.contains(&owner)
            || w.deleted_open(h)
                .all(|c| !w.forgotten.contains(&c.id) || w.told_lost.contains(&c.id))
    })
}

/// The cap slows the writer.
fn capped(m: &Owned, w: &World) -> bool {
    w.holders
        .iter()
        .all(|side| side.h.entries.len() as u64 <= m.0.cap)
}

/// Where nobody wants what a holder has and nothing fails, nothing is lost:
/// only what a guest's disk did not keep is gone.
fn calm(m: &Owned, w: &World) -> bool {
    !m.0.calm || w.holders.iter().all(|side| !side.h.lost)
}

/// Every give-back ends, where no holder is silent: without the server ending
/// an owner as overdue. Asked only where files cannot be placed, which is
/// where one give-back waits for another.
fn given_back(m: &Owned, w: &World) -> bool {
    !(m.0.calm && m.0.unplaced_opens)
        || w.server.recalled.iter().all(|&number| {
            let lent = |w: &World| w.server.grants.iter().find(|g| g.number == number).cloned();
            let Some(grant) = lent(w) else { return true };
            let side = &w.holders[World::holder_of(id_of(grant.owner))];
            side.dead || side.paused != Paused::No || m.eventually(w, |w| lent(w).is_none())
        })
}

/// Every waiter is served.
fn served(m: &Owned, w: &World) -> bool {
    let plain = w.waiting.is_none() || m.eventually(w, |w| w.waiting.is_none());
    let fsyncs = (0..w.holders.len()).all(|h| {
        let side = &w.holders[h];
        side.paused != Paused::No
            || holder::saved(&side.h, Position(side.want)) != Saved::NotYet
            || m.eventually(w, |w| {
                holder::saved(&w.holders[h].h, Position(w.holders[h].want)) != Saved::NotYet
            })
    });
    let renames = (0..w.holders.len()).all(|h| {
        w.holders[h].paused != Paused::No
            || w.holders[h].blocked.is_none()
            || m.eventually(w, |w| w.holders[h].blocked.is_none())
    });
    // One that has a new NFS client and still wants or holds a folder is
    // known to the server again.
    let known = (0..w.holders.len()).all(|h| {
        let side = &w.holders[h];
        let wants = !side.h.grants.is_empty() || side.asked > 0;
        side.paused != Paused::No
            || !side.anew
            || !wants
            || m.eventually(w, |w| !w.holders[h].anew || w.holders[h].h.lost)
    });
    // A holder's own read, write or lock that was told to wait is answered.
    let calls = (0..w.holders.len()).all(|h| {
        let kinds = [
            Kind::Read,
            Kind::Change {
                bytes: 1,
                takes: Takes::Write { offset: 0, len: 1 },
                keeps: false,
            },
            Kind::Lock {
                id: LockId(u64::MAX),
            },
        ];
        let side = &w.holders[h];
        side.paused != Paused::No
            || side.dead
            || side.no_session
            || m.0.files(h).iter().all(|&at| {
                kinds.iter().all(|&kind| {
                    w.answer(&m.0, h, at, kind).1 != Answer::Wait || m.retried(w, h, at, kind)
                })
            })
    });
    // A folder taken back and still wanted is lent again once nobody else has
    // a use for anything.
    let wanted = |w: &World, h: usize| {
        let side = &w.holders[h];
        let owner = w.owner(h);
        side.paused == Paused::No
            && !side.dead
            && !side.no_session
            && !side.announced
            && !side.h.lost
            && side.blocked.is_none()
            && side.asked > 0
            // A folder with no name is never lent again.
            && m.0.asks(h)
                .iter()
                .any(|&at| !(w.vanished && m.0.vanishes == Some(at)))
            && side.h.seen.0 > 0
            && side.h.grants.is_empty()
            && w.waiting.is_none()
            && w.delegated.is_none()
            && !w.plain_locked
            && w.plain_open.is_none()
            && (0..w.holders.len()).all(|o| o == h || !w.opened[o])
            && side.half.is_empty()
            && w.moving.is_none()
            && (0..w.holders.len()).all(|o| o == h || w.holders[o].h.grants.is_empty())
            && !w.ended.contains(&owner)
            && !w.failed.contains(&owner)
            // A log that takes nothing more is never granted on.
            && !w.server.logs.iter().any(|l| {
                l.owner == oid(owner)
                    && (l.failed.is_some() || l.unsaved || l.ending || l.fenced.is_some())
            })
    };
    let again = (0..w.holders.len()).all(|h| {
        !wanted(w, h) || m.eventually(w, |w| !w.holders[h].h.grants.is_empty() || !wanted(w, h))
    });
    // A restarted server is given back every open and lock it is owed, before
    // it has ended any loan over the waiting.
    let reclaimed = (0..w.holders.len()).all(|h| {
        let side = &w.holders[h];
        let owner = w.owner(h);
        side.paused != Paused::No
            || side.half.is_empty()
            || w.ended.contains(&owner)
            || m.eventually(w, |w| w.holders[h].half.is_empty() && !w.reclaimed_late)
    });
    let plain_reclaimed = w.plain_owed.is_empty() || m.eventually(w, |w| w.plain_owed.is_empty());
    plain && fsyncs && renames && known && calls && again && reclaimed && plain_reclaimed
}

/// An announced pause completes without the bound while nothing fails.
fn gives_back(m: &Owned, w: &World) -> bool {
    (0..w.holders.len()).all(|h| {
        let side = &w.holders[h];
        !side.announced
            || side.paused != Paused::No
            || m.eventually(w, |w| w.holders[h].h.lost || !w.owns(w.owner(h)))
    })
}

impl Model for Owned {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        vec![self.start()]
    }

    fn actions(&self, w: &World, out: &mut Vec<Action>) {
        for h in 0..self.0.holders() {
            self.holder_actions(w, h, out);
            self.platform_actions(w, h, out);
        }
        for msg in &w.net {
            if msg
                .for_holder()
                .is_some_and(|h| w.holders[h].paused != Paused::No)
                || held_back(w, msg)
            {
                continue;
            }
            out.push(Action::Deliver(msg.clone()));
            if w.left.untold > 0 && matches!(msg, Msg::Ask { .. }) {
                out.push(Action::DeliverUntold(msg.clone()));
            }
            if w.left.dups > 0 {
                out.push(Action::Dup(msg.clone()));
            }
            if w.left.drops > 0 {
                out.push(Action::Drop(msg.clone()));
            }
        }
        for g in &w.server.grants {
            let h = World::holder_of(id_of(g.owner));
            if w.server.recalled.contains(&g.number)
                && !(self.0.mute && h == 0)
                && !w.holders[h].connecting
            {
                out.push(Action::Recall(h, g.number.0));
            }
        }
        let owners: BTreeSet<u64> = w.hidden().map(|(owner, _)| owner).collect();
        out.extend(owners.into_iter().map(Action::Sweep));
        if w.waiting.is_some() {
            let ways = if self.0.unplaced && self.0.indexed {
                3u8.pow(u32::try_from(w.server.grants.len()).unwrap_or(u32::MAX))
            } else {
                1
            };
            out.extend((0..ways).map(Action::Try));
        } else {
            let todo = self
                .0
                .plain
                .iter()
                .enumerate()
                .filter(|(i, _)| w.todo & (1 << i) != 0);
            out.extend(todo.map(|(_, &u)| Action::Want(u)));
        }
        if w.moving.is_some() && w.claim.is_none() {
            out.push(Action::Moved);
            if !w.renamed && w.moving.is_some_and(At::folder) {
                out.push(Action::Renamed);
            }
        }
        if self.0.carried && !w.carried {
            out.push(Action::Carry);
        }
        if self.0.raced && !w.swapped {
            out.push(Action::Swap);
        }
        // Removing a lent folder waits for the grant.
        if let Some(at) = self.0.vanishes
            && !w.vanished
            && !w
                .server
                .grants
                .iter()
                .any(|g| at.node().starts_with(&g.node))
        {
            out.push(Action::Vanish);
        }
        if self.0.moves_away.is_some() && !w.away {
            out.push(Action::MoveAway(false));
            out.push(Action::MoveAway(true));
        }
        if (w.delegated.is_some() || w.plain_locked || w.plain_open.is_some())
            && w.plain_owed.is_empty()
        {
            out.push(Action::Done);
        }
        if !w.plain_owed.is_empty() {
            out.push(Action::PlainReclaim);
        }
        for g in &w.server.grants {
            let now = w.indexes.get(&g.number.0).copied().unwrap_or(Walk::Fresh);
            if self.0.walks && w.index_wanted && wants_step(now) {
                out.push(Action::Walk(g.number.0));
            }
            if w.left.spoils > 0 && w.index_wanted && now != Walk::Over {
                out.push(Action::Spoil(g.number.0));
            }
        }
        if w.left.ticks > 0 {
            out.push(Action::Tick);
        }
        if w.left.restarts > 0 {
            out.push(Action::Restart);
            if self.0.kept {
                out.push(Action::RestartKept);
            }
        }
        if w.left.drifts > 0 {
            out.push(Action::Drift);
        }
        out.extend(lapsed(w).into_iter().map(Action::Lapse));
        out.extend(spent(w).into_iter().map(|(o, n)| Action::Spent(o, n)));
        if w.left.days > 0 && !silent(w).is_empty() {
            out.push(Action::ADay);
        }
        if let Some(&(owner, ..)) = w.running.first() {
            out.push(Action::Finish(owner, true));
            if w.left.fails > 0 {
                out.push(Action::Finish(owner, false));
            }
            if w.left.postpones > 0 {
                out.push(Action::Postpone(owner));
            }
        }
        for &(owner, upto, disk) in &w.flushes {
            out.push(Action::Flushed(owner, upto, disk, true));
            if w.left.flush_fails > 0 {
                out.push(Action::Flushed(owner, upto, disk, false));
            }
        }
        // With nothing to cause a loss, grace outlasts every HELLO.
        let reclaiming = !w.plain_owed.is_empty()
            || w.holders
                .iter()
                .any(|side| !side.half.is_empty() && side.paused == Paused::No);
        if w.grace
            && (self.0.expires || !reclaiming)
            && !(self.0.calm && w.holders.iter().any(|side| side.greet))
        {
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
            Property::always("what is lent is in no other's use", lent_apart),
            Property::always(
                "nothing is answered before the last boot's log",
                |_, w: &World| (0..w.holders.len()).all(|h| !w.told_too_early(h)),
            ),
            Property::sometimes(ARRIVAL_WAITED, |_, w: &World| w.arrival_waited),
            Property::always("saved is durable and in order", saved_and_ordered),
            Property::always("a running change is its owner's", running_owned),
            Property::always("lost work is never silent", never_silent),
            Property::always("a file open at a loss stays gone", lost_files_gone),
            Property::always("one lock holder", one_lock),
            Property::always("a lock is never silently gone", lock_never_silent),
            Property::always("an announced sleeper owns nothing", clean_sleep),
            Property::always("room was promised", room),
            Property::always("the cap holds", capped),
            Property::always("no more is kept than the grant allows", kept_within),
            Property::always("nothing is lost without a cause", calm),
            Property::always("a file open and deleted keeps its name", open_kept),
            Property::always("every waiter is served", served),
            Property::always(GIVE_BACKS_END, given_back),
            Property::always(
                "an ADOPT waits only for a folder too large to index",
                |m: &Owned, w: &World| {
                    !w.adopt_waited || m.0.walks || m.0.spoils > 0 || m.0.refused != [false, false]
                },
            ),
            Property::always("company costs one take back in the time", |_, w: &World| {
                w.recalls <= 1
            }),
            Property::always("an announced pause completes", gives_back),
            Property::sometimes(LOCAL, |_, w: &World| !w.holders[0].history.is_empty()),
            Property::sometimes(BACK, |_, w: &World| w.backed),
            Property::sometimes(DURABLE, |_, w: &World| w.holders[0].h.base.0 > 0),
            Property::sometimes(STREAMED, |_, w: &World| {
                let changes = w
                    .net
                    .iter()
                    .filter(|m| matches!(m, Msg::Change { owner: 0, .. }));
                changes.count() > 1
            }),
            Property::sometimes(RETURNED, |_, w: &World| {
                w.holders[0].h.base.0 > 0 && w.server.grants.is_empty() && w.cut.is_empty()
            }),
            Property::sometimes(SERVED, |m: &Owned, w: &World| {
                w.waiting.is_none() && usize::from(w.todo) + 1 < (1 << m.0.plain.len())
            }),
            Property::sometimes(TWO, |_, w: &World| {
                w.server
                    .grants
                    .iter()
                    .any(|g| World::holder_of(id_of(g.owner)) == 0)
                    && w.server
                        .grants
                        .iter()
                        .any(|g| World::holder_of(id_of(g.owner)) == 1)
            }),
            Property::sometimes(CUT, |_, w: &World| !w.cut.is_empty()),
            Property::sometimes(OUTRAN, |_, w: &World| w.outran),
            Property::sometimes(SLEPT_ON, |m: &Owned, w: &World| {
                let side = &w.holders[0];
                w.left.restores < m.0.restores
                    && w.ran_past.is_empty()
                    && side.epoch == 0
                    && side.h.base.0 > 0
                    && !side.h.lost
                    && side.generation == side.h.generation
            }),
            Property::sometimes(LOST, |_, w: &World| w.holders.iter().any(|s| s.h.lost)),
            Property::sometimes(REVOKED, |_, w: &World| w.holders[0].no_session),
            Property::sometimes(ALONE, |_, w: &World| !w.holders[0].h.locks.is_empty()),
            Property::sometimes(LET_GO, |_, w: &World| w.let_go_lent),
            Property::sometimes(HANDED, |_, w: &World| {
                w.holders[0].locked && w.lock == Some(0) && w.server.recalled.len() == 1
            }),
            Property::sometimes(LAPSED, |_, w: &World| {
                w.server.logs.iter().any(|l| l.lapsed && !l.ending)
            }),
            Property::sometimes(ENDED, |m: &Owned, w: &World| w.left.days < m.0.days),
            Property::sometimes(OPEN, |_, w: &World| w.opened[0] && w.holders[0].open),
            Property::sometimes(REPLAYED, |_, w: &World| {
                w.holders.iter().any(|side| side.again)
            }),
            Property::sometimes(CROSSED, |_, w: &World| {
                (0..w.holders.len()).any(|h| w.ready(h)) && !w.holders[0].h.entries.is_empty()
            }),
            Property::sometimes(REOPENED, |_, w: &World| {
                w.closed && w.holders[0].under.is_some()
            }),
            Property::sometimes(LENT_AGAIN, |_, w: &World| {
                let h = &w.holders[0].h;
                h.given.own_call > 0 && h.grants.iter().any(|g| g.recalled.is_none())
            }),
            Property::sometimes(REBOOTED, |_, w: &World| {
                w.holders[0].h.boot.0 > 1 && w.holders[0].h.base.0 > 0 && !w.holders[0].h.rejoining
            }),
            Property::sometimes(ASIDE, |m: &Owned, w: &World| {
                w.recalls == 1
                    && m.0
                        .aside
                        .is_some_and(|at| w.server.grants.iter().any(|g| g.node == at.node()))
            }),
            Property::sometimes(RACED, |_, w: &World| w.again),
            Property::sometimes(VANISHED, |_, w: &World| w.asked_vanished),
            Property::sometimes(REMOUNTED, |_, w: &World| {
                let side = &w.holders[0];
                side.mount > 1 && side.h.base.0 > 0 && !side.h.rejoining
            }),
            Property::sometimes(LENT_ANEW, |_, w: &World| {
                let side = &w.holders[0];
                w.left.forgets == 0 && !side.anew && !side.h.grants.is_empty()
            }),
            Property::sometimes(LENT_AWAKE, |_, w: &World| {
                let side = &w.holders[0];
                // Under the id that slept: a new id was never asleep.
                side.slept_over && side.epoch == 0 && !side.h.grants.is_empty()
            }),
            Property::sometimes(DIED_BETWEEN, |_, w: &World| {
                w.between & CRASHED_BETWEEN != 0
            }),
            Property::sometimes(MOVED_BETWEEN_LISTINGS, |_, w: &World| {
                w.between & MOVED_BETWEEN != 0
            }),
            Property::sometimes(LEFT_BEFORE_MOUNT, |_, w: &World| {
                w.between & MOUNTED_BETWEEN != 0
            }),
            Property::sometimes(CARRIED, |_, w: &World| {
                w.carried && w.again && !w.server.grants.is_empty()
            }),
            Property::sometimes(RUNS_SWAPPED, |_, w: &World| {
                w.swapped && w.moving.is_some() && w.claim.is_none()
            }),
            Property::sometimes(MADE_UNDER, |_, w: &World| {
                let lent = w.server.grants.iter().any(|g| g.node == At::E.node());
                w.claim == Some(Claim::Again) && lent
            }),
            Property::sometimes(ACROSS, |_, w: &World| {
                (0..w.holders.len()).any(|h| {
                    w.ready(h)
                        && matches!(w.holders[h].blocked, Some((At::F, _)))
                        && w.owns(w.owner(h))
                })
            }),
            Property::sometimes(KEPT, |_, w: &World| {
                w.disk.iter().any(|c| c.keep == Keep::One)
            }),
            Property::sometimes(PAST, |_, w: &World| w.past),
            Property::sometimes(HANDED_KEPT, |_, w: &World| !w.handed.is_empty()),
            Property::sometimes(FORGOTTEN, |_, w: &World| !w.forgotten.is_empty()),
            Property::sometimes(LATE, |_, w: &World| w.late),
            Property::sometimes(CLOSED, |_, w: &World| {
                w.disk.iter().any(|c| matches!(c.keep, Keep::Drop(_)))
            }),
            Property::sometimes(GIVEN_BACK, |_, w: &World| {
                w.holders[0].h.base.0 > 0
                    && w.server.grants.is_empty()
                    && w.cut.is_empty()
                    && w.disk.iter().any(|c| c.keep == Keep::One)
            }),
            Property::sometimes(RECOVERED, |m: &Owned, w: &World| {
                w.left.crashes < m.0.crashes && w.disk.iter().any(|c| c.keep == Keep::One)
            }),
            Property::sometimes(RESTARTED, |m: &Owned, w: &World| {
                w.left.restarts < m.0.restarts && w.disk.iter().any(|c| c.keep == Keep::One)
            }),
            Property::sometimes(LAPSED_AFTER_CRASH, |_, w: &World| {
                w.together & LAPSED_AFTER != 0
            }),
            Property::sometimes(RESTARTED_ACROSS, |_, w: &World| {
                w.together & RESTART_ACROSS != 0
            }),
            Property::sometimes(RESTARTED_OPEN, |_, w: &World| {
                w.together & RESTART_OPEN != 0
            }),
            Property::sometimes(REPEATED, |_, w: &World| {
                w.together & REPEAT_SEEN != 0 && w.holders[0].h.base.0 == 2
            }),
            Property::sometimes(BY_ID, |_, w: &World| w.named_by_id),
            Property::sometimes(RENEWED_GONE, |_, w: &World| w.together & RENEW_GONE != 0),
            Property::sometimes(REPLY_LOST, |_, w: &World| {
                w.together & WELCOME_RECALLED != 0
            }),
            Property::sometimes(CRASH_AND_DROP, |_, w: &World| {
                w.together & WELCOME_DROP != 0
            }),
            Property::sometimes(CRASH_AND_DUP, |_, w: &World| w.together & WELCOME_DUP != 0),
            Property::sometimes(RECLAIMED_LENT, |_, w: &World| {
                let lent = w.owns(w.owner(0));
                w.reclaim_waited && lent && w.holders[0].half.is_empty()
            }),
            Property::sometimes(TAKEN_HALF, |_, w: &World| {
                w.taken_half && w.reclaim_waited && w.holders[0].half.is_empty()
            }),
            Property::sometimes(ADOPT_WAITED, |_, w: &World| {
                w.adopt_waited && w.server.grants.is_empty()
            }),
            Property::sometimes(ADOPTED_BESIDE, |_, w: &World| w.adopted_beside),
            Property::always(
                "with whole indexes a reclaim waits for nobody else's grant",
                |m: &Owned, w: &World| {
                    !w.waited_for_other
                        || m.0.walks
                        || m.0.spoils > 0
                        || m.0.refused != [false, false]
                },
            ),
            Property::sometimes(CIRCLE, |_, w: &World| {
                w.adopted_in_grace
                    && w.waited_for_other
                    && w.ran_out == 0
                    && w.holders.iter().all(|s| s.half.is_empty())
            }),
            Property::sometimes(LINKED_BACK, |m: &Owned, w: &World| {
                m.0.linked && w.instance > 0 && w.opened[0] && w.holders[0].half.is_empty()
            }),
            Property::sometimes(MOVED_AWAY, |_, w: &World| {
                w.away && w.holders[0].open && !w.holders[0].h.grants.is_empty()
            }),
            Property::sometimes(DISK_FILLED, |_, w: &World| {
                w.filled && w.server.grants.is_empty()
            }),
            Property::sometimes(UNTOLD, |_, w: &World| {
                w.untold && !w.holders[0].h.grants.is_empty()
            }),
            Property::sometimes(STOPPED_LENDING, |_, w: &World| {
                w.stopped_over_grants && w.server.grants.is_empty() && w.waiting.is_none()
            }),
            Property::sometimes(RAN_OUT, |_, w: &World| {
                w.ran_out & RAN_OUT_HOLDER != 0 && w.holders.iter().all(|s| s.half.is_empty())
            }),
            Property::sometimes(RAN_OUT_AND_LOST, |_, w: &World| {
                w.ran_out & RAN_OUT_LOST != 0
            }),
            Property::sometimes(HALF_RECLAIMED, |_, w: &World| {
                w.holders
                    .iter()
                    .any(|s| s.refused && !s.half.is_empty() && !s.half.contains(&Item::Open))
            }),
            Property::sometimes(LENT_AFTER, |_, w: &World| {
                w.ran_out != 0 && w.holders.iter().any(|s| s.refused) && w.owns(w.owner(0))
            }),
            Property::sometimes(PLAIN_RAN_OUT, |_, w: &World| {
                w.ran_out & RAN_OUT_PLAIN != 0 && w.plain_owed.is_empty()
            }),
            Property::sometimes(PLAIN_WAITED, |_, w: &World| {
                w.reclaim_waited && !w.grace && w.plain_locked && w.plain_owed.is_empty()
            }),
            Property::sometimes(KEPT_WAITED, |_, w: &World| {
                w.reclaim_waited && !w.told_lost.is_empty()
                    || w.reclaim_waited
                        && !w.handed.is_empty()
                        && w.instance > 0
                        && w.holders.iter().all(|s| s.half.is_empty())
            }),
            Property::sometimes(KEPT_RECLAIMED, |_, w: &World| {
                w.instance > 0
                    && !w.handed.is_empty()
                    && w.told_lost.is_empty()
                    && w.holders.iter().all(|s| s.half.is_empty())
            }),
            Property::sometimes(ADOPT_IN_GRACE, |_, w: &World| {
                w.adopted_in_grace && w.server.grants.is_empty()
            }),
            Property::sometimes(TABLE_GONE, |m: &Owned, w: &World| {
                m.0.forgets_table && w.instance > 0 && !w.grace && w.owns(w.owner(0))
            }),
            Property::sometimes(WALKED, |_, w: &World| {
                w.reclaim_waited
                    && w.indexes.values().any(|&i| i == Walk::Complete)
                    && w.holders.iter().all(|s| s.half.is_empty())
                    && w.instance > 0
            }),
            Property::sometimes(SPOILED, |m: &Owned, w: &World| {
                w.left.spoils < m.0.spoils && w.indexes.values().any(|&i| i == Walk::Over)
            }),
            Property::sometimes(FULL, |m: &Owned, w: &World| {
                w.holders[0].h.entries.len() as u64 == m.0.cap
            }),
        ]
    }
}

/// The bits of [`World::ran_out`].
const RAN_OUT_HOLDER: u8 = 1;
const RAN_OUT_PLAIN: u8 = 2;
const RAN_OUT_LOST: u8 = 4;
const RAN_OUT: &str = "grace ends on a reclaim not made, and the holder goes on";
const RAN_OUT_AND_LOST: &str = "a refused reclaim costs a program its open and lock";
const HALF_RECLAIMED: &str = "grace ends between a client's reclaims";
const LENT_AFTER: &str = "a folder is lent after grace ran out on a client";
const PLAIN_RAN_OUT: &str = "grace ends on the plain client's reclaim";
const PLAIN_WAITED: &str = "a plain client's reclaim waits for a grant and is made";
const KEPT_WAITED: &str = "a reclaim waits beside a deleted file";
const KEPT_RECLAIMED: &str = "a deleted file still open is reclaimed";
const ADOPT_IN_GRACE: &str = "a folder is handed back while reclaims are waited for";
const TABLE_GONE: &str = "a folder is lent by a server that found no table";
const WALKED: &str = "a reclaim waits until an index is walked";
const LINKED_BACK: &str = "a file with two names is given back after a restart";
const MOVED_AWAY: &str = "a folder is lent again after its open file moved";
const DISK_FILLED: &str = "a log disk fills and every folder goes back";
const UNTOLD: &str = "a grant nobody could be told of is lent again";
const STOPPED_LENDING: &str = "a restart that lends no more, and its grants come back";
const CIRCLE: &str = "a reclaim that waits for a folder is made once it is handed back";
const SPOILED: &str = "an index is given up after it was wanted";

/// The bits of [`World::together`].
const LAPSED_AFTER: u8 = 1;
const RECLAIMED_LENT: &str = "a reclaim under its own lent folder waits and is made";
const TAKEN_HALF: &str = "a new process takes up a session half reclaimed";
const GIVE_BACKS_END: &str = "every give-back ends";
const ADOPTED_BESIDE: &str = "an unplaced file is handed over beside another's folder";
const ADOPT_WAITED: &str = "a grant goes back after its ADOPT was told to wait";
const RESTART_ACROSS: u8 = 2;
const RESTART_OPEN: u8 = 4;
const RENEW_GONE: u8 = 8;
const WELCOME_RECALLED: u8 = 16;
const WELCOME_DROP: u8 = 32;
const WELCOME_DUP: u8 = 64;
const REPEAT_SEEN: u8 = 128;
const REPEATED: &str = "a repeat finds a change made and every change still runs once";
const BY_ID: &str = "a change that names a create by its id runs";
const LAPSED_AFTER_CRASH: &str = "a lease runs out after the worker's death";
const RESTARTED_ACROSS: &str = "the server restarts with a rename not yet made";
const RESTARTED_OPEN: &str = "the server restarts with a file open";
const RENEWED_GONE: &str = "a RENEW names a grant that is gone";
const REPLY_LOST: &str = "a HELLO's answer names a grant whose reply was lost";
const CRASH_AND_DROP: &str = "a successor is greeted after a lost message";
const CRASH_AND_DUP: &str = "a successor is greeted after a doubled message";
const REPLAYED: &str = "a successor has a request the server was sent";
const KEPT: &str = "a file deleted while open is kept";
const PAST: &str = "a delete past the count goes to the server";
const CLOSED: &str = "a kept file is closed and goes";
const GIVEN_BACK: &str = "a grant goes back with a kept file";
const RECOVERED: &str = "a kept file outlives a holder's crash";
const RESTARTED: &str = "a kept file outlives a server restart";
const HANDED_KEPT: &str = "a file deleted while open is handed to the server";
const FORGOTTEN: &str = "the server removes a kept file nobody will ask for";
const LATE: &str = "a late adopt of a forgotten file is refused";
const REMOUNTED: &str = "a second mount holds durable changes";
const LENT_ANEW: &str = "a new NFS client is lent a folder";
const LENT_AWAKE: &str = "a mount booted over its sleep is lent a folder under its id";
const REOPENED: &str = "a place given back is taken again";
const LENT_AGAIN: &str = "a folder given up for its owner's own call is lent to it again";
const LOCAL: &str = "a change is answered alone";
const BACK: &str = "a write back is logged under a grant going back";
const DURABLE: &str = "a change becomes durable";
const OUTRAN: &str = "a restore finds the server ahead of it";
const SLEPT_ON: &str = "a restore nothing ran past keeps its id";
const STREAMED: &str = "two changes are on the wire at once";
const RETURNED: &str = "a grant is given back with its changes";
const SERVED: &str = "the plain client is served";
const TWO: &str = "two holders own at once";
const CUT: &str = "a holder is cut off with changes unsent";
const LOST: &str = "a holder reports loss";
const REVOKED: &str = "a lock is revoked";
const ALONE: &str = "a lock is held without the server";
const HANDED: &str = "a local lock is taken at the server on recall";
const LET_GO: &str = "a lock at the server is let go with its folder lent";
const RACED: &str = "a move reads its name again";
const VANISHED: &str = "a folder with no name is asked for";
const RUNS_SWAPPED: &str = "a move runs on a name that shows another folder";
const DIED_BETWEEN: &str = "a worker dies between two listings";
const MOVED_BETWEEN_LISTINGS: &str = "another client moves between two listings";
const LEFT_BEFORE_MOUNT: &str = "a later mount lists a folder the file has left";
const CARRIED: &str = "a plain change is placed again once its folder is under a lent one";
const MADE_UNDER: &str = "a claimed move finds a folder lent under its name";
const ASIDE: &str = "the folder beside the touched file is lent again";
const ACROSS: &str = "a file not under it is renamed while its owner holds a folder";
const ARRIVAL_WAITED: &str = "a holder's own rename waits for the folder it goes into";
const FULL: &str = "the log reaches its cap";
const LAPSED: &str = "a lapsed owner keeps what nobody wants";
const ENDED: &str = "an owner silent for a day is ended";
const OPEN: &str = "a file open at take back is at the server";
const CROSSED: &str = "a change is logged beside a rename at the server";
const REBOOTED: &str = "a new boot holds durable changes";

/// Explore `scenario`, require every rule to hold and every witness to be
/// reached.
fn check(scenario: Scenario, witnesses: &[&str]) {
    let _turn = Turn::take();
    let checker = Owned(scenario)
        .checker()
        .threads(std::thread::available_parallelism().map_or(1, usize::from))
        .target_state_count(LIMIT)
        // A broken property ends the run: a planted bug's space may never close.
        .finish_when(HasDiscoveries::AnyFailures)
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

/// Scenarios explored at once. Each already works on every core, and holds its
/// states until it ends: without a bound the test threads explore as many as
/// there are cores, and together they do not fit a 32 GiB machine.
const AT_ONCE: usize = 2;

/// One of the [`AT_ONCE`] places, given back when dropped.
struct Turn;

static TURNS: (Mutex<usize>, Condvar) = (Mutex::new(0), Condvar::new());

impl Turn {
    fn take() -> Self {
        let (taken, freed) = &TURNS;
        let taken = taken.lock().unwrap_or_else(PoisonError::into_inner);
        let mut taken = freed
            .wait_while(taken, |taken| *taken >= AT_ONCE)
            .unwrap_or_else(PoisonError::into_inner);
        *taken += 1;
        Self
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let (taken, freed) = &TURNS;
        *taken.lock().unwrap_or_else(PoisonError::into_inner) -= 1;
        freed.notify_one();
    }
}

/// A scenario that grows past this has lost its bound.
const LIMIT: usize = 240_000_000;
