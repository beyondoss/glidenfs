//! What each action does to the world.
use glidenfs_kernels::ownership::parents::{Reach, may_claim, reach, vouched};
use glidenfs_kernels::ownership::room::{
    Disk, Promise, SHARE, Takes, left_of, listing, low, raised, rooms_reloaded, takes,
};
use glidenfs_kernels::ownership::{Adopts, Through, adopts, grace_over, lock_through};
use std::collections::BTreeSet;

use glidenfs_kernels::courtesy::{self, Standing};
use glidenfs_kernels::grace::{self, Admission, Kind as Record, Standing as Reclaimer};
use glidenfs_kernels::ownership::{
    Boot, GrantId, LEASE, LockId, Millis, Node, Position, Principal,
    expiry::{SILENT_MS, Silent, expired},
    forgets,
    holder::{self, Answer, Call, Due, Kind, Mounted, Saved, Tell, WriteBack, connect_reclaims},
    index::{Walk, Walked, walk},
    is_covered, keeps_left, may_keep,
    parents::{self, Indexed, Since, answer, passes, places, running_at},
    redo::{self, Batch, Class, Mark, Redo, Replay},
    server::{self, Reply},
    window::{self, Naming},
};
use glidenfs_kernels::reopen::{Refused, refused_at};
use glidenfs_kernels::status::NO_GRACE;

use crate::rules;
use crate::world::{
    Action, At, BORDER, CRASHED_BETWEEN, Change, Claim, Cross, Flight, HOLDERS, Item, Keep, LINKS,
    MOUNTED_BETWEEN, MOVED_BETWEEN, Msg, OTHER, PLAIN, Paused, Scenario, TICK, Use, World,
    class_of, id_of, links_to, oid, touch_of,
};
use crate::{
    LAPSED_AFTER, Owned, RENEW_GONE, REPEAT_SEEN, RESTART_ACROSS, RESTART_OPEN, WELCOME_DROP,
    WELCOME_DUP, WELCOME_RECALLED, exclusive, silent,
};

impl World {
    /// Apply one action; `None` if it changes nothing.
    pub fn apply(&self, s: &Scenario, action: Action) -> Option<World> {
        let mut w = self.clone();
        let sent = w.net.clone();
        match action {
            Action::Ask(h, at) => w.ask(h, at),
            Action::Write(h, at) => w.change_alone(s, h, at, Keep::No),
            Action::Store(h, at) => {
                w.left.stores -= 1;
                w.holders[h].mapped = Some(at);
            }
            Action::Back(h) => w.write_back(s, h),
            Action::Unlink(h, at) => w.change_alone(s, h, at, Keep::One),
            Action::Shut(h) => {
                let oldest = w.deleted_open(h).next();
                if let Some(c) = oldest {
                    w.change_alone(s, h, c.at, Keep::Drop(c.id));
                    // One it has at the server is closed there too.
                    if w.holders[h]
                        .history
                        .iter()
                        .any(|d| d.keep == Keep::Drop(c.id))
                    {
                        w.handed.remove(&c.id);
                    }
                }
            }
            Action::ShutHanded(h) => {
                let handed = w
                    .deleted_open(h)
                    .map(|c| c.id)
                    .find(|id| w.handed.contains(id));
                if let Some(id) = handed {
                    w.handed.remove(&id);
                    w.shut.insert(id);
                }
            }
            Action::Sweep(owner) => w.sweep(owner),
            Action::Border(h, at) => w.border(s, h, at),
            Action::Lock(h) => w.lock(s, h),
            Action::Unlock(h) => w.unlock(s, h),
            Action::Relock(h) => {
                let id = LockId(u64::from(w.holders[h].taken));
                w.relock(s, h, Kind::Lock { id });
            }
            Action::Narrow(h) => {
                let id = LockId(u64::from(w.holders[h].taken));
                w.relock(s, h, Kind::Unlock { id, keeps: true });
            }
            Action::Look(h, at) => w.look(s, h, at),
            Action::Open(h) => w.open(s, h),
            Action::Close(h) => w.close(h),
            Action::GiveAgain(h) => w.give_again(s, h),
            Action::PlainReclaim => w.plain_reclaim(s),
            Action::Reopen(h) => w.reopen(s, h),
            Action::Walk(number) => {
                let now = w.indexes.get(&number).copied().unwrap_or(Walk::Fresh);
                let now = walk(walk(now, Walked::Taken, false), Walked::Ended, false);
                w.indexes.insert(number, now);
            }
            Action::Spoil(number) => {
                w.left.spoils -= 1;
                let now = w.indexes.get(&number).copied().unwrap_or(Walk::Fresh);
                w.indexes.insert(number, walk(now, Walked::GivenUp, false));
            }
            Action::Execute(h) => w.execute(s, h),
            Action::Send(h) => w.holders[h].flight = Flight::Sent,
            Action::Returned(h) => w.returned(h),
            Action::PutOff(h) => w.tell_ran(h),
            Action::Replay(h) => w.replay(s, h),
            Action::Heard(h) => {
                w.recover(h);
            }
            Action::Fsync(h) => {
                w.left.fsyncs -= 1;
                let upto = holder::log_end(&w.holders[h].h);
                w.holders[h].want = upto.0;
                w.tell(h, holder::Event::Wanted { upto });
            }
            Action::Pump(h, due) => w.pump(h, due),
            Action::Finish(owner, ran) => w.finish(owner, ran, s.keeps_most),
            Action::Postpone(owner) => w.postpone(owner),
            Action::Flushed(owner, upto, disk, ok) => w.flushed(s, owner, upto, disk, ok),
            Action::Lapse(owner) => {
                if w.left.crashes < s.crashes {
                    w.together |= LAPSED_AFTER;
                }
                w.lapse(owner);
            }
            Action::Spent(owner, number) => {
                w.net.insert(Msg::Release { owner, number });
            }
            Action::ADay => w.a_day(),
            Action::DeliverUntold(msg) => {
                w.left.untold -= 1;
                w.net.remove(&msg);
                w.untell = true;
                w.deliver(s, msg);
                w.untell = false;
            }
            Action::Deliver(msg) => {
                w.net.remove(&msg);
                w.deliver(s, msg);
            }
            Action::Dup(msg) => {
                w.left.dups -= 1;
                w.deliver(s, msg);
            }
            Action::Drop(msg) => {
                w.left.drops -= 1;
                w.net.remove(&msg);
            }
            Action::Recall(h, number) => {
                w.net.insert(Msg::Recall { h, number });
            }
            Action::Want(wanted) => {
                let index = s.plain.iter().position(|u| *u == wanted)?;
                if !s.again {
                    w.todo &= !(1 << index);
                }
                w.waiting = Some(wanted);
            }
            Action::Try(indexes) => w.plain(s, indexes),
            Action::Swap => w.swap(s),
            Action::Vanish => w.vanished = true,
            Action::Carry => w.carry(),
            Action::MoveAway(holder) => w.move_away(s, holder),
            Action::Renamed => w.renamed = true,
            Action::Moved => {
                if w.claim.is_some() {
                    return None;
                }
                let at = w.moving.take()?;
                w.renamed = false;
                w.names_ended = w.names_ended.saturating_add(u8::from(s.raced));
                w.moved(at);
            }
            Action::Done => {
                w.delegated = None;
                w.plain_locked = false;
                w.plain_open = None;
                w.plain_owed.clear();
            }
            other => w.event(s, other),
        }
        w.unblock(s);
        w.trim();
        let grants = &w.server.grants;
        w.put_off_grants
            .retain(|&n| grants.iter().any(|g| g.number.0 == n));
        w.indexes
            .retain(|&n, _| grants.iter().any(|g| g.number.0 == n));
        if s.alone && w.holders.iter().any(|side| side.h.given.opens_room > 0) {
            w.broken = Some("a client alone ran out of places for opens");
        }
        // The move runs by name: what it takes is what the name shows now.
        if let Some(at) = w.moving
            && w.claim.is_none()
            && s.raced
            && w.server
                .grants
                .iter()
                .any(|g| w.shown(at).node().starts_with(&g.node))
        {
            w.broken = Some("a folder was moved from under its grant");
        }
        if !s.slow {
            w.settle(s);
            if s.eager {
                w.deliver_replies(s, &sent);
            }
        }
        for h in 0..w.holders.len() {
            if matches!(w.holders[h].blocked, Some((_, Some(_)))) && w.border_upto(h).is_none() {
                w.broken = Some("a request at the server lost its record");
            }
        }
        if s.rooms {
            let grants = &w.server.grants;
            let live = |p: &Promise| grants.iter().any(|g| g.number == p.number);
            w.table_rooms.retain(live);
            w.listed.retain(live);
            if !w.holders_within_rooms() {
                w.broken = Some("a holder believes more room than the server keeps");
            }
        } else {
            // What a scenario spends of a grant's room ([`World::new`] bounds
            // it) is too little to change what another is given, and kept it
            // would only tell apart worlds that behave alike. A grant with no
            // row has a whole share, so a later SYNC may say more than was
            // set aside: the scenarios with `rooms` are the ones that look.
            w.server.rooms.clear();
            w.server.taken.clear();
            w.table_rooms.clear();
            w.listed.clear();
        }
        (w != *self).then_some(w)
    }

    /// No holder may take more of the disk, with what it has logged and the
    /// server has not applied, than the server keeps for its grant.
    fn holders_within_rooms(&self) -> bool {
        self.holders.iter().enumerate().all(|(h, side)| {
            let owner = oid(self.owner(h));
            let log = self.server.logs.iter().find(|l| l.owner == owner);
            let applied = log.map_or(0, |l| l.applied.0);
            side.h.grants.iter().all(|held| {
                let lent = self
                    .server
                    .grants
                    .iter()
                    .any(|g| g.number == held.number && g.owner == owner);
                let unapplied = side.h.entries.iter().zip(side.h.base.0 + 1..);
                let (blocks, inodes) = unapplied
                    .filter(|(e, at)| e.number == held.number && *at > applied)
                    .fold((0, 0), |(blocks, inodes), (e, _)| {
                        (blocks + e.takes.blocks, inodes + e.takes.inodes)
                    });
                let left = left_of(&self.server.rooms, held.number);
                !lent
                    || (held.room.blocks.saturating_add(blocks) <= left.blocks
                        && held.room.inodes.saturating_add(inodes) <= left.inodes)
            })
        })
    }

    /// The room a restart is to keep for each grant of `owner`, its log saved
    /// up to `upto`; with none, as far as the table says.
    fn rooms_of(&self, owner: u64, upto: Option<u64>) -> Vec<Promise> {
        let log = self.server.logs.iter().find(|l| l.owner == oid(owner));
        let upto = upto.unwrap_or_else(|| log.map_or(0, |l| l.durable.0));
        listing(
            &self.server.grants,
            &self.server.rooms,
            &self.server.taken,
            oid(owner),
            Position(upto),
        )
    }

    /// The owner's mark lists `now`.
    fn list(&mut self, now: Vec<Promise>) {
        self.listed
            .retain(|was| now.iter().all(|p| p.number != was.number));
        self.listed.extend(now);
        self.listed.sort_by_key(|p| p.number.0);
    }

    /// A server that does not take its time finishes what it started.
    fn settle(&mut self, s: &Scenario) {
        loop {
            if let Some(&(owner, ..)) = self.running.first() {
                self.finish(owner, true, s.keeps_most);
            } else if let Some(&(owner, upto, disk)) = self.flushes.first() {
                self.flushed(s, owner, upto, disk, true);
            } else {
                return;
            }
        }
    }

    fn deliver_replies(&mut self, s: &Scenario, sent: &BTreeSet<Msg>) {
        let replies: Vec<Msg> = self
            .net
            .difference(sent)
            .filter(|m| m.is_reply())
            .cloned()
            .collect();
        for msg in replies {
            if msg
                .for_holder()
                .is_some_and(|h| self.holders[h].paused == Paused::No)
            {
                self.net.remove(&msg);
                self.receive(s, msg);
            }
        }
    }

    /// A rename that was told to wait is asked again; one that was let go is
    /// given up when its changes were lost.
    fn unblock(&mut self, s: &Scenario) {
        for h in 0..self.holders.len() {
            // One that was sent, or that no successor has asked about yet, is
            // moved on by its own steps.
            if self.holders[h].flight != Flight::Unsent || self.holders[h].again {
                continue;
            }
            match self.holders[h].blocked {
                Some((at, None)) => self.border(s, h, at),
                Some((_, Some(_))) if self.saved(h) == Some(Saved::Lost) => self.drop_crossing(h),
                _ => {}
            }
        }
    }

    /// Whether the rename sent beside the log may run now.
    pub fn ready(&self, h: usize) -> bool {
        matches!(self.holders[h].blocked, Some((_, Some(_)))) && self.saved(h) == Some(Saved::Yes)
    }

    fn saved(&self, h: usize) -> Option<Saved> {
        let upto = self.border_upto(h)?;
        Some(holder::saved(&self.holders[h].h, upto))
    }

    fn execute(&mut self, s: &Scenario, h: usize) {
        let Some((at, Some(cross))) = self.holders[h].blocked else {
            return;
        };
        let names = World::crossing_names(s, h, at);
        // The server may not know the folder of what moves; where it goes it
        // does know.
        let touched: Vec<Node> = if s.unplaced {
            std::iter::once(Node::new())
                .chain(s.into(h).map(At::node))
                .collect()
        } else {
            names.clone()
        };
        // As `Table::ask` takes a RENAME or LINK: what it touches, the folder
        // it brings something into, and what moves; each only once the one
        // before is admitted.
        let (source, into) = touched.split_at(1);
        let (source, into) = (source.to_vec(), into.to_vec());
        let parts = [
            (into.clone(), false, false),
            (into, false, true),
            (source, at.folder(), false),
        ];
        let recalled = self.server.recalled.len();
        let mut reply = Reply::Admit;
        for (touched, folders, arrives) in parts {
            if touched.is_empty() || reply != Reply::Admit {
                continue;
            }
            reply = self.serve(server::Event::Access {
                who: oid(self.owner(h)),
                touched,
                moves: server::moves_below(folders),
                arrives,
                stale: false,
            });
            // Noted only where another uses what moves: the witness of the
            // scenario about that.
            self.arrival_waited |=
                arrives && reply != Reply::Admit && self.used_by_others(s, h).contains(&at);
        }
        // A folder asked for just before and given after it left, or one whose
        // RELEASE it passed on the way, is taken back for what it brings in.
        if s.alone && !cross.raced && self.server.recalled.len() > recalled {
            self.broken = Some("a client's own request took back its own folder");
        }
        if reply != Reply::Admit {
            // D1: one told to wait is said `Crossed` at once and asked again
            // as a new call, so it never holds back a take back. With the
            // worker that sent it gone, nobody says so yet.
            self.holders[h].flight = Flight::Unsent;
            if !self.holders[h].again {
                self.drop_crossing(h);
                self.holders[h].blocked = Some((at, None));
            }
            return;
        }
        // H8: nothing logged since it was let go may be about what it moves.
        let raced = self.holders[h].history.iter().skip(cross.since).any(|c| {
            World::names(s, c.at)
                .0
                .iter()
                .any(|n| names.iter().any(|t| n.starts_with(t)))
        });
        if raced {
            self.broken = Some("a local change raced a rename at the server");
        }
        self.left.writes = self.left.writes.saturating_sub(1);
        self.changed(h as u64, at);
        if let Some(into) = s.into(h)
            && self.used_by_others(s, h).contains(&at)
        {
            self.landed = Some((at, into));
        }
        if s.unanswered {
            self.holders[h].flight = Flight::Ran;
        } else {
            self.drop_crossing(h);
        }
    }

    /// What lies at the server's end in the hands of others than holder `h`:
    /// open, locked or delegated there, and not a reclaim still owed. A
    /// deleted file lies nowhere.
    pub fn used_by_others(&self, s: &Scenario, h: usize) -> Vec<At> {
        let has = |item| !self.plain_owed.contains(&item);
        let delegated = self.delegated.filter(|_| has(Item::Delegation));
        let held = self.plain_open.filter(|_| has(Item::Open));
        let mut used: Vec<At> = delegated.into_iter().chain(held).collect();
        let others_lock = self
            .lock
            .is_some_and(|by| by != h && !self.holders[by].half.contains(&Item::Lock));
        if self.plain_locked && has(Item::Lock) || others_lock {
            used.push(At::F);
        }
        for other in (0..s.holders()).filter(|&other| other != h) {
            let at = s.opened_by(other);
            if self.opened[other]
                && !self.holders[other].half.contains(&Item::Open)
                && !self.deleted_open(other).any(|c| c.at == at)
            {
                used.push(at);
            }
        }
        used
    }

    /// Where `at` lies, as a chain.
    pub fn lies(&self, at: At) -> Node {
        let mut chain = at.node();
        if let Some((moved, into)) = self.landed
            && chain.starts_with(&moved.node())
        {
            let below = chain.split_off(moved.node().len() - 1);
            chain = into.node();
            chain.extend(below);
        }
        chain
    }

    /// The answer of a request that ran: its program is told, and it is over.
    fn returned(&mut self, h: usize) {
        self.holders[h].flight = Flight::Unsent;
        self.drop_crossing(h);
    }

    /// The request a dead worker had at the server, put to the kernel as the
    /// successor does: it finds its record, whatever it names now
    /// (`mount/rule.rs` `decided`). Told to the server again, it is the same
    /// request on the same slot, and runs once.
    fn replay(&mut self, s: &Scenario, h: usize) {
        let Some((at, Some(_))) = self.holders[h].blocked else {
            return;
        };
        let (names, links) = World::told(s, at);
        let call = Call {
            id: BORDER,
            names,
            links,
            opened: None,
            write_back: WriteBack::Apart,
            kind: Kind::Read,
        };
        let had = self.border_upto(h);
        let (next, answer) = holder::call(self.holders[h].h.clone(), call, self.clock(h));
        let found = matches!(answer, Answer::After { upto, id: BORDER } if Some(upto) == had);
        if !found || next != self.holders[h].h {
            self.broken = Some("a request asked again did not find its record");
        }
        self.holders[h].again = false;
    }

    /// What holder `h`'s rename of `at` is about.
    pub fn crossing_names(
        s: &Scenario,
        h: usize,
        at: At,
    ) -> Vec<Vec<glidenfs_kernels::ownership::NodeId>> {
        let mut names = vec![at.node()];
        names.extend(s.into(h).map(At::node));
        names
    }

    /// The platform, the clock and crashes.
    fn event(&mut self, s: &Scenario, action: Action) {
        match action {
            Action::Tick => {
                self.left.ticks = self.left.ticks.saturating_sub(1);
                self.now += TICK;
                self.serve(server::Event::Tick);
            }
            Action::Crash(h) => {
                self.left.crashes -= 1;
                // The link is the worker's: it dies with it, with what was on
                // it either way. The successor's first call on its own is
                // HELLO.
                self.drop_link(h);
                // The records outlive it; the names and what it looked at do
                // not.
                if self.holders[h].walk.take().is_some() {
                    self.between |= CRASHED_BETWEEN;
                }
                (self.holders[h].learnt, self.holders[h].named) = (None, 0);
                if !self.holders[h].half.is_empty() {
                    self.holders[h].connecting = connect_reclaims(true);
                    self.holders[h].looked = false;
                    self.taken_half = true;
                }
                self.tell(h, holder::Event::WorkerRestarted);
                // The repeat is the worker's; the next HELLO computes it again.
                self.holders[h].replay = Replay::Over;
                // As a new worker does: the records of requests with no answer
                // stay, and it has those requests again.
                let waiting = matches!(self.holders[h].blocked, Some((_, Some(_))));
                let held = waiting.then_some(BORDER).into_iter().collect();
                self.tell(h, holder::Event::Unanswered { held });
                self.holders[h].again = waiting;
                // The successor counts the places again from the opens kept.
                let held = self.holders[h].under.into_iter().collect();
                self.tell(h, holder::Event::Opens { held });
                let written = self.holders[h].h.written.0;
                let side = &mut self.holders[h];
                side.history
                    .truncate(usize::try_from(written - side.skipped).unwrap_or(usize::MAX));
                side.want = side.want.min(written);
                // The successor has the request again: a whole entry answers
                // it; without one it runs, which must only happen to a change
                // that never was.
                if let Some(position) = side.awaited.take()
                    && position <= written
                    && position < side.kept_from
                {
                    self.broken = Some("a change was made a second time");
                }
            }
            Action::Answer(h) => self.holders[h].awaited = None,
            Action::Reboot(h, all) => {
                self.left.reboots -= 1;
                self.mount_again(h, all, true);
            }
            Action::Remount(h) => {
                self.left.remounts -= 1;
                self.mount_again(h, true, false);
            }
            Action::Forget(h) => {
                self.left.forgets -= 1;
                self.holders[h].anew = true;
            }
            Action::Notice(h) => {
                // The session it said HELLO with, and the one there is now.
                if holder::hello_again(0, u128::from(self.holders[h].anew), None) {
                    self.say_hello_again(h);
                }
            }
            Action::Drift => {
                self.left.drifts -= 1;
                let side = &mut self.holders[0];
                side.lag = self.now.min(side.lag + LEASE.0 / 3);
            }
            Action::Wake(h) => self.wake(h),
            Action::NoWord(h) => {
                self.tell(h, holder::Event::Woke { copy: true });
                self.holders[h].is_copy = false;
            }
            Action::DiskFull(h) => {
                self.left.full -= 1;
                self.disk_full(h);
            }
            Action::Written(h) => {
                let upto = holder::log_end(&self.holders[h].h);
                self.tell(h, holder::Event::Written { upto });
            }
            Action::Clear(h) => {
                let side = &mut self.holders[h];
                let awaited = side.awaited.is_some_and(|p| p >= side.kept_from);
                if holder::sets_aside(&side.h, awaited) {
                    if awaited {
                        self.broken = Some("an unanswered change was dropped from the ring");
                    }
                    let side = &mut self.holders[h];
                    side.kept_from = 1;
                    side.awaited = None;
                    self.tell(h, holder::Event::Cleared);
                }
            }
            Action::Die(h) => {
                self.left.deaths -= 1;
                let side = &mut self.holders[h];
                (side.dead, side.paused) = (true, Paused::Cut);
                side.blocked = None;
                (side.flight, side.again) = (Flight::Unsent, false);
                side.put_off = false;
                side.awaited = None;
                side.open = false;
                side.under = None;
                side.half.clear();
                side.reopen = false;
                side.connecting = false;
                side.lent.clear();
                // Its programs died with it: nobody is owed the unsent changes.
                let unsent = side.history.iter().filter(|c| !self.disk.contains(c));
                self.cut.extend(unsent.map(|c| c.id));
            }
            Action::Report(h) => {
                self.serve(server::Event::OwnerEnded {
                    owner: oid(self.owner(h)),
                });
            }
            Action::Restart => self.restart(s, false),
            Action::RestartKept => self.restart(s, true),
            Action::Reclaim => {
                self.grace_runs_out();
                self.grace = false;
                // State's wait is over. The table's is too by the server's
                // own rule, or once a lease has passed: grace is that long,
                // and whoever answers alone has stopped by then.
                let waits = self.server.grace;
                let passed = self.now >= self.server.lease.0;
                let heard = self.server.logs.iter().all(|log| log.heard);
                if waits && !grace_over(waits, passed, heard) {
                    self.now += LEASE.0;
                }
                let passed = self.now >= self.server.lease.0;
                if grace_over(waits, passed, heard) {
                    self.serve(server::Event::GraceOver);
                }
            }
            Action::Announce(h) => {
                self.left.pauses -= 1;
                self.holders[h].announced = true;
                self.serve(server::Event::WillSleep {
                    owner: oid(self.owner(h)),
                    boot: self.holders[h].h.boot,
                });
            }
            Action::Slept(h) => self.holders[h].paused = Paused::Clean,
            Action::Bound(h) => {
                self.holders[h].paused = Paused::Cut;
                self.lapse(self.owner(h));
            }
            Action::Pause(h) => {
                self.left.pauses -= 1;
                self.holders[h].paused = Paused::Cut;
            }
            Action::Resume(h) => self.resume(h),
            Action::Copy => {
                self.left.copies -= 1;
                let mut copy = self.holders[0].clone();
                copy.paused = Paused::No;
                copy.announced = false;
                copy.is_copy = true;
                copy.generation += 1;
                self.holders[1] = copy;
            }
            Action::Snapshot => self.snapshot = Some(Box::new(self.holders[0].clone())),
            Action::Restore => self.restore(),
            _ => {}
        }
    }

    /// The original dies, and the snapshot of it runs in its place: at its
    /// address, on a new connection, and told it is the one that slept.
    fn restore(&mut self) {
        let Some(mut restored) = self.snapshot.take() else {
            return;
        };
        self.left.restores -= 1;
        let original = &self.holders[0];
        let past = original
            .history
            .iter()
            .filter(|c| !restored.history.contains(c));
        self.ran_past = past.map(|c| c.id).collect();
        self.drop_link(0);
        restored.generation = self.holders[0].generation + 1;
        restored.greet = true;
        restored.adopt_refused = None;
        self.holders[0] = *restored;
    }

    /// Holder `h`'s connection is gone: nothing on it arrives, and what the
    /// server has yet to answer on it reaches nobody.
    fn drop_link(&mut self, h: usize) {
        let theirs = |o: u64| World::holder_of(o) == h;
        self.net
            .retain(|m| m.for_holder() != Some(h) && !m.sender().is_some_and(theirs));
        let running = self.running.iter().filter(|(o, ..)| theirs(*o));
        self.deaf_runs.extend(running.map(|r| r.2));
        let flushes = self.flushes.iter().filter(|f| theirs(f.0));
        self.deaf_flushes.extend(flushes.copied());
        self.holders[h].greet = true;
        self.holders[h].adopt_refused = None;
    }

    /// It has a new client and session. What the old one still carries is
    /// refused, HELLO comes first, and its program hears of the loss.
    fn recover(&mut self, h: usize) {
        self.forget_sent(h);
        let side = &mut self.holders[h];
        side.locked = false;
        side.no_session = false;
        side.stolen = false;
        side.greet = true;
    }

    /// The link ends its connection, and says HELLO on the next: what was out
    /// is forgotten, but what is owed (a grant to give back) stays.
    fn say_hello_again(&mut self, h: usize) {
        if !self.holders[h].anew || self.holders[h].greet {
            return;
        }
        self.holders[h].adopt_refused = None;
        self.net.retain(|m| {
            matches!(m, Msg::Release { .. })
                || m.sender().is_none_or(|o| World::holder_of(o) != h)
                    // An answer to the last HELLO, or a refusal, is its
                    // connection's.
                    && !(m.for_holder() == Some(h)
                        && matches!(m, Msg::Greeted { .. } | Msg::Unknown { .. }))
        });
        self.holders[h].greet = true;
    }

    /// Nothing `h` has sent will be taken.
    fn forget_sent(&mut self, h: usize) {
        self.net
            .retain(|m| m.sender().is_none_or(|o| World::holder_of(o) != h));
    }

    /// Stopped time does not show on the holder's clock: only the generation
    /// tells it.
    fn resume(&mut self, h: usize) {
        // Its WOKE needs a session.
        if self.holders[h].no_session {
            self.recover(h);
        }
        let side = &mut self.holders[h];
        side.clean = side.paused == Paused::Clean;
        side.generation += 1;
        side.lag = self.now.min(side.lag + TICK * 2);
        side.paused = Paused::No;
        if side.announced {
            side.announced = false;
            self.serve(server::Event::Woke {
                owner: oid(self.owner(h)),
            });
        }
    }

    fn wake(&mut self, h: usize) {
        let copy = self.holders[h].is_copy;
        self.tell(h, holder::Event::Woke { copy });
        self.holders[h].is_copy = false;
    }

    /// The file system is mounted anew over the log: its programs, grants and
    /// locks are gone, and its guest has booted again if `booted`.
    fn mount_again(&mut self, h: usize, all: bool, booted: bool) {
        if self.holders[h].no_session {
            self.forget_sent(h);
        }
        let (base, written) = (self.holders[h].h.base.0, self.holders[h].h.written.0);
        let kept = if all { written } else { base };
        let side = &self.holders[h];
        let before = Mounted {
            boot: side.guest,
            mount: side.mount,
        };
        let now = Mounted {
            boot: side.guest + u64::from(booted),
            mount: side.mount + 1,
        };
        let boot = holder::boot_number(Some((before, side.h.boot)), now, None);
        self.holders[h].guest = now.boot;
        self.holders[h].mount = now.mount;
        // Its new link says HELLO with its own session.
        self.holders[h].anew = false;
        // The guest's connection ended with it.
        self.net.retain(|m| m.for_holder() != Some(h));
        self.tell(
            h,
            holder::Event::GuestRestarted {
                kept: Position(kept),
                boot,
            },
        );
        // What the disk did not keep, and was never fsynced, may be gone.
        let past = usize::try_from(kept - self.holders[h].skipped).unwrap_or(usize::MAX);
        let unkept = self.holders[h].history.iter().skip(past);
        self.cut.extend(unkept.map(|c| c.id));
        let side = &mut self.holders[h];
        side.kept = Some(kept);
        side.carried = kept;
        (side.replay, side.read) = (Replay::Over, 0);
        // The new mount never said SLEEP and hears no WOKE for it.
        side.slept_over |= side.announced;
        side.announced = false;
        side.paused = Paused::No;
        side.awaited = None;
        side.blocked = None;
        (side.flight, side.again) = (Flight::Unsent, false);
        side.put_off = false;
        side.open = false;
        side.under = None;
        side.half.clear();
        side.refused = false;
        side.reopen = false;
        side.connecting = false;
        side.adopt_refused = None;
        side.greet = true;
        // The memory file is new, and with it the tree: no name, no record,
        // no walk and nothing looked at.
        (side.learnt, side.walk) = (None, None);
        (side.named, side.recorded) = (0, 0);
        side.lent.clear();
        side.locked = false;
        side.no_session = false;
        side.stolen = false;
        side.want = side.want.min(kept);
        if self.lock == Some(h) {
            self.lock = None;
        }
        self.opened[h] = false;
        // Its connection died with it.
        self.net.retain(|m| m.for_holder() != Some(h));
    }

    /// The server has said where the old boot's log got to: nothing past that
    /// and past what the disk kept will ever arrive.
    fn rejoined(&mut self, h: usize, upto: u64) {
        let side = &mut self.holders[h];
        let Some(kept) = side.kept.take() else { return };
        let end = kept.max(upto).max(side.skipped);
        let keep = usize::try_from(end - side.skipped).unwrap_or(usize::MAX);
        let gone = side.history.iter().skip(keep);
        self.cut.extend(gone.map(|c| c.id));
        side.history.truncate(keep);
        let log_end = holder::log_end(&side.h).0;
        side.skipped = log_end - side.history.len() as u64;
    }

    /// Send `msg` to the holder that has this owner id now, if one does.
    fn reply(&mut self, owner: u64, msg: Msg) {
        let h = World::holder_of(owner);
        if self.owner(h) == owner {
            self.say_true(owner, &msg);
            self.net.insert(msg);
        }
    }

    /// What the server says of the log and the grants is so as it says it.
    fn say_true(&mut self, owner: u64, msg: &Msg) {
        let log = self.server.logs.iter().find(|l| l.owner == oid(owner));
        let so = match msg {
            Msg::Position { upto, .. } => log.is_none_or(|l| rules::told_is_so(*upto, l.applied.0)),
            Msg::Synced { upto, .. } => log.is_none_or(|l| rules::told_is_so(*upto, l.durable.0)),
            Msg::Renewed { stale, .. } => stale
                .iter()
                .all(|&n| rules::stale_is_so(&self.server, oid(owner), GrantId(n))),
            _ => true,
        };
        if !so {
            self.broken = Some("the server said what is not so");
        }
    }

    /// The change did not run: the holder is answered DELAY, which it sends
    /// again after a while, and the position is not taken.
    fn postpone(&mut self, owner: u64) {
        self.left.postpones -= 1;
        if !self.running.iter().any(|(o, ..)| *o == owner) {
            return;
        }
        // Nothing told to run after it runs either.
        self.drop_running(owner);
        let seq = self
            .server
            .logs
            .iter()
            .find(|l| l.owner == oid(owner))
            .map_or(0, |l| l.applied.0 + 1);
        self.serve(server::Event::Postponed {
            owner: oid(owner),
            seq: Position(seq),
        });
    }

    fn finish(&mut self, owner: u64, ran: bool, most: u64) {
        let h = World::holder_of(owner);
        let Some(index) = self.running.iter().position(|(o, ..)| *o == owner) else {
            return;
        };
        let (_, number, change, what, by_id) = self.running.remove(index);
        let deaf = self.deaf_runs.remove(&change);
        // A repeat of a delete that ran has its place already: the server
        // reads the hidden names again after a restart (`may_keep`'s `again`,
        // and a change found done takes nothing).
        let again = self.disk.contains(&change);
        if ran && change.keep == Keep::One && !may_keep(most, self.kept_by(owner), again) {
            self.broken = Some("a delete answered alone found no place at the server");
        }
        let seq = self
            .server
            .logs
            .iter()
            .find(|l| l.owner == oid(owner))
            .map_or(0, |l| l.applied.0 + 1);
        if ran {
            self.ran(h, seq, change, what, by_id);
        } else {
            self.left.fails -= 1;
            // Nothing after it runs.
            self.drop_running(owner);
            self.cut.insert(change.id);
        }
        let errno = (!ran).then_some(5);
        // The server takes what a change took from what it kept for it.
        let took = ran.then(|| (GrantId(number), taken_by(change.keep)));
        let reply = self.serve(server::Event::Finished {
            owner: oid(owner),
            seq: Position(seq),
            errno,
            took,
        });
        match reply {
            _ if deaf => {}
            Reply::Failed { .. } => self.reply(owner, Msg::Failed { h }),
            _ => {
                if let Some(log) = self.server.logs.iter().find(|l| l.owner == oid(owner)) {
                    let upto = log.applied.0;
                    self.reply(owner, Msg::Position { h, upto });
                }
            }
        }
    }

    /// What running the change at `seq` of holder `h`'s log does at the server,
    /// as the holder's repeat said it.
    fn ran(&mut self, h: usize, seq: u64, change: Change, what: Redo, by_id: Option<u64>) {
        if let Some(create) = by_id {
            if !self.held_ids[h].contains(&create) {
                self.broken = Some("a change named by an id the server does not have");
            }
            self.named_by_id = true;
        }
        let present = self.disk.contains(&change);
        let names = class_of(change.keep) == Class::Names;
        match what {
            Redo::Run if present && names => {
                self.broken = Some("the repeat made a change a second time");
            }
            Redo::Skip if !present => {
                self.broken = Some("the repeat skipped a change that was never made");
            }
            _ => {}
        }
        if what == Redo::Skip || what == Redo::Check && present {
            self.together |= REPEAT_SEEN;
        }
        if redo::batches(what)
            && let Some(touch) = touch_of(&change)
        {
            let mut batch = Batch::new();
            for earlier in self.batch[h].iter().filter_map(touch_of) {
                batch.join(earlier);
            }
            if batch.ends_before(&touch) {
                let before = Position(seq - 1);
                self.marks[h] = Mark {
                    count: 0,
                    ..redo::marked(self.marks[h], before, false)
                };
                self.mark_len[h] = self.disk.len();
                self.batch[h].clear();
            }
            self.batch[h].push(change);
        }
        // Without a restart a change is run once; with one, data is written
        // again into the same place.
        if what != Redo::Skip && (!present || self.instance == 0) {
            self.disk.push(change);
        }
        if what != Redo::Skip {
            self.held_ids[h].insert(seq);
        }
        let window = self.window;
        self.held_ids[h]
            .retain(|&create| window::keeps_within(window, Position(create), Position(seq)));
    }

    fn drop_running(&mut self, owner: u64) {
        for (o, _, change, ..) in &self.running {
            if *o == owner {
                self.deaf_runs.remove(change);
            }
        }
        self.running.retain(|(o, ..)| *o != owner);
    }

    fn flushed(&mut self, s: &Scenario, owner: u64, upto: u64, disk: usize, ok: bool) {
        self.flushes.remove(&(owner, upto, disk));
        let deaf = self.deaf_flushes.remove(&(owner, upto, disk));
        let h = World::holder_of(owner);
        if !ok {
            self.left.flush_fails -= 1;
            // What was not on the volume is gone for good.
            let lost = self.disk.iter().skip(self.synced).map(|c| c.id);
            self.cut.extend(lost.collect::<Vec<_>>());
            if let Reply::Failed { .. } =
                self.serve(server::Event::SyncFailed { owner: oid(owner) })
                && !deaf
            {
                self.reply(owner, Msg::Failed { h });
            }
            return;
        }
        self.synced = self.synced.max(disk.min(self.disk.len()));
        self.marks[h] = Mark {
            count: 0,
            ..redo::marked(self.marks[h], Position(upto), true)
        };
        // The mark lists the room as it is when the data is on disk.
        self.list(self.rooms_of(owner, Some(upto)));
        if let Reply::Synced { upto } = self.serve(server::Event::SyncDone {
            owner: oid(owner),
            upto: Position(upto),
        }) && !deaf
        {
            let (applied, kept) = self.set_aside(s, owner);
            let upto = upto.0;
            self.reply(
                owner,
                Msg::Synced {
                    h,
                    upto,
                    applied,
                    kept,
                },
            );
        }
    }

    /// What the server's SYNC does before it answers: each grant of `owner`
    /// that is low is topped up, the mark lists what that raised, and the
    /// holder is told what is kept.
    fn set_aside(&mut self, s: &Scenario, owner: u64) -> (u64, Vec<(u64, u64, u64)>) {
        let free = Disk {
            blocks: s.room * SHARE.blocks,
            inodes: s.room * SHARE.inodes,
        };
        // The holder is told what is left; the mark lists what a restart is
        // to keep.
        let held: Vec<GrantId> = self
            .server
            .grants
            .iter()
            .filter(|g| g.owner == oid(owner))
            .map(|g| g.number)
            .collect();
        for &number in &held {
            if low(left_of(&self.server.rooms, number)) {
                self.serve(server::Event::Topped { number, free });
            }
        }
        let due = self.rooms_of(owner, None);
        if raised(&self.listed, &due) {
            self.list(due);
        }
        let log = self.server.logs.iter().find(|l| l.owner == oid(owner));
        let applied = log.map_or(0, |l| l.applied.0);
        let kept = held.iter().map(|&number| {
            let left = left_of(&self.server.rooms, number);
            (number.0, left.blocks, left.inodes)
        });
        (applied, kept.collect())
    }

    fn lapse(&mut self, owner: u64) {
        self.serve(server::Event::Lapsed { owner: oid(owner) });
    }

    /// The server removes the hidden names of `owner`'s that nobody will ask
    /// for. Its log is held meanwhile: no ADOPT of this owner runs between
    /// the kernel's questions.
    fn sweep(&mut self, owner: u64) {
        let gone: Vec<u8> = self
            .hidden()
            .filter(|&(o, id)| {
                let open = self.handed.contains(&id);
                o == owner && forgets(self.server.grace, self.owns(owner), open)
            })
            .map(|(_, id)| id)
            .collect();
        self.forgotten.extend(gone);
    }

    /// The server ends the owners it has not heard from for a day.
    fn a_day(&mut self) {
        self.left.days -= 1;
        let silent: Vec<Silent> = silent(self)
            .into_iter()
            .map(|owner| Silent {
                owner: oid(owner),
                since: Millis(self.leased(owner).map_or(0, |end| end - LEASE.0)),
            })
            .collect();
        let now = silent.iter().map(|one| one.since.0).max().unwrap_or(0) + SILENT_MS;
        for owner in expired(&silent, Millis(now.max(self.now))) {
            self.serve(server::Event::OwnerEnded { owner });
        }
    }

    /// The server heard from an owner: State's lease of it runs on.
    fn heard(&mut self, owner: u64) {
        self.lease.insert(owner, self.now + LEASE.0);
    }

    /// The log's disk takes no more, as `without_room` does: what was not
    /// written never happened, and every grant goes back.
    fn disk_full(&mut self, h: usize) {
        self.tell(h, holder::Event::WorkerRestarted);
        let written = self.holders[h].h.written.0;
        let side = &mut self.holders[h];
        side.history
            .truncate(usize::try_from(written - side.skipped).unwrap_or(usize::MAX));
        side.want = side.want.min(written);
        let held: Vec<_> = side.h.grants.iter().map(|g| g.number).collect();
        for number in held {
            self.tell(h, holder::Event::Yield { number });
        }
        self.filled = true;
    }

    /// The server restarts, keeping what was synced or, with `kept`, every
    /// change that ran. A mark moved after what survives is gone with it.
    fn restart(&mut self, s: &Scenario, kept: bool) {
        self.left.restarts -= 1;
        if !kept {
            self.disk.truncate(self.synced);
            for h in 0..self.holders.len() {
                if self.mark_len[h] > self.synced {
                    self.marks[h].position = self.marks[h].saved;
                }
            }
        }
        self.instance += 1;
        self.answered = [None; HOLDERS];
        self.batch = std::array::from_fn(|_| Vec::new());
        self.held_ids = std::array::from_fn(|_| BTreeSet::new());
        self.running.clear();
        self.flushes.clear();
        self.deaf_runs.clear();
        self.deaf_flushes.clear();
        if self
            .holders
            .iter()
            .any(|side| matches!(side.blocked, Some((_, Some(_)))))
        {
            self.together |= RESTART_ACROSS;
        }
        if self.holders.iter().any(|side| side.open) {
            self.together |= RESTART_OPEN;
        }
        for until in self.lease.values_mut() {
            *until = self.now + LEASE.0;
        }
        let mut owed = Vec::new();
        owed.extend(self.plain_open.map(|_| Item::Open));
        owed.extend(self.plain_locked.then_some(Item::Lock));
        owed.extend(self.delegated.map(|_| Item::Delegation));
        self.plain_owed = owed;
        self.plain_refused = false;
        // A request running on the old server died with it.
        self.moving = None;
        self.claim = None;
        self.placed = None;
        self.renamed = false;
        self.grace = true;
        // Requests on the old connections are gone; late answers are not, but
        // one that says how far the log got is its connection's.
        self.net.retain(|m| {
            m.for_holder().is_some()
                && !matches!(
                    m,
                    Msg::Position { .. } | Msg::Greeted { .. } | Msg::Unknown { .. }
                )
        });
        for h in 0..self.holders.len() {
            let owed = self.owed(s, h);
            let side = &mut self.holders[h];
            side.greet = true;
            side.half = owed;
            side.refused = false;
            side.looked = false;
        }
        // A reply to a SYNC on an old connection does not come after the new
        // one's HELLO, so the room it told is not heard.
        self.net = std::mem::take(&mut self.net)
            .into_iter()
            .map(|mut msg| {
                if let Msg::Synced { kept, .. } = &mut msg {
                    kept.clear();
                }
                msg
            })
            .collect();
        let had: Vec<_> = self.server.grants.iter().map(|g| g.number).collect();
        self.server.rooms = rooms_reloaded(&self.table_rooms, &self.listed);
        // A restarted server keeps for no grant more than its mark listed.
        for grant in &self.server.grants {
            let listed = left_of(&self.listed, grant.number);
            let kept = left_of(&self.server.rooms, grant.number);
            if kept.blocks > listed.blocks || kept.inodes > listed.inodes {
                self.broken = Some("a restarted server keeps more than its mark listed");
            }
        }
        self.put_off_grants.clear();
        self.shown.clear();
        self.indexes.clear();
        self.index_wanted = false;
        // A server has no table only while it never had one to write: nobody
        // has said HELLO and nothing is lent.
        if s.forgets_table && self.server.grants.is_empty() && self.server.logs.is_empty() {
            // As a server that finds no table: nothing of anyone's, and
            // numbers past any it can have given.
            self.server = server::Server::after(LEASE, self.server.last);
            self.marks = [crate::world::UNMARKED; HOLDERS];
            self.table_rooms.clear();
            self.listed.clear();
        } else {
            // As `store::load`.
            self.server = server::reload(self.server.clone(), !s.stops_lending);
            if s.stops_lending {
                self.lends = false;
                self.stopped_over_grants |= !self.server.grants.is_empty();
            }
        }
        if rules::brought_back(&self.server, |_, number| !had.contains(&number)).is_some() {
            self.broken = Some("a restart brought back a grant");
        }
        let ran = |owner| {
            let log = self.server.logs.iter().find(|l| l.owner == owner);
            log.map_or(0, |l| l.applied.0)
        };
        if !rules::saved_ran(&self.server, ran) {
            self.broken = Some("a restart holds as saved what never ran");
        }
    }

    /// What a restarted server is to be given back by `h`: what it had there.
    fn owed(&self, s: &Scenario, h: usize) -> Vec<Item> {
        let side = &self.holders[h];
        if side.dead || side.no_session {
            return Vec::new();
        }
        let mut owed = Vec::new();
        owed.extend(self.opened[h].then_some(Item::Open));
        owed.extend((self.lock == Some(h)).then_some(Item::Lock));
        let opened = self.opened[h].then(|| s.opened_by(h));
        let kept = self
            .deleted_open(h)
            .filter(|c| self.handed.contains(&c.id) && Some(c.at) != opened);
        owed.extend(kept.map(|c| Item::Kept(c.id, c.at)));
        owed
    }

    /// Whether the server's State, waiting for reclaims, gives new state.
    pub fn new_state(&self) -> Admission {
        let who = Reclaimer {
            record: Some(Record::Eligible),
            complete: true,
            pending: false,
            waiting: self.grace,
        };
        grace::admit(who, grace::Request::New)
    }

    /// What it says to the opens and locks of an ADOPT: under a lent folder,
    /// and new state once no reclaim is waited for.
    fn held_admission(&self) -> Admission {
        let who = Reclaimer {
            record: Some(Record::Eligible),
            complete: true,
            pending: false,
            waiting: self.grace,
        };
        let request = if self.grace {
            grace::Request::Held
        } else {
            grace::Request::New
        };
        grace::admit(who, request)
    }

    /// And what it says to a reclaim, `refused` being a client whose record
    /// grace has given up on.
    fn reclaim_admission(&self, refused: bool) -> Admission {
        let who = Reclaimer {
            record: Some(Record::Eligible),
            complete: false,
            pending: !refused,
            waiting: self.grace,
        };
        grace::admit(who, grace::Request::Reclaim)
    }

    /// Grace ends: whoever has not reclaimed loses the right to, and the
    /// server has nothing of what they did not give back.
    fn grace_runs_out(&mut self) {
        for h in 0..self.holders.len() {
            if self.holders[h].half.is_empty() {
                continue;
            }
            self.ran_out |= crate::RAN_OUT_HOLDER;
            self.holders[h].refused = true;
            for item in self.holders[h].half.clone() {
                match item {
                    Item::Open => self.opened[h] = false,
                    Item::Lock => {
                        if self.lock == Some(h) {
                            self.lock = None;
                        }
                    }
                    Item::Delegation => {}
                    Item::Kept(id, _) => {
                        self.handed.remove(&id);
                        self.told_lost.insert(id);
                    }
                }
            }
        }
        if !self.plain_owed.is_empty() {
            self.ran_out |= crate::RAN_OUT_PLAIN;
            self.plain_refused = true;
            for item in self.plain_owed.clone() {
                match item {
                    Item::Open => self.plain_open = None,
                    Item::Lock => self.plain_locked = false,
                    Item::Delegation => self.delegated = None,
                    Item::Kept(..) => {}
                }
            }
        }
    }

    /// The plain client reclaims the next thing it had: no HELLO, no lookup
    /// first and no turn taking.
    fn plain_reclaim(&mut self, s: &Scenario) {
        let Some(&item) = self.plain_owed.first() else {
            return;
        };
        let at = match item {
            Item::Open => self.plain_open,
            Item::Delegation => self.delegated,
            Item::Lock => Some(At::F),
            Item::Kept(_, at) => Some(at),
        };
        // Refused already: nothing of it is left to ask for.
        if let Some(at) = at.filter(|_| !self.plain_refused)
            && !self.admitted(s, PLAIN, at, None, None)
        {
            self.reclaim_waited = true;
            return;
        }
        match self.reclaim_admission(self.plain_refused) {
            Admission::Reclaim => {
                self.plain_owed.remove(0);
            }
            // NO_GRACE: the kernel tells the program it has lost it.
            _ => {
                self.plain_owed.remove(0);
            }
        }
    }

    fn ask(&mut self, h: usize, at: At) {
        // Said from what the program still has at the server, not by the kernel
        // that decides whether to ask.
        if let Some((moving, Some(_))) = self.holders[h].blocked
            && moving.node().starts_with(&at.node())
            && !self.holders[h].put_off
        {
            self.broken = Some("a folder was asked for under a call of its asker's own");
        }
        let msg = Msg::Ask {
            owner: self.owner(h),
            boot: self.holders[h].h.boot.0,
            at,
            sent: self.clock(h).now.0,
            generation: self.holders[h].generation,
        };
        if self.net.insert(msg) {
            self.holders[h].asked -= 1;
        }
    }

    /// The guest kernel writes back what a program stored into a mapping.
    fn write_back(&mut self, s: &Scenario, h: usize) {
        if let Some(at) = self.holders[h].mapped {
            self.made(s, h, at, Keep::No, true);
        }
    }

    /// A write, a delete of an open file, or the close of one.
    fn change_alone(&mut self, s: &Scenario, h: usize, at: At, keep: Keep) {
        self.made(s, h, at, keep, false);
    }

    /// `back`: the write is one the guest kernel writes back.
    fn made(&mut self, s: &Scenario, h: usize, at: At, keep: Keep, back: bool) {
        if self.holders[h].awaited.is_some() {
            return;
        }
        // A close only gives back: the server's own drop takes nothing.
        let (bytes, took) = match keep {
            Keep::No => (1, Takes::Write { offset: 0, len: 1 }),
            Keep::One => (0, Takes::Name),
            Keep::Drop(_) => (0, Takes::Nothing),
        };
        let keeps = keep == Keep::One;
        // Under a grant, and with no place left to keep one more.
        let lent = |h: &holder::Holder| {
            h.grants
                .iter()
                .any(|g| g.recalled.is_none() && at.node().starts_with(&g.node))
        };
        let full = keeps && self.holders[h].h.keeps == 0 && lent(&self.holders[h].h);
        let kind = Kind::Change {
            bytes,
            takes: took,
            keeps,
        };
        // Written through an open made before: its names are looked at again
        // under a grant they were not learnt under, as `Mount::vouch` does.
        if s.moves_away.is_some()
            && let Some(grant) = self.over(h, at)
            && !may_claim(self.holders[h].learnt, grant)
        {
            if !self.walked(s, h, at, grant) {
                return;
            }
            if self.holders[h].recorded & links_to(at) != links_to(at) {
                // No folder to claim it in: the server answers.
                self.left.writes = self.left.writes.saturating_sub(1);
                return;
            }
            self.holders[h].learnt = Some(grant);
        }
        let (mut names, links) = World::told(s, at);
        if s.moves_away.is_some() {
            // Claimed by what the records say, listed or not.
            let recorded = self.holders[h].recorded;
            names.retain(|name| {
                let file = if *name == at.node() { at } else { At::Link };
                recorded & links_to(file) == links_to(file)
            });
        }
        let write_back = if back {
            WriteBack::Back
        } else {
            WriteBack::Apart
        };
        let call = Call {
            id: OTHER,
            names,
            links,
            opened: None,
            write_back,
            kind,
        };
        let (next, answer) = self.asked_of(h, call);
        // What waits is asked again: what it took, it would take again.
        let room = |h: &holder::Holder| h.grants.iter().map(|g| g.room).collect::<Vec<_>>();
        if answer == Answer::Wait && room(&next) != room(&self.holders[h].h) {
            self.broken = Some("a call told to wait took room from its grant");
        }
        let lost = next.lost;
        // Such a delete gives the grant back, to be made at the server.
        self.past |= full && !matches!(answer, Answer::Local) && !lent(&next);
        self.holders[h].h = next;
        match answer {
            Answer::After { id, .. } => {
                // Sent through the server instead: not what this counts.
                self.tell(h, holder::Event::Crossed { id });
                if back {
                    self.holders[h].mapped = None;
                }
            }
            Answer::Local => {
                // No name is lent with a write back, which the kernel began.
                if back {
                    self.holders[h].mapped = None;
                    let h = &self.holders[h].h;
                    let number = h.entries.back().map(|e| e.number);
                    let going = |g: &holder::Held| Some(g.number) == number && g.recalled.is_some();
                    self.backed |= h.grants.iter().any(going);
                } else {
                    self.lend(s, h, at);
                }
                match keep {
                    Keep::No if back => {}
                    Keep::No => self.left.writes = self.left.writes.saturating_sub(1),
                    Keep::One => self.left.unlinks = self.left.unlinks.saturating_sub(1),
                    Keep::Drop(_) => {}
                }
                // Only a crash or a full disk can tell an entry from its data
                // being in place.
                if s.crashes == 0 && s.reboots == 0 && s.full == 0 {
                    let upto = holder::log_end(&self.holders[h].h);
                    self.tell(h, holder::Event::Written { upto });
                }
                let id = self.next_id;
                self.next_id = self.next_id.wrapping_add(1);
                let by = h as u64;
                let epoch = self.holders[h].epoch;
                self.holders[h].history.push(Change {
                    by,
                    epoch,
                    id,
                    at,
                    keep,
                });
                if s.pending {
                    let end = holder::log_end(&self.holders[h].h).0;
                    self.holders[h].awaited = Some(end);
                }
                self.changed(by, at);
            }
            // A lost holder has no log: its writes are plain NFS.
            Answer::Server if lost => {
                self.serve(server::Event::Access {
                    who: oid(self.owner(h)),
                    touched: vec![at.node()],
                    moves: false,
                    arrives: false,
                    stale: false,
                });
            }
            Answer::Server => self.broken = Some("a write went round the log"),
            Answer::Wait => {}
        }
    }

    /// Whether the call the wait for writes makes is answered: it opens the
    /// mount's folder, which looks its attributes up, and the grant going back
    /// may be over that folder. The grant's own stands for the mount's.
    fn sync_answered(&self, h: usize, number: GrantId) -> bool {
        let grants = &self.holders[h].h.grants;
        let Some(grant) = grants.iter().find(|g| g.number == number) else {
            return true;
        };
        let call = Call {
            id: OTHER,
            names: vec![grant.node.clone()],
            links: 1,
            opened: None,
            write_back: WriteBack::Back,
            kind: Kind::Read,
        };
        self.asked_of(h, call).1 == Answer::Local
    }

    /// Whether a page stored under the grant `number` is still to be written
    /// back.
    fn mapped_under(&self, h: usize, number: GrantId) -> bool {
        let side = &self.holders[h];
        side.mapped.is_some_and(|at| {
            side.h
                .grants
                .iter()
                .any(|g| g.number == number && at.node().starts_with(&g.node))
        })
    }

    /// A name the guest kernel may go on using without asking.
    fn lend(&mut self, s: &Scenario, h: usize, at: At) {
        if s.lend == 0 {
            return;
        }
        let names = World::told(s, at).0;
        let clock = self.clock(h);
        let (next, lent) = holder::lend(self.holders[h].h.clone(), &names, None, clock);
        if !lent {
            return;
        }
        self.holders[h].h = next;
        let file = self.file(at);
        let until = (self.clock(h).now.0 + s.lend).min(self.holders[h].h.until.0);
        self.holders[h].lent.insert(file, until);
    }

    fn look(&mut self, s: &Scenario, h: usize, at: At) {
        let (next, answer) = self.answer(s, h, at, Kind::Read);
        self.holders[h].h = next;
        match answer {
            Answer::Local => self.lend(s, h, at),
            Answer::Server => {
                self.serve(server::Event::Access {
                    who: oid(self.owner(h)),
                    touched: vec![at.node()],
                    moves: false,
                    arrives: false,
                    stale: false,
                });
            }
            Answer::After { id, .. } => {
                self.tell(h, holder::Event::Crossed { id });
            }
            Answer::Wait => {}
        }
    }

    /// As the mount does it: an open the holder counts only under a grant
    /// over the file, any other at the server.
    fn open(&mut self, s: &Scenario, h: usize) {
        let at = s.opened_by(h);
        let node = at.node();
        let over = self.holders[h]
            .h
            .grants
            .iter()
            .find(|g| node.starts_with(&g.node))
            .map(|g| g.number);
        if over.is_none() {
            self.open_at_server(s, h);
            return;
        }
        let (next, answer) = self.answer(s, h, at, Kind::Open);
        self.holders[h].h = next;
        match answer {
            Answer::Local => {
                self.opened_here(s, h);
                self.holders[h].under = over;
            }
            Answer::Server => self.open_at_server(s, h),
            // The folder is given up first; then the open goes the plain way.
            Answer::After { id, .. } => {
                self.tell(h, holder::Event::Crossed { id });
            }
            Answer::Wait => {}
        }
    }

    /// Whether the server does not remember the folder of a file a program
    /// opens. A restarted one remembers no file's folder.
    fn unplaced(&self, s: &Scenario) -> bool {
        s.unplaced || s.unplaced_opens || self.instance > 0
    }

    /// How many names the file at `at` has.
    fn links(&self, at: At) -> u64 {
        if self.linked && self.file(at) == At::F {
            2
        } else {
            1
        }
    }

    /// The chain the server has for a file, as its kernel says it from the
    /// count of names and what is remembered. `keeper`: it has no name left
    /// but the hidden one, and nothing remembers that.
    fn chain_of(&self, s: &Scenario, at: At, keeper: Option<usize>) -> Node {
        let known = !self.unplaced(s) || self.shown.contains(&self.file(at));
        let remembered = (known && keeper.is_none()).then(|| self.lies(at));
        parents::touched(self.links(at), remembered)
    }

    /// Where the walk of grant `g`'s index has got.
    fn walk_of(&self, s: &Scenario, g: &server::Grant) -> Walk {
        if s.refused(World::holder_of(id_of(g.owner))) {
            walk(Walk::Fresh, Walked::GivenUp, false)
        } else if s.walks {
            self.indexes
                .get(&g.number.0)
                .copied()
                .unwrap_or(Walk::Fresh)
        } else {
            walk(
                walk(Walk::Fresh, Walked::Taken, false),
                Walked::Ended,
                false,
            )
        }
    }

    /// Whether a whole index of the grant `g` lists the file: it has a name
    /// under the folder, or it is one the grant's owner deleted and keeps.
    fn listed(&self, s: &Scenario, g: &server::Grant, at: At, keeper: Option<usize>) -> bool {
        match keeper {
            Some(h) => World::holder_of(id_of(g.owner)) == h,
            None => {
                let names = World::names(s, at).0;
                names.iter().any(|name| is_covered(&g.node, name))
            }
        }
    }

    /// Where the server asks an access to an open's file: at its folder, or,
    /// with no known folder, where the grants' indexes say. `giving`: the
    /// grant an ADOPT gives back, which goes past some that wait too.
    fn asked(&self, s: &Scenario, at: At, giving: Option<u64>, keeper: Option<usize>) -> Vec<Node> {
        let chain = self.chain_of(s, at, keeper);
        if !chain.is_empty() {
            return vec![chain];
        }
        let index: Vec<Indexed> = self
            .server
            .grants
            .iter()
            .map(|g| {
                let waits = self.put_off_grants.contains(&g.number.0);
                if giving.is_some_and(|mine| passes(GrantId(mine), g.number, waits)) {
                    return answer(true, false);
                }
                let whole = self.walk_of(s, g) == Walk::Complete;
                answer(whole, self.listed(s, g, at, keeper))
            })
            .collect();
        places(Vec::new(), &self.server.grants, &index)
    }

    /// An access to an open's file by `who`, as the server's table asks it.
    fn admitted(
        &mut self,
        s: &Scenario,
        who: u64,
        at: At,
        giving: Option<u64>,
        keeper: Option<usize>,
    ) -> bool {
        self.index_wanted |= self.chain_of(s, at, keeper).is_empty();
        let touched = self.asked(s, at, giving, keeper);
        touched.is_empty()
            || self.serve(server::Event::Access {
                who: oid(who),
                touched,
                moves: false,
                arrives: false,
                stale: false,
            }) == Reply::Admit
    }

    /// A reclaim is the owner's own request only once the server has heard
    /// this mount's HELLO since it started; before, it is a stranger's. One
    /// call of it is one step.
    fn give_again(&mut self, s: &Scenario, h: usize) {
        let Some(&item) = self.holders[h].half.first() else {
            return;
        };
        let owner = self.owner(h);
        let heard = self
            .server
            .logs
            .iter()
            .any(|l| l.owner == oid(owner) && l.heard);
        let who = if heard { owner } else { STRANGER + h as u64 };
        let at = match item {
            Item::Open => s.opened_by(h),
            Item::Lock | Item::Delegation => At::F,
            Item::Kept(_, at) => at,
        };
        // Whether the program has deleted it: it has no name then.
        let nameless = matches!(item, Item::Kept(..)) || self.deleted_open(h).any(|c| c.at == at);
        // The client looks the file up by a name it knows first, which makes
        // the server remember its folder. The reclaim is the next request.
        if item == Item::Open && !nameless && !self.holders[h].looked {
            let mut folder = at.node();
            folder.pop();
            let looked = self.serve(server::Event::Access {
                who: oid(who),
                touched: vec![folder],
                moves: false,
                arrives: false,
                stale: false,
            });
            if looked != Reply::Admit {
                self.reclaim_waited = true;
                return;
            }
            self.holders[h].looked = true;
            // A file with more names than one is not placed by any.
            if !parents::touched(self.links(at), Some(at.node())).is_empty() {
                self.shown.insert(self.file(at));
            }
            return;
        }
        let keeper = nameless.then_some(h);
        let others: BTreeSet<GrantId> = self
            .server
            .grants
            .iter()
            .filter(|g| World::holder_of(id_of(g.owner)) != h)
            .map(|g| g.number)
            .collect();
        let before = self.server.recalled.clone();
        if !self.admitted(s, who, at, None, keeper) {
            self.reclaim_waited = true;
            // Taken back for this, or already going and in the way of it.
            let asked = self.asked(s, at, None, keeper);
            // A refused one may recall on its way to NO_GRACE.
            self.waited_for_other |= !self.holders[h].refused
                && self.server.grants.iter().any(|g| {
                    others.contains(&g.number)
                        && (!before.contains(&g.number) || self.server.recalled.contains(&g.number))
                        && asked.iter().any(|n| n.is_empty() || is_covered(&g.node, n))
                });
            return;
        }
        match self.reclaim_admission(self.holders[h].refused) {
            Admission::Reclaim => {
                self.reclaimed_late |= self.ended.contains(&owner);
                self.holders[h].half.remove(0);
            }
            _ => self.lost_reclaim(h, item),
        }
        if self.holders[h].half.is_empty() {
            self.holders[h].connecting = false;
        }
    }

    /// NO_GRACE, and what the client does with it (`reopen::refused_at`).
    fn lost_reclaim(&mut self, h: usize, item: Item) {
        let locked = self.holders[h].locked && self.holders[h].half.contains(&Item::Lock);
        self.holders[h].half.remove(0);
        if let Item::Kept(id, _) = item {
            self.told_lost.insert(id);
            return;
        }
        let at_open = item == Item::Open;
        match refused_at(NO_GRACE, at_open, locked) {
            Refused::Reopen => {
                let side = &mut self.holders[h];
                side.reopen = side.open;
            }
            Refused::Lost => {
                // The program hears of it at its next call: the lock and the
                // open are gone for it.
                self.ran_out |= crate::RAN_OUT_LOST;
                let side = &mut self.holders[h];
                side.half.retain(|i| *i != Item::Lock);
                side.locked = false;
                side.stolen = false;
                side.open = false;
                side.under = None;
                self.opened[h] = false;
            }
        }
    }

    /// The open that was refused is made again, as a new one, by its handle.
    fn reopen(&mut self, s: &Scenario, h: usize) {
        let at = s.opened_by(h);
        if self.holders[h].no_session || !self.holders[h].half.is_empty() {
            return;
        }
        let keeper = self.deleted_open(h).any(|c| c.at == at).then_some(h);
        if self.admitted(s, self.owner(h), at, None, keeper) && self.new_state() != Admission::Wait
        {
            self.holders[h].reopen = false;
            self.holders[h].under = None;
            self.opened[h] = true;
        }
    }

    fn open_at_server(&mut self, s: &Scenario, h: usize) {
        // Without a session the server never sees the request.
        if self.holders[h].no_session || !self.holders[h].half.is_empty() {
            return;
        }
        if self.admitted(s, self.owner(h), s.opened_by(h), None, None)
            && self.new_state() != Admission::Wait
        {
            self.opened_here(s, h);
            self.holders[h].under = None;
            self.opened[h] = true;
        }
    }

    fn close(&mut self, h: usize) {
        self.holders[h].open = false;
        self.holders[h].reopen = false;
        if let Some(number) = self.holders[h].under.take() {
            self.closed = true;
            self.tell(h, holder::Event::Closed { number });
        }
    }

    /// List the next folder on the way down to a name of `at`, as one round of
    /// `Mount::vouch`; whether the walk has ended. One begun under another
    /// grant starts again: what it marked fresh claims nothing under this one.
    fn walked(&mut self, s: &Scenario, h: usize, at: At, grant: GrantId) -> bool {
        let mut wanted = links_to(at);
        if s.linked && at == At::F {
            wanted |= links_to(At::Link);
        }
        // Only a folder that is lent is listed.
        let lent: Vec<usize> = (0..LINKS.len())
            .filter(|&l| wanted & (1 << l) != 0)
            .filter(|&l| self.over(h, LINKS[l].0).is_some())
            .collect();
        let side = &self.holders[h];
        let begun = side.walk.filter(|(g, _)| may_claim(Some(*g), grant));
        let done = usize::from(begun.map_or(0, |(_, done)| done));
        if let Some(&l) = lent.get(done) {
            let bit = 1 << l;
            let listed = !(self.away && s.moves_away == Some(LINKS[l].1));
            if !listed && self.holders[h].mount > 1 {
                self.between |= MOUNTED_BETWEEN;
            }
            let side = &mut self.holders[h];
            // Listing anew drops a name it had, and with it the record's
            // folder (`Tree::refill`); one it never had stays in the record.
            let folder = 1;
            let had = side.named & bit != 0;
            let mut parent = u64::from(side.recorded & bit != 0 && (listed || !had));
            parent = vouched(parent, folder, listed);
            side.named = side.named & !bit | if listed { bit } else { 0 };
            side.recorded = side.recorded & !bit | if listed || parent == folder { bit } else { 0 };
            if done + 1 < lent.len() {
                side.walk = Some((grant, u8::try_from(done + 1).unwrap_or(u8::MAX)));
                return false;
            }
        }
        self.holders[h].walk = None;
        // What the walk listed, its records give as the server has it.
        let gone = |&l: &usize| self.away && s.moves_away == Some(LINKS[l].1);
        let recorded = self.holders[h].recorded;
        if lent.iter().any(|l| gone(l) && recorded & (1 << l) != 0) {
            self.broken = Some("a walk left a folder that does not have the file");
        }
        true
    }

    /// The grant `h` has over `at`, one not going back first.
    fn over(&self, h: usize, at: At) -> Option<GrantId> {
        let node = at.node();
        let grants = &self.holders[h].h.grants;
        let covering = || grants.iter().filter(|g| node.starts_with(&g.node));
        let live = covering().find(|g| g.recalled.is_none());
        live.or_else(|| covering().next()).map(|g| g.number)
    }

    /// Another client moves [`Scenario::moves_away`] out: the server admits it
    /// only once nothing is lent over where it was or where it goes.
    fn move_away(&mut self, s: &Scenario, holder: bool) {
        let Some(at) = s.moves_away else { return };
        let mut from = at.node();
        from.pop();
        let to = [0, 9]
            .into_iter()
            .map(glidenfs_kernels::ownership::NodeId)
            .collect();
        let who = if holder { self.owner(1) } else { PLAIN };
        let reply = self.serve(server::Event::Access {
            who: oid(who),
            touched: vec![from, to],
            moves: true,
            arrives: false,
            stale: false,
        });
        if reply == Reply::Admit {
            self.away = true;
            if self.holders.iter().any(|side| side.walk.is_some()) {
                self.between |= MOVED_BETWEEN;
            }
        }
    }

    /// Whether `at` is, or lies under, what has moved.
    fn moved_away(&self, s: &Scenario, at: At) -> bool {
        self.away
            && s.moves_away
                .is_some_and(|m| at.node().starts_with(&m.node()))
    }

    fn opened_here(&mut self, s: &Scenario, h: usize) {
        // A later mount has only what it looks up, and a program looks a file
        // up to open it: by a name that moved, only until it moves.
        let found = s
            .opens_of(h)
            .filter(|_| s.moves_away.is_some() && self.holders[h].mount > 1)
            .map_or(0, links_to);
        let gone = (0..LINKS.len())
            .filter(|&l| self.away && s.moves_away == Some(LINKS[l].1))
            .fold(0, |bits, l| bits | 1 << l);
        let side = &mut self.holders[h];
        side.named |= found & !gone;
        side.recorded |= found & !gone;
        (side.open, side.since, side.broke) = (true, side.h.losses, false);
    }

    /// A rename or link across the grant's edge goes through the server, after
    /// what the log holds now.
    fn border(&mut self, s: &Scenario, h: usize, at: At) {
        let (mut names, links) = World::told(s, at);
        names.extend(s.into(h).map(At::node));
        let call = Call {
            id: BORDER,
            names,
            links,
            opened: None,
            write_back: WriteBack::Apart,
            kind: Kind::Outside,
        };
        let (next, answer) = holder::call(self.holders[h].h.clone(), call, self.clock(h));
        let lost = next.lost;
        self.holders[h].h = next;
        self.holders[h].blocked = match answer {
            Answer::Server if lost => None,
            Answer::Local | Answer::Server => {
                self.broken = Some("a change across the grant's edge was not held");
                None
            }
            Answer::After { .. } => {
                let cross = Cross {
                    since: self.holders[h].history.len(),
                    raced: s.alone
                        && self.net.iter().any(|msg| match msg {
                            Msg::Ask { owner, .. } | Msg::Release { owner, .. } => {
                                World::holder_of(*owner) == h
                            }
                            Msg::Granted { h: to, .. } => *to == h,
                            _ => false,
                        }),
                };
                Some((at, Some(cross)))
            }
            Answer::Wait => Some((at, None)),
        };
    }

    /// Where a lock call of `h`'s program on `f` is answered, made through an
    /// open the server has, and the grant over `f`: `None` where there is no
    /// such open or `f` is not lent.
    fn through(&self, s: &Scenario, h: usize, lets_go: bool) -> Option<(Through, GrantId)> {
        let mut grants = self.holders[h].h.grants.iter();
        let grant = grants.find(|g| g.recalled.is_none() && is_covered(&g.node, &At::F.node()))?;
        let locked_there = self.lock == Some(h);
        s.served_open
            .then(|| (lock_through(true, locked_there, lets_go), grant.number))
    }

    /// An owned file is locked by its holder alone; any other at the server.
    fn lock(&mut self, s: &Scenario, h: usize) {
        if let Some((Through::GiveBack, number)) = self.through(s, h, false) {
            self.tell(h, holder::Event::Yield { number });
            return;
        }
        let id = u64::from(self.holders[h].taken) + 1;
        let (next, answer) = self.answer(s, h, At::F, Kind::Lock { id: LockId(id) });
        self.holders[h].h = next;
        match answer {
            Answer::Local => {
                self.holders[h].taken += 1;
                self.holders[h].locked = true;
            }
            // Taken at the server at once, or given up.
            Answer::After { upto, id } => {
                if holder::saved(&self.holders[h].h, upto) == Saved::Yes && self.server_lock(h) {
                    self.holders[h].taken += 1;
                    self.holders[h].locked = true;
                }
                self.tell(h, holder::Event::Crossed { id });
            }
            // The open is there: the lock alone is asked for.
            Answer::Server if s.served_open && self.server_lock(h) => {
                self.holders[h].taken += 1;
                self.holders[h].locked = true;
            }
            _ => {}
        }
    }

    /// OPEN, then the lock, over plain NFS.
    fn server_lock(&mut self, h: usize) -> bool {
        if self.holders[h].no_session || !self.holders[h].half.is_empty() {
            return false;
        }
        let access = server::Event::Access {
            who: oid(self.owner(h)),
            touched: vec![self.lies(At::F)],
            moves: false,
            arrives: false,
            stale: false,
        };
        let taken = self.serve(access) == Reply::Admit
            && self.new_state() != Admission::Wait
            && !self.plain_locked
            && self.lock.is_none();
        if taken {
            self.lock = Some(h);
        }
        taken
    }

    /// A further lock under the listed name, or a part of it let go: neither
    /// changes what is listed, and neither is answered while the server is
    /// being given it.
    fn relock(&mut self, s: &Scenario, h: usize, kind: Kind) {
        let listed = self.holders[h].h.locks.len();
        let (next, answer) = self.answer(s, h, At::F, kind);
        // A grant that is going back takes the locks taken under it, and every
        // lock of a file with several names.
        let back = next.grants.iter().any(|g| {
            let bound = |l: &holder::Lock| l.number == g.number || l.linked;
            g.recalled.is_some() && next.locks.iter().any(bound)
        });
        if next.locks.len() != listed {
            self.broken = Some("a change of a listed lock listed or unlisted one");
        }
        if answer == Answer::Local && back {
            self.broken = Some("a lock was changed while the server was being given it");
        }
        self.holders[h].h = next;
        // Nothing is made of an answer that is not Local; what it held is over.
        if let Answer::After { id, .. } = answer {
            self.tell(h, holder::Event::Crossed { id });
        }
    }

    fn unlock(&mut self, s: &Scenario, h: usize) {
        let id = LockId(u64::from(self.holders[h].taken));
        match self.through(s, h, true) {
            // Here, what is not listed is let go nowhere else.
            Some((Through::Here, _)) if !self.holders[h].h.locks.iter().any(|l| l.id == id) => {
                self.holders[h].stolen = false;
                self.holders[h].locked = false;
                if self.lock == Some(h) {
                    self.broken = Some("a lock let go was left at the server");
                }
                return;
            }
            Some((Through::AtServer, _)) => self.let_go_lent = true,
            Some((Through::GiveBack, number)) => {
                self.tell(h, holder::Event::Yield { number });
                return;
            }
            Some((Through::Here, _)) | None => {}
        }
        let call = Call {
            id: OTHER,
            names: Vec::new(),
            links: 1,
            opened: None,
            write_back: WriteBack::Apart,
            kind: Kind::Unlock { id, keeps: false },
        };
        let (next, answer) = holder::call(self.holders[h].h.clone(), call, self.clock(h));
        self.holders[h].h = next;
        if matches!(answer, Answer::Local | Answer::Server) {
            self.holders[h].stolen = false;
            self.holders[h].locked = false;
        }
        if answer == Answer::Server && self.lock == Some(h) {
            self.lock = None;
        }
    }

    /// A conflicting lock: a lease that lapsed loses its client and the lock
    /// with it (the courtesy kernel decides), a current one holds.
    fn revoke_lapsed(&mut self, h: usize) -> bool {
        let owner = self.owner(h);
        let deadline = if self.owns(owner) {
            self.lease.get(&owner).copied().unwrap_or(0)
        } else {
            0
        };
        if deadline > self.now {
            return false;
        }
        let lapsed = courtesy::step(
            Standing::Active,
            courtesy::Event::Lapse {
                at: deadline,
                room: true,
            },
            deadline,
        );
        let conflict = courtesy::step(lapsed.standing, courtesy::Event::Conflict, self.now);
        let revoke = conflict.action == courtesy::Action::Discard;
        if revoke {
            // As State does with the client: all it held goes, and with it
            // its session.
            self.holders[h].no_session = true;
            self.holders[h].half.clear();
            self.holders[h].connecting = false;
            self.lock = None;
            self.opened[h] = false;
            let gone: Vec<u8> = self.deleted_open(h).map(|c| c.id).collect();
            self.handed.retain(|id| !gone.contains(id));
        }
        revoke
    }

    /// A plain change or move takes effect.
    fn moved(&mut self, at: At) {
        self.changed(PLAIN, at);
        self.append(PLAIN, at);
    }

    /// The chain the server has for the plain client's file.
    fn chain(&self, s: &Scenario, at: At) -> Node {
        parents::touched(self.links(at), (!s.unplaced).then(|| self.lies(at)))
    }

    /// Another client's rename, run and ended; or the folder made there
    /// ([`Scenario::makes`]).
    fn swap(&mut self, s: &Scenario) {
        if s.makes {
            // A plain mkdir is admitted in a folder that nothing covers.
            self.swapped |=
                !self.server.grants.iter().any(|g| {
                    At::D.node().starts_with(&g.node) || g.node.starts_with(&At::E.node())
                });
            return;
        }
        let admitted = self.serve(server::Event::Access {
            who: oid(PLAIN),
            touched: vec![At::E.node(), At::D.node()],
            moves: true,
            arrives: false,
            stale: false,
        }) == Reply::Admit;
        if admitted {
            self.swapped = true;
            self.names_ended += 1;
        }
    }

    /// Where `link` is: in `X`, or in `X` moved into `D`.
    fn link_chain(carried: bool) -> Node {
        let mut chain = At::Link.node();
        if carried {
            let below = chain.split_off(1);
            chain = At::D.node();
            chain.extend(below);
        }
        chain
    }

    /// Another client moves `X` into `D`: the server admits it only over
    /// nothing lent, where it was or where it goes.
    fn carry(&mut self) {
        let admitted = [(At::X, true), (At::D, false)].map(|(at, moves)| {
            self.serve(server::Event::Access {
                who: oid(PLAIN),
                touched: vec![at.node()],
                moves,
                arrives: false,
                stale: false,
            }) == Reply::Admit
        });
        if admitted == [true, true] {
            self.carried = true;
            self.names_ended += 1;
        }
    }

    /// What a name shows now.
    fn shown(&self, at: At) -> At {
        if self.swapped && at == At::F {
            At::E
        } else {
            at
        }
    }

    /// The plain client makes one request at a time.
    fn plain(&mut self, s: &Scenario, indexes: u8) {
        let Some(wanted) = self.waiting else {
            return;
        };
        if self.moving.is_some() && self.claim.is_none() {
            return;
        }
        let (at, moves) = match wanted {
            Use::Read(at) | Use::Write(at) | Use::Delegate(at) | Use::Hold(at) => (at, false),
            Use::Move(at) => (at, true),
            Use::Lock => (At::F, false),
        };
        // Claimed: the name is looked at again before the move runs.
        if let Some(Claim::Made(read)) = self.claim {
            let folder = |shows_e: bool| shows_e.then(|| At::E.node().last().map(|n| n.0));
            if parents::claim_stands(folder(read).flatten(), folder(self.swapped).flatten()) {
                self.claim = None;
                self.waiting = None;
            } else {
                self.claim = Some(Claim::Again);
            }
            return;
        }
        // Its name, or its file's folder, is read in one step and asked about
        // in the next.
        let (mut read, mut under_d) = (false, false);
        let (at, stale) = match ((s.raced && moves) || s.carried, self.placed) {
            (false, _) => (at, false),
            (true, None) => {
                let shown = if s.carried {
                    self.carried
                } else {
                    self.swapped
                };
                self.placed = Some((shown, self.names_ended));
                return;
            }
            (true, Some((shown, seen))) => {
                self.placed = None;
                let (folders, read_at) = if s.carried {
                    under_d = shown;
                    (u64::from(self.carried), u64::from(shown))
                } else {
                    read = shown;
                    (0, 0)
                };
                let at = if read { At::E } else { at };
                let ended = seen != self.names_ended;
                (at, parents::read_again(moves, ended, folders, read_at))
            }
        };
        // The server is only taken to know the name the request came by, if
        // it knows its folder at all.
        let mut touched = vec![if s.carried {
            Self::link_chain(under_d)
        } else {
            self.chain(s, at)
        }];
        self.index_wanted |= touched[0].is_empty();
        // A folder is always placed; a file not known is asked where the
        // indexes say, by the kernel the server calls.
        if touched[0].is_empty() && s.indexed && !at.folder() {
            // Each grant's index answers whatever the server's can, by the
            // kernel it calls: not yet complete, or complete and listing
            // what is under the folder and maybe the file that is not. One
            // base 3 digit of `indexes` a grant.
            let mut left = indexes;
            let index: Vec<Indexed> = self
                .server
                .grants
                .iter()
                .map(|g| {
                    let choice = left % 3;
                    left /= 3;
                    let listed = choice == 2 || self.listed(s, g, at, None);
                    answer(choice != 0, listed)
                })
                .collect();
            touched = places(Vec::new(), &self.server.grants, &index);
        }
        let recalled = self.server.recalled.len();
        let reply = self.serve(server::Event::Access {
            who: oid(PLAIN),
            touched,
            moves,
            arrives: false,
            stale,
        });
        self.again |= reply == Reply::Again;
        if s.aside.is_some() && self.server.recalled.len() > recalled {
            self.recalls = (self.recalls + 1).min(2);
        }
        if reply != Reply::Admit {
            // Told to read again, a claim stays; told to wait, it goes with
            // the request.
            if reply != Reply::Again {
                self.moving = None;
                self.claim = None;
            }
            return;
        }
        let node = at.node();
        for (h, side) in self.holders.iter().enumerate() {
            let hidden = side.history.iter().any(|c| {
                c.by == h as u64
                    && World::names(s, c.at).0.iter().any(|n| n.starts_with(&node))
                    && !self.disk.contains(c)
                    && !self.cut.contains(&c.id)
            });
            if hidden && !side.h.lost && !self.failed.contains(&self.owner(h)) {
                self.broken = Some("a client was shown less than a holder had done");
            }
        }
        let now = Self::link_chain(self.carried);
        if s.carried && self.server.grants.iter().any(|g| now.starts_with(&g.node)) {
            self.broken = Some("a plain request ran under a lent folder");
        }
        // What was asked about is what is claimed, to be looked at again.
        if moves && s.raced {
            self.moving = Some(at);
            self.claim = Some(Claim::Made(read));
            return;
        }
        // Admitted by the ownership server, then asked of State, which gives
        // no new state while it waits for reclaims.
        if matches!(wanted, Use::Lock | Use::Hold(_) | Use::Delegate(_))
            && self.new_state() == Admission::Wait
        {
            return;
        }
        match wanted {
            Use::Hold(at) => self.plain_open = Some(at),
            Use::Move(at) if s.long_moves => self.moving = Some(at),
            Use::Write(at) | Use::Move(at) => self.moved(at),
            Use::Delegate(at) => self.delegated = Some(at),
            Use::Read(_) => {}
            Use::Lock => {
                if self.lock.is_some_and(|h| !self.revoke_lapsed(h)) {
                    return;
                }
                self.plain_locked = true;
                for side in &mut self.holders {
                    side.stolen |= side.locked && !side.no_session;
                }
            }
        }
        self.waiting = None;
    }

    fn pump(&mut self, h: usize, due: Due) {
        let owner = self.owner(h);
        match due {
            // Split into one position each: the sender does not wait.
            Due::Entries { from, .. } => {
                let seq = from.0;
                let side = &self.holders[h];
                let index = usize::try_from(seq - 1 - side.skipped).unwrap_or(usize::MAX);
                let entry = usize::try_from(seq - 1 - side.h.base.0).unwrap_or(usize::MAX);
                let number = side.h.entries.get(entry).map_or(0, |e| e.number.0);
                let boot = side.h.boot.0;
                if let Some(c) = side.history.get(index) {
                    let (_, what) = redo::step(side.replay, class_of(c.keep), Position(seq));
                    // Every change past the oldest unsaved one names what
                    // that one made.
                    let create = side.h.base.0 + 1;
                    let by_id = if self.window > 0 && seq > create {
                        let read = side.read >= create;
                        let made = Some(Position(create));
                        match window::naming_within(
                            self.window,
                            made,
                            side.h.base,
                            read,
                            Position(seq),
                        ) {
                            Naming::Wait => return,
                            Naming::Id => Some(create),
                            Naming::Handle => None,
                        }
                    } else {
                        None
                    };
                    let msg = Msg::Change {
                        owner,
                        boot,
                        number,
                        seq,
                        id: c.id,
                        at: c.at,
                        keep: c.keep,
                        redo: what,
                        by_id,
                    };
                    self.net.insert(msg);
                } else {
                    self.broken = Some("the log names a change that was never made");
                }
            }
            Due::Sync { upto, .. } => {
                self.net.insert(Msg::Sync {
                    owner,
                    upto: upto.0,
                });
            }
            Due::Drain { number } => {
                // The guest kernel answers every write back: until then
                // nothing is said, and it gets to [`Action::Back`].
                if !self.mapped_under(h, number) && self.sync_answered(h, number) {
                    self.tell(h, holder::Event::Drained { number });
                }
            }
            Due::GiveBack { number } => {
                let left = self.mapped_under(h, number);
                if let Tell::Release { number } = self.tell(h, holder::Event::GiveBack { number }) {
                    if left {
                        self.broken = Some("a write back was left behind its grant");
                    }
                    self.net.insert(Msg::Release {
                        owner,
                        number: number.0,
                    });
                }
            }
            Due::Adopt { number } => {
                let locks = &self.holders[h].h.locks;
                let lock = locks.iter().any(|l| l.number == number || l.linked);
                // The page holds the opens the server does not have.
                let open = self.holders[h].open && self.holders[h].under == Some(number);
                let kept: BTreeSet<u8> = self.deleted_open(h).map(|c| c.id).collect();
                if rules::nothing_to_adopt(usize::from(open) + kept.len(), usize::from(lock)) {
                    self.tell(h, holder::Event::Adopted { number });
                } else {
                    self.net.insert(Msg::Adopt {
                        owner,
                        number: number.0,
                        lock,
                        open,
                        kept,
                    });
                }
            }
            Due::Renew => {
                let (sent, generation) = (self.clock(h).now.0, self.holders[h].generation);
                let grants = self.holders[h].h.grants.iter().map(|g| g.number.0);
                let grants = grants.collect();
                self.net.insert(Msg::Renew {
                    owner,
                    sent,
                    generation,
                    grants,
                });
            }
            Due::Hello { boot, .. } => {
                self.net.insert(Msg::Hello {
                    owner,
                    boot: boot.0,
                    end: holder::log_end(&self.holders[h].h).0,
                });
            }
        }
    }

    fn deliver(&mut self, s: &Scenario, msg: Msg) {
        // Its session is gone: the ownership server never sees the request.
        if let Some(owner) = msg.sender()
            && self.holders[World::holder_of(owner)].no_session
        {
            return;
        }
        // As the server's look at who calls, before anything else: all but
        // HELLO is refused from a client it has not been told of.
        if let Some(owner) = msg.sender()
            && !matches!(msg, Msg::Hello { .. })
        {
            let h = World::holder_of(owner);
            if self.holders[h].anew {
                if matches!(msg, Msg::Release { .. }) {
                    self.net.insert(msg);
                }
                self.reply(owner, Msg::Unheard { h });
                return;
            }
        }
        if let Msg::Position { h, upto } = msg {
            self.holders[h].read = self.holders[h].read.max(upto);
        }
        match msg {
            Msg::Ask {
                owner,
                boot,
                at,
                sent,
                generation,
            } => {
                self.heard(owner);
                self.grant(s, owner, boot, at, sent, generation);
            }
            Msg::Change {
                owner,
                boot,
                number,
                seq,
                id,
                at,
                keep,
                redo: what,
                by_id,
            } => {
                self.heard(owner);
                let by = World::holder_of(owner) as u64;
                let epoch = u8::try_from(owner / 16).unwrap_or(u8::MAX);
                let change = Change {
                    by,
                    epoch,
                    id,
                    at,
                    keep,
                };
                self.change(s, owner, boot, number, seq, (change, what, by_id));
            }
            Msg::Sync { owner, upto } => {
                self.heard(owner);
                // Somebody waits for what is being flushed again.
                self.deaf_flushes.retain(|f| f.0 != owner);
                let reply = self.serve(server::Event::Sync {
                    owner: oid(owner),
                    upto: Position(upto),
                });
                if matches!(reply, Reply::Unknown { .. }) {
                    let h = World::holder_of(owner);
                    self.reply(owner, Msg::Gone { h });
                } else {
                    self.refuse(owner, reply);
                }
            }
            Msg::Release { owner, number } => {
                self.released(s, owner, number);
                self.serve(server::Event::Release {
                    owner: oid(owner),
                    number: GrantId(number),
                });
            }
            Msg::Renew {
                owner,
                sent,
                generation,
                grants,
            } => self.renew(owner, sent, generation, &grants),
            Msg::Adopt {
                owner,
                number,
                lock,
                open,
                kept,
            } => {
                self.heard(owner);
                self.adopt(s, owner, number, lock, open, &kept);
            }
            Msg::Hello { owner, boot, end } => {
                self.holders[World::holder_of(owner)].anew = false;
                self.heard(owner);
                self.hello(owner, boot, end);
            }
            other => self.receive(s, other),
        }
    }

    /// H4: what a program holds open under a grant is at the server before
    /// the grant goes back.
    fn released(&mut self, s: &Scenario, owner: u64, number: u64) {
        let h = World::holder_of(owner);
        let node = s.opened_by(h).node();
        let under =
            self.server.grants.iter().any(|g| {
                g.owner == oid(owner) && g.number.0 == number && node.starts_with(&g.node)
            });
        let had = !self.holders[h].reopen;
        if under && had && self.holders[h].open && !self.opened[h] && self.owner(h) == owner {
            self.broken = Some("a grant went back with an open file the server does not have");
        }
    }

    /// State renews the owner's lease, and each grant said is answered for.
    fn renew(&mut self, owner: u64, sent: u64, generation: u64, grants: &[u64]) {
        let h = World::holder_of(owner);
        self.heard(owner);
        let (mut recalled, mut stale) = (Vec::new(), Vec::new());
        for &number in grants {
            let event = server::Event::Renew {
                owner: oid(owner),
                number: GrantId(number),
            };
            match self.serve(event) {
                Reply::Renewed { .. } => {
                    if self.server.recalled.contains(&GrantId(number)) {
                        recalled.push(number);
                    }
                }
                _ => stale.push(number),
            }
        }
        if !stale.is_empty() {
            self.together |= RENEW_GONE;
        }
        self.reply(
            owner,
            Msg::Renewed {
                h,
                sent,
                generation,
                recalled,
                stale,
            },
        );
    }

    /// The server takes the opens and locks under a grant. An open of a file
    /// it cannot place waits while another owner's grant may hold it: no
    /// answer, and the holder sends the page again.
    fn adopt(
        &mut self,
        s: &Scenario,
        owner: u64,
        number: u64,
        lock: bool,
        open: bool,
        kept: &BTreeSet<u8>,
    ) {
        let h = World::holder_of(owner);
        match self.serve(server::Event::Adopt {
            owner: oid(owner),
            number: GrantId(number),
        }) {
            Reply::Adopted { .. } => {
                let at = s.opened_by(h);
                let keeper = self.deleted_open(h).any(|c| c.at == at).then_some(h);
                // Only a file under no folder is asked about: one kept for
                // this owner is the grant's to give, and so is one placed
                // under it.
                let chain = self.chain_of(s, at, keeper);
                let covered = self
                    .server
                    .grants
                    .iter()
                    .any(|g| g.number.0 == number && is_covered(&g.node, &chain));
                let answer = adopts(keeper.is_some(), covered, !chain.is_empty(), self.grace);
                if open && answer == Adopts::Elsewhere {
                    self.broken = Some("a page was refused: its file lies elsewhere");
                }
                if open && answer == Adopts::Ask && !self.admitted(s, owner, at, Some(number), None)
                {
                    self.adopt_waited = true;
                    self.put_off_grants.insert(number);
                    self.reply(owner, Msg::PutOff { h, number });
                    return;
                }
                // Each open and lock of the page is new state.
                if (open || lock || !kept.is_empty()) && self.held_admission() == Admission::Wait {
                    self.reply(owner, Msg::PutOff { h, number });
                    return;
                }
                self.adopted_in_grace |= self.grace && (open || lock || !kept.is_empty());
                self.adopted_beside |= open && self.unplaced(s) && self.server.grants.len() >= 2;
                let new_lock = lock && self.owner(h) == owner && self.lock != Some(h);
                let new_open = open && self.owner(h) == owner && !self.opened[h];
                // A file closed since the page was sent is not there to open.
                let dropped: Vec<u8> = self
                    .disk
                    .iter()
                    .filter_map(|c| match c.keep {
                        Keep::Drop(id) => Some(id),
                        _ => None,
                    })
                    .collect();
                if kept.iter().any(|id| self.forgotten.contains(id)) {
                    self.broken = Some("an adopt was answered for a file the server forgot");
                }
                let mut new_kept = false;
                if self.owner(h) == owner {
                    for &id in kept.iter().filter(|id| !dropped.contains(id)) {
                        new_kept |= self.handed.insert(id);
                    }
                }
                if new_lock || new_open || new_kept {
                    self.serve(server::Event::HandedOver { owner: oid(owner) });
                }
                if lock && self.owner(h) == owner {
                    let other = self.lock.is_some_and(|by| by != h);
                    if other || self.plain_locked {
                        self.broken = Some("an adopted lock met a conflicting one");
                    }
                    self.lock = Some(h);
                }
                if open && self.owner(h) == owner {
                    self.opened[h] = true;
                }
                self.reply(owner, Msg::Adopted { h, number });
            }
            reply => {
                self.late |= matches!(reply, Reply::Stale { .. })
                    && !kept.is_empty()
                    && kept.iter().all(|id| self.forgotten.contains(id));
                self.refuse(owner, reply);
            }
        }
    }

    fn hello(&mut self, owner: u64, boot: u64, end: u64) {
        // A HELLO closes its owner's older connections: nothing still on one
        // is taken after it. A call is taken where it has its log, and the
        // server asks about its connection again there (`current_log`).
        self.net.retain(|m| {
            !matches!(m, Msg::Ask { owner: o, boot: b, .. }
                | Msg::Change { owner: o, boot: b, .. }
                | Msg::Hello { owner: o, boot: b, .. } if *o == owner && *b < boot)
        });
        // It says again what it is ready to give back.
        let theirs = self.server.grants.iter().filter(|g| g.owner == oid(owner));
        for g in theirs {
            self.put_off_grants.remove(&g.number.0);
        }
        let h = World::holder_of(owner);
        match self.serve(server::Event::Hello {
            owner: oid(owner),
            principal: Principal(h as u64),
            boot: Boot(boot),
        }) {
            Reply::Greeted {
                boot,
                upto,
                restarted,
            } => {
                if restarted && self.answered[h].is_none() {
                    self.marks[h] = Mark {
                        count: 0,
                        ..redo::cut(self.marks[h], Position(end))
                    };
                    self.answered[h] = Some(self.marks[h].position.0);
                }
                let mark = self.answered[h].filter(|_| restarted);
                let instance = self.instance;
                let held = self
                    .server
                    .grants
                    .iter()
                    .filter(|g| g.owner == oid(owner))
                    .map(|g| g.number.0)
                    .collect();
                self.reply(
                    owner,
                    Msg::Greeted {
                        h,
                        boot: boot.0,
                        upto: upto.0,
                        held,
                        instance,
                        mark,
                    },
                );
            }
            Reply::Unknown { .. } => self.reply(owner, Msg::Unknown { h }),
            Reply::NotYours => self.broken = Some("an owner was refused its own id"),
            reply => self.refuse(owner, reply),
        }
    }

    fn change(
        &mut self,
        s: &Scenario,
        owner: u64,
        boot: u64,
        number: u64,
        seq: u64,
        sent: (Change, Redo, Option<u64>),
    ) {
        let (change, what, by_id) = sent;
        let h = World::holder_of(owner);
        let live = self
            .server
            .grants
            .iter()
            .any(|g| g.owner == oid(owner) && g.number.0 == number);
        let event = server::Event::Change {
            owner: oid(owner),
            boot: Boot(boot),
            number: GrantId(number),
            seq: Position(seq),
            took: taken_by(change.keep),
        };
        match self.serve(event) {
            Reply::Apply { .. } => {
                // Where the server says the change may run, as `placed` does.
                let remembered = (self.instance == 0).then_some(false);
                if self.moved_away(s, change.at)
                    && reach(self.links(change.at), remembered, false) == Reach::Refuse
                {
                    self.broken = Some("a change claimed by a name its file has lost");
                }
                if !live {
                    self.broken = Some("a change under an old number was applied");
                }
                self.running.push((owner, number, change, what, by_id));
            }
            // No holder here spends more than it was told it has.
            Reply::NoRoom { .. } => self.broken = Some("a holder's change was refused for room"),
            Reply::Position { upto } => self.reply(owner, Msg::Position { h, upto: upto.0 }),
            reply => self.refuse(owner, reply),
        }
    }

    fn refuse(&mut self, owner: u64, reply: Reply) {
        let h = World::holder_of(owner);
        match reply {
            Reply::Stale { number } => self.reply(
                owner,
                Msg::Stale {
                    h,
                    number: number.0,
                },
            ),
            Reply::Failed { .. } => self.reply(owner, Msg::Failed { h }),
            _ => {}
        }
    }

    /// The chain of what a running move is at or below is about to change:
    /// nothing on it is lent.
    fn not_under_a_move(&mut self, at: At, reply: &Reply) {
        let (Some(moving), Reply::Granted { depth, .. }) = (self.moving, reply) else {
            return;
        };
        let lent = at.node().into_iter().take(*depth);
        if moving.node().into_iter().zip(lent).all(|(a, b)| a == b) {
            self.broken = Some("a folder was lent under a running move");
        }
    }

    fn grant(&mut self, s: &Scenario, owner: u64, boot: u64, at: At, sent: u64, generation: u64) {
        let h = World::holder_of(owner);
        // What State has: nothing it has yet to be given back.
        let has = |item| !self.plain_owed.contains(&item);
        let mut held: Vec<Node> = Vec::new();
        for (at, item) in [
            (self.delegated, Item::Delegation),
            (self.plain_open, Item::Open),
        ] {
            if let Some(at) = at.filter(|_| has(item)) {
                held.push(self.chain(s, at));
            }
        }
        let mut busy = Vec::new();
        // A running move is listed as a use and as a move, as the server does.
        let moving: Vec<Node> = self
            .moving
            .map(|at| self.chain(s, at))
            .into_iter()
            .collect();
        // Placed as the server places what runs: a folder is known to have
        // moved only once the move has changed the name; a move of a file
        // changes its own file's.
        let placed = |node: Node, own: bool| {
            let since = Since {
                folders: u64::from(self.renamed),
                object: u64::from(own),
            };
            running_at(node, 0, 1, since, own)
        };
        busy.extend(moving.iter().map(|node| placed(node.clone(), true)));
        // And the folder whose name it takes.
        let taking = moving
            .iter()
            .filter(|_| s.raced)
            .map(|node| placed(node[..node.len().saturating_sub(1)].to_vec(), false))
            .collect();
        // A lock at the server, another's, is a use of the file.
        let others_lock = self
            .lock
            .is_some_and(|by| by != h && !self.holders[by].half.contains(&Item::Lock));
        if self.plain_locked && has(Item::Lock) || others_lock {
            held.push(self.chain(s, At::F));
        }
        for other in (0..s.holders()).filter(|&other| other != h) {
            // What another client has open is in use.
            if self.opened[other] && !self.holders[other].half.contains(&Item::Open) {
                let at = s.opened_by(other);
                let keeper = self
                    .deleted_open(other)
                    .any(|c| c.at == at)
                    .then_some(other);
                held.push(self.chain_of(s, at, keeper));
            }
            // A deleted file it has open is in use too, and lies nowhere.
            if self
                .deleted_open(other)
                .any(|c| self.handed.contains(&c.id))
            {
                held.push(Node::new());
            }
        }
        // Placed as the server places the folder a handle names. One not yet
        // made has no name either.
        let gone = self.vanished && s.vanishes == Some(at);
        self.asked_vanished |= gone;
        let gone = gone || s.makes && !self.swapped && at == At::E;
        let chain = parents::folder(u64::from(!gone), at.node());
        let event = server::Event::Grant {
            grace: self.grace,
            owner: oid(owner),
            principal: Principal(h as u64),
            boot: Boot(boot),
            chain,
            busy,
            held,
            moving,
            taking,
            // Stands for an owner the server ended: it is lent nothing more.
            revoked: self.ended.contains(&owner),
            stale: false,
            free: Disk {
                blocks: s.room * SHARE.blocks,
                inodes: s.room * SHARE.inodes,
            },
        };
        if let server::Event::Grant {
            busy, held, moving, ..
        } = &event
        {
            let running: Vec<_> = (moving.iter().cloned().map(|node| (node, true))).collect();
            let said =
                rules::grant_lists(busy, held, moving, self.grace, &running, held, self.grace);
            self.broken = self.broken.or(said);
        }
        // An export that lends nothing answers before the table is asked.
        if !self.lends {
            return;
        }
        let held = self.owns(owner);
        let reply = self.serve(event);
        self.not_under_a_move(at, &reply);
        let owed = !self.plain_owed.is_empty() || self.holders.iter().any(|o| !o.half.is_empty());
        if self.grace && owed && matches!(reply, Reply::Granted { .. }) {
            self.broken = Some("a folder was lent while a reclaim was still owed");
        }
        if gone && matches!(reply, Reply::Granted { .. }) {
            self.broken = Some("a folder with no name was lent");
        }
        if h == 0 && s.aside == Some(at) && !held && !matches!(reply, Reply::Granted { .. }) {
            self.broken = Some("the folder beside was not lent at once");
        }
        if let Reply::Granted {
            number,
            depth,
            upto,
            room,
        } = reply
        {
            // What the holder must hear with the grant cannot be read: the
            // grant is undone and it hears nothing.
            if self.untell {
                self.untold = true;
                self.serve(server::Event::Release {
                    owner: oid(owner),
                    number,
                });
                return;
            }
            self.table_rooms.push(Promise { number, left: room });
            if self.issued.insert(number.0, h as u64).is_some() {
                self.broken = Some("a grant number was given twice");
            }
            self.reply(
                owner,
                Msg::Granted {
                    h,
                    number: number.0,
                    upto: upto.0,
                    at,
                    depth,
                    sent,
                    generation,
                    room: s.opens_room,
                    disk: (room.blocks, room.inodes),
                    keeps: keeps_left(s.keeps_most, self.kept_by(owner)),
                },
            );
        }
    }

    /// A message to a holder; a paused one receives nothing.
    fn receive(&mut self, s: &Scenario, msg: Msg) {
        let Some(h) = msg.for_holder() else { return };
        let event = match msg {
            Msg::Granted {
                number,
                upto,
                at,
                depth,
                sent,
                generation,
                room,
                disk,
                keeps,
                ..
            } => holder::Event::Granted {
                // Of the rest, more than any scenario uses.
                ids: u32::MAX,
                times: holder::Times {
                    oldest: i64::MIN,
                    newest: i64::MAX,
                },
                keeps,
                room: holder::Room {
                    opens: room,
                    locks: 100,
                    blocks: disk.0.min(s.blocks_room),
                    inodes: disk.1,
                },
                number: GrantId(number),
                node: server::prefix(&at.node(), depth),
                upto: Position(upto),
                sent: Millis(sent),
                generation,
            },
            Msg::Position { upto, .. } => holder::Event::Position {
                upto: Position(upto),
            },
            Msg::Synced {
                upto,
                applied,
                kept,
                ..
            } => {
                let kept = kept
                    .into_iter()
                    .map(|(number, blocks, inodes)| (GrantId(number), Disk { blocks, inodes }));
                let kept: Vec<_> = kept.collect();
                let events = holder::synced_events(&kept, Position(applied), Position(upto));
                self.hear_synced(s, h, events);
                return;
            }
            Msg::Renewed {
                sent,
                generation,
                recalled,
                stale,
                ..
            } => {
                let ids = |of: Vec<u64>| -> Vec<GrantId> { of.into_iter().map(GrantId).collect() };
                let events = holder::renewal(&ids(recalled), &ids(stale), Millis(sent), generation);
                self.hear_all(s, h, events);
                return;
            }
            Msg::PutOff { number, .. } => {
                self.holders[h].adopt_refused = Some(number);
                return;
            }
            Msg::Unheard { .. } => {
                // STALE_CLIENT.
                if holder::hello_again(0, 0, Some(10022)) {
                    self.say_hello_again(h);
                }
                return;
            }
            Msg::Stale { number, .. } => holder::Event::Stale {
                number: GrantId(number),
            },
            Msg::Failed { .. } => holder::Event::Failed,
            // After a server restart the holder repeats from the mark.
            Msg::Greeted {
                boot,
                upto,
                held,
                instance,
                mark,
                ..
            } => {
                // A connection says one HELLO and takes one answer to it.
                let side = &self.holders[h];
                if boot == side.h.boot.0 && (side.greet || side.h.rejoining) {
                    self.repeat(h, instance, mark);
                    self.welcome(s, h, held, upto);
                }
                return;
            }
            // A late Unknown, after this connection's HELLO was answered.
            Msg::Unknown { .. } if !self.holders[h].greet && !self.holders[h].h.rejoining => {
                return;
            }
            Msg::Unknown { .. } => {
                self.holders[h].greet = false;
                holder::Event::Unknown
            }
            Msg::Gone { .. } => holder::Event::Unknown,
            Msg::Adopted { number, .. } => holder::Event::Adopted {
                number: GrantId(number),
            },
            Msg::Recall { number, .. } => holder::Event::Recalled {
                number: GrantId(number),
            },
            _ => return,
        };
        self.hear(h, event);
    }

    /// What the holder does with a restarted server's answer before it sends:
    /// forgets the handles of creates that may be undone, asks for them again
    /// (FIND, one step: found is what is on disk), and computes its repeat
    /// from its own log.
    fn repeat(&mut self, h: usize, instance: u8, mark: Option<u64>) {
        let side = &mut self.holders[h];
        let changed = instance != side.instance;
        side.instance = instance;
        if window::forgets_handle(Position(side.read), side.h.base, changed) {
            side.read = side.h.base.0;
        }
        side.replay = Replay::Over;
        let Some(mark) = mark else { return };
        let side = &self.holders[h];
        let skipped = side.skipped;
        let mut read = side.read.max(skipped);
        while let Some(c) = side
            .history
            .get(usize::try_from(read - skipped).unwrap_or(usize::MAX))
            && self.disk.contains(c)
        {
            read += 1;
        }
        let past = (skipped + 1..)
            .zip(&side.history)
            .filter(|(at, _)| *at > mark);
        let (places, touches): (Vec<Position>, Vec<_>) = past
            .filter_map(|(at, c)| touch_of(c).map(|touch| (Position(at), touch)))
            .unzip();
        let replay = redo::repeat(Position(mark), &places, &touches);
        let side = &mut self.holders[h];
        (side.replay, side.read) = (replay, read);
        let owner = oid(self.owner(h));
        self.serve(server::Event::Found { owner });
    }

    /// The answer to HELLO, as the link takes it.
    fn welcome(&mut self, s: &Scenario, h: usize, held: Vec<u64>, upto: u64) {
        self.holders[h].greet = false;
        let held = held.into_iter().map(GrantId).collect();
        let events = holder::welcome(&self.holders[h].h, &held, Position(upto));
        if matches!(events.first(), Some(holder::Event::Woke { copy: true })) {
            if self.ran_past.is_empty() {
                self.broken = Some("an honest holder was taken for a copy");
            }
            self.outran = true;
        }
        if events
            .iter()
            .any(|e| matches!(e, holder::Event::Recalled { .. }))
        {
            self.together |= WELCOME_RECALLED;
        }
        if self.left.crashes < s.crashes {
            if self.left.drops < s.drops {
                self.together |= WELCOME_DROP;
            }
            if self.left.dups < s.dups {
                self.together |= WELCOME_DUP;
            }
        }
        self.hear_all(s, h, events);
    }

    /// Several events of one answer: programs are answered between them.
    fn hear_all(&mut self, s: &Scenario, h: usize, events: Vec<holder::Event>) {
        let last = events.len();
        for (i, event) in events.into_iter().enumerate() {
            self.hear(h, event);
            if i + 1 < last && !exclusive(&Owned(*s), self) {
                self.broken = Some("answered alone between the events of one answer");
            }
        }
    }

    /// The events of SYNC's answer. A program that writes between two of them
    /// does not give the folder back unless it still would after them all.
    fn hear_synced(&mut self, s: &Scenario, h: usize, events: Vec<holder::Event>) {
        let write = Kind::Change {
            bytes: 1,
            takes: Takes::Write { offset: 0, len: 1 },
            keeps: false,
        };
        // A call short of room marks the grant as going back and waits: the
        // answer alone does not tell that from waiting for the server.
        let gives_back = |w: &World, at: At| {
            let (next, _) = w.answer(s, h, at, write);
            next.grants
                .iter()
                .zip(&w.holders[h].h.grants)
                .any(|(next, now)| next.recalled.is_some() && now.recalled.is_none())
        };
        let last = events.len();
        let mut given_up = Vec::new();
        for (i, event) in events.into_iter().enumerate() {
            self.hear(h, event);
            if i + 1 == last {
                break;
            }
            if !exclusive(&Owned(*s), self) {
                self.broken = Some("answered alone between the events of one answer");
            }
            let files = s.files(h).iter().copied();
            given_up.extend(files.filter(|&at| gives_back(self, at)));
        }
        if given_up
            .into_iter()
            .any(|at| self.answer(s, h, at, write).1 == Answer::Local)
        {
            self.broken = Some("a folder was given back between the events of a sync");
        }
    }

    /// Give holder `h` what it was told, and do what follows.
    fn hear(&mut self, h: usize, event: holder::Event) {
        let base = self.holders[h].h.base.0;
        let granted = matches!(event, holder::Event::Granted { .. });
        let rejoining = self.holders[h].h.rejoining;
        if let Tell::Release { number } = self.tell(h, event) {
            self.net.insert(Msg::Release {
                owner: self.owner(h),
                number: number.0,
            });
        }
        if granted {
            self.holders[h].skipped += self.holders[h].h.base.0 - base;
        }
        // Also where the server had nothing: what the disk did not keep leaves the
        // history before its positions are logged again.
        if rejoining && !self.holders[h].h.rejoining {
            let upto = self.holders[h].h.base.0;
            self.rejoined(h, upto);
        }
    }
}

impl Msg {
    /// An answer to something a holder sent: not a grant or a recall, whose
    /// lateness is what the scenarios are about.
    pub fn is_reply(&self) -> bool {
        matches!(
            self,
            Msg::Position { .. }
                | Msg::Synced { .. }
                | Msg::Renewed { .. }
                | Msg::Unheard { .. }
                | Msg::Stale { .. }
                | Msg::Failed { .. }
                | Msg::Greeted { .. }
                | Msg::Unknown { .. }
                | Msg::Gone { .. }
                | Msg::Adopted { .. }
                | Msg::PutOff { .. }
        )
    }

    /// The owner a request to the server is from.
    pub fn sender(&self) -> Option<u64> {
        match self {
            Msg::Ask { owner, .. }
            | Msg::Change { owner, .. }
            | Msg::Sync { owner, .. }
            | Msg::Release { owner, .. }
            | Msg::Renew { owner, .. }
            | Msg::Adopt { owner, .. }
            | Msg::Hello { owner, .. } => Some(*owner),
            _ => None,
        }
    }

    /// The holder this message is for, if it is for one.
    pub fn for_holder(&self) -> Option<usize> {
        match *self {
            Msg::Granted { h, .. }
            | Msg::Position { h, .. }
            | Msg::Synced { h, .. }
            | Msg::Renewed { h, .. }
            | Msg::Unheard { h }
            | Msg::Stale { h, .. }
            | Msg::Failed { h }
            | Msg::Greeted { h, .. }
            | Msg::Unknown { h }
            | Msg::Gone { h }
            | Msg::Adopted { h, .. }
            | Msg::PutOff { h, .. }
            | Msg::Recall { h, .. } => Some(h),
            _ => None,
        }
    }
}

/// The names the server knows NFS clients by before they are owners.
const STRANGER: u64 = 10;

/// What the server counts a change of this kind as taking, as the holder does.
fn taken_by(keep: Keep) -> Disk {
    takes(match keep {
        Keep::No => Takes::Write { offset: 0, len: 1 },
        Keep::One => Takes::Name,
        Keep::Drop(_) => Takes::Nothing,
    })
}
