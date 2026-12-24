//! What each action does to the world.
use std::collections::BTreeSet;

use glidenfs_kernels::courtesy::{self, Standing};
use glidenfs_kernels::ownership::{
    GrantId, LEASE_MS, OwnerId,
    holder::{self, Answer, Due, Kind, Saved, Tell},
    server::{self, Reply},
};

use crate::world::{Action, At, Change, Msg, PLAIN, Paused, Scenario, TICK, Use, World};

impl World {
    /// Apply one action; `None` if it changes nothing.
    pub fn apply(&self, s: &Scenario, action: Action) -> Option<World> {
        let mut w = self.clone();
        let sent = w.net.clone();
        match action {
            Action::Ask(h, at) => w.ask(h, at),
            Action::Write(h, at) => w.write(s, h, at),
            Action::Border(h, at) => w.border(s, h, at),
            Action::Lock(h) => w.lock(s, h),
            Action::Unlock(h) => w.unlock(h),
            Action::Heard(h) => {
                w.holders[h].locked = false;
                w.holders[h].revoked = false;
                w.holders[h].stolen = false;
            }
            Action::Fsync(h) => {
                w.left.fsyncs -= 1;
                w.holders[h].want = holder::log_end(&w.holders[h].h);
            }
            Action::Pump(h, due) => w.pump(h, due),
            Action::Finish(owner, ran) => w.finish(owner, ran),
            Action::Flushed(owner, upto, disk) => w.flushed(owner, upto, disk),
            Action::LeaseEnd(owner) => w.lease_end(owner),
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
                w.todo &= !(1 << index);
                w.waiting = Some(wanted);
            }
            Action::Try => w.plain(s),
            Action::Done => {
                w.delegated = None;
                w.plain_locked = false;
            }
            other => w.event(other),
        }
        w.unblock(s);
        if !s.slow {
            w.settle();
            if s.eager {
                w.deliver_replies(&sent);
            }
        }
        (w != *self).then_some(w)
    }

    /// A server that does not take its time finishes what it started.
    fn settle(&mut self) {
        loop {
            if let Some(&(owner, _)) = self.running.first() {
                self.finish(owner, true);
            } else if let Some(&(owner, upto, disk)) = self.flushes.first() {
                self.flushed(owner, upto, disk);
            } else {
                return;
            }
        }
    }

    fn deliver_replies(&mut self, sent: &BTreeSet<Msg>) {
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
                self.receive(msg);
            }
        }
    }

    /// A rename or link that was told to wait for a position goes once the
    /// log is durable that far.
    fn unblock(&mut self, s: &Scenario) {
        for h in 0..2 {
            let Some((at, upto)) = self.holders[h].blocked else {
                continue;
            };
            match upto.map(|upto| holder::saved(&self.holders[h].h, upto)) {
                None => self.border(s, h, at),
                Some(Saved::Yes) => {
                    self.holders[h].blocked = None;
                    self.cross(s, h, at);
                }
                Some(Saved::Lost) => self.holders[h].blocked = None,
                Some(Saved::NotYet) => {}
            }
        }
    }

    /// The platform, the clock and crashes.
    fn event(&mut self, action: Action) {
        match action {
            Action::Tick => {
                self.left.ticks = self.left.ticks.saturating_sub(1);
                self.now += TICK;
                self.serve(server::Event::Tick);
            }
            Action::Crash(h) => {
                self.left.crashes -= 1;
                self.tell(h, holder::Event::WorkerRestarted);
                let written = self.holders[h].h.written;
                let side = &mut self.holders[h];
                side.history
                    .truncate(usize::try_from(written - side.skipped).unwrap_or(usize::MAX));
                side.want = side.want.min(written);
            }
            Action::Reboot(h, all) => self.reboot(h, all),
            Action::Drift => {
                self.left.drifts -= 1;
                let side = &mut self.holders[0];
                side.lag = self.now.min(side.lag + LEASE_MS / 3);
            }
            Action::Wake(h) => self.wake(h),
            Action::Written(h) => {
                let upto = holder::log_end(&self.holders[h].h);
                self.tell(h, holder::Event::Written { upto });
            }
            Action::Clear(h) => {
                self.tell(h, holder::Event::Cleared);
            }
            Action::Die(h) => {
                self.left.deaths -= 1;
                let side = &mut self.holders[h];
                (side.dead, side.paused) = (true, Paused::Cut);
                side.blocked = None;
                // Its programs died with it: nobody is owed the unsent changes.
                let unsent = side.history.iter().filter(|c| !self.disk.contains(c));
                self.cut.extend(unsent.map(|c| c.id));
            }
            Action::Report(h) => {
                self.lease_end(self.owner(h));
            }
            Action::Restart => self.restart(),
            Action::Reclaim => {
                self.known = true;
                self.serve(server::Event::GraceOver);
            }
            Action::Announce(h) => {
                self.left.pauses -= 1;
                self.holders[h].announced = true;
                self.serve(server::Event::WillSleep {
                    owner: OwnerId(self.owner(h)),
                });
            }
            Action::Slept(h) => self.holders[h].paused = Paused::Clean,
            Action::Bound(h) => {
                self.holders[h].paused = Paused::Cut;
                self.lease_end(self.owner(h));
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
            _ => {}
        }
    }

    /// Stopped time does not show on the holder's clock: only the generation
    /// tells it.
    fn resume(&mut self, h: usize) {
        let side = &mut self.holders[h];
        side.clean = side.paused == Paused::Clean;
        side.generation += 1;
        side.lag = self.now.min(side.lag + TICK * 2);
        side.paused = Paused::No;
        if side.announced {
            side.announced = false;
            self.serve(server::Event::Woke {
                owner: OwnerId(self.owner(h)),
            });
        }
    }

    fn wake(&mut self, h: usize) {
        let copy = self.holders[h].is_copy;
        self.tell(h, holder::Event::Woke { copy });
        self.holders[h].is_copy = false;
    }

    /// The guest dies with its programs, grants and locks, and boots again.
    fn reboot(&mut self, h: usize, all: bool) {
        self.left.reboots -= 1;
        let (base, written) = (self.holders[h].h.base, self.holders[h].h.written);
        let kept = if all { written } else { base };
        let boot = self.holders[h].h.boot + 1;
        self.tell(h, holder::Event::GuestRestarted { kept, boot });
        // What the disk did not keep, and was never fsynced, may be gone.
        let past = usize::try_from(kept - self.holders[h].skipped).unwrap_or(usize::MAX);
        let unkept = self.holders[h].history.iter().skip(past);
        self.cut.extend(unkept.map(|c| c.id));
        let side = &mut self.holders[h];
        side.kept = Some(kept);
        side.blocked = None;
        side.locked = false;
        side.revoked = false;
        side.stolen = false;
        side.want = side.want.min(kept);
        if self.lock == Some(h) {
            self.lock = None;
        }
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
        let log_end = holder::log_end(&side.h);
        side.skipped = log_end - side.history.len() as u64;
    }

    /// Send `msg` to the holder that has this owner id now, if one does.
    fn reply(&mut self, owner: u64, msg: Msg) {
        let h = World::holder_of(owner);
        if self.owner(h) == owner {
            self.net.insert(msg);
        }
    }

    fn finish(&mut self, owner: u64, ran: bool) {
        let h = World::holder_of(owner);
        let Some(index) = self.running.iter().position(|(o, _)| *o == owner) else {
            return;
        };
        let (_, change) = self.running.remove(index);
        let seq = self
            .server
            .logs
            .iter()
            .find(|l| l.owner == owner)
            .map_or(0, |l| l.applied + 1);
        if ran {
            self.disk.push(change);
        } else {
            self.left.fails -= 1;
            // Nothing after it runs.
            self.running.retain(|(o, _)| *o != owner);
            self.cut.insert(change.id);
        }
        let errno = (!ran).then_some(5);
        match self.serve(server::Event::Finished {
            owner: OwnerId(owner),
            seq,
            errno,
        }) {
            Reply::Failed { .. } => self.reply(owner, Msg::Failed { h }),
            _ => {
                if let Some(log) = self.server.logs.iter().find(|l| l.owner == owner) {
                    let upto = log.applied;
                    self.reply(owner, Msg::Position { h, upto });
                }
            }
        }
    }

    fn flushed(&mut self, owner: u64, upto: u64, disk: usize) {
        self.flushes.remove(&(owner, upto, disk));
        self.synced = self.synced.max(disk.min(self.disk.len()));
        if let Reply::Synced { upto } = self.serve(server::Event::SyncDone {
            owner: OwnerId(owner),
            upto,
        }) {
            let h = World::holder_of(owner);
            self.reply(owner, Msg::Synced { h, upto });
        }
    }

    fn lease_end(&mut self, owner: u64) {
        self.ended.insert(owner);
        self.serve(server::Event::LeaseEnded {
            owner: OwnerId(owner),
        });
    }

    /// The server heard from an owner whose lease has not run out.
    fn heard(&mut self, owner: u64) {
        if !self.ended.contains(&owner) {
            self.lease.insert(owner, self.now + LEASE_MS);
        }
    }

    fn restart(&mut self) {
        self.left.restarts -= 1;
        self.disk.truncate(self.synced);
        self.running.clear();
        self.flushes.clear();
        for until in self.lease.values_mut() {
            *until = self.now + LEASE_MS;
        }
        self.known = self.delegated.is_none();
        self.serve(server::Event::Restarted);
        if self.known {
            self.serve(server::Event::GraceOver);
        }
    }

    fn ask(&mut self, h: usize, at: At) {
        let msg = Msg::Ask {
            owner: self.owner(h),
            boot: self.holders[h].h.boot,
            at,
            sent: self.clock(h).now,
            generation: self.holders[h].generation,
        };
        if self.net.insert(msg) {
            self.holders[h].asked -= 1;
        }
    }

    fn write(&mut self, s: &Scenario, h: usize, at: At) {
        let (next, answer) = self.answer(s, h, at, Kind::Change { bytes: 1 });
        let lost = next.lost;
        self.holders[h].h = next;
        match answer {
            Answer::Local => {
                self.left.writes = self.left.writes.saturating_sub(1);
                // Only a crash can tell an entry from its data being in place.
                if s.crashes == 0 && s.reboots == 0 {
                    let upto = holder::log_end(&self.holders[h].h);
                    self.tell(h, holder::Event::Written { upto });
                }
                let id = self.next_id;
                self.next_id = self.next_id.wrapping_add(1);
                let by = h as u64;
                let epoch = self.holders[h].epoch;
                self.holders[h].history.push(Change { by, epoch, id, at });
                self.changed(by, at);
            }
            Answer::Error if !lost => self.broken = Some("a write failed"),
            _ => {}
        }
    }

    /// A rename or link across the grant's edge goes through the server, after
    /// what the log holds now.
    fn border(&mut self, s: &Scenario, h: usize, at: At) {
        let (next, answer) = self.answer(s, h, at, Kind::Outside);
        self.holders[h].h = next;
        self.holders[h].blocked = match answer {
            Answer::Local => {
                self.broken = Some("a change across the grant's edge was answered alone");
                None
            }
            Answer::After { upto } => Some((at, Some(upto))),
            Answer::Wait => Some((at, None)),
            Answer::Server => {
                if !self.arrived(h) {
                    self.broken = Some("a change sent past the log overtook it");
                }
                self.cross(s, h, at);
                None
            }
            Answer::Error => None,
        };
    }

    fn cross(&mut self, _: &Scenario, h: usize, at: At) {
        let by = h as u64;
        let who = self.owner(h);
        let touched = vec![at.node()];
        let access = server::Event::Access {
            who: OwnerId(who),
            touched,
            moves: true,
        };
        if self.serve(access) == Reply::Admit {
            self.left.writes = self.left.writes.saturating_sub(1);
            self.changed(by, at);
        }
    }

    /// An owned file is locked by its holder alone; any other at the server.
    fn lock(&mut self, s: &Scenario, h: usize) {
        let id = u64::from(self.holders[h].taken) + 1;
        let (next, answer) = self.answer(s, h, At::F, Kind::Lock { id });
        self.holders[h].h = next;
        if matches!(answer, Answer::Local | Answer::Server) {
            self.holders[h].taken += 1;
        }
        match answer {
            Answer::Local => self.holders[h].locked = true,
            Answer::Server if self.server_lock(h) => self.holders[h].locked = true,
            _ => {}
        }
    }

    /// OPEN, then the lock, over plain NFS.
    fn server_lock(&mut self, h: usize) -> bool {
        let access = server::Event::Access {
            who: OwnerId(self.owner(h)),
            touched: vec![At::F.node()],
            moves: false,
        };
        let taken = self.serve(access) == Reply::Admit && !self.plain_locked && self.lock.is_none();
        if taken {
            self.lock = Some(h);
        }
        taken
    }

    /// Whether the server still has the grant the listed lock was taken under.
    fn still_listed_live(&self, h: usize, id: u64) -> bool {
        let listed = self.holders[h].h.locks.iter().find(|l| l.id == id);
        listed.is_some_and(|lock| {
            let mut grants = self.server.grants.iter();
            grants.any(|g| g.owner == self.owner(h) && g.number == lock.number)
        })
    }

    fn unlock(&mut self, h: usize) {
        let id = u64::from(self.holders[h].taken);
        let (next, answer) = self.answer_unnamed(h, Kind::Unlock { id });
        self.holders[h].h = next;
        if matches!(answer, Answer::Local | Answer::Server) {
            self.holders[h].stolen = false;
            self.holders[h].locked = false;
        }
        if answer == Answer::Server && self.lock == Some(h) {
            self.lock = None;
        }
    }

    fn answer_unnamed(&self, h: usize, kind: Kind) -> (holder::Holder, Answer) {
        let call = holder::Call {
            names: Vec::new(),
            links: 1,
            opened: None,
            kind,
        };
        holder::call(self.holders[h].h.clone(), call, self.clock(h))
    }

    /// A conflicting lock: a lease that lapsed is revoked (the courtesy
    /// kernel decides), a current one holds.
    fn revoke_lapsed(&mut self, h: usize) -> bool {
        let owner = self.owner(h);
        let deadline = if self.server.grants.iter().any(|g| g.owner == owner) {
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
        let revoke = conflict.action == courtesy::Action::Revoke;
        if revoke {
            self.holders[h].revoked = true;
            self.lock = None;
        }
        revoke
    }

    fn plain(&mut self, s: &Scenario) {
        let Some(wanted) = self.waiting else { return };
        let (at, moves) = match wanted {
            Use::Read(at) | Use::Write(at) | Use::Delegate(at) => (at, false),
            Use::Move(at) => (at, true),
            Use::Lock => (At::F, false),
        };
        // The server is only taken to know the name the request came by.
        let touched = vec![at.node()];
        if self.serve(server::Event::Access {
            who: OwnerId(PLAIN),
            touched,
            moves,
        }) != Reply::Admit
        {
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
            if hidden && !side.h.lost {
                self.broken = Some("a client was shown less than a holder had done");
            }
        }
        match wanted {
            Use::Write(at) | Use::Move(at) => {
                self.changed(PLAIN, at);
                self.append(PLAIN, at);
            }
            Use::Delegate(at) => self.delegated = Some(at),
            Use::Read(_) => {}
            Use::Lock => {
                if self.lock.is_some_and(|h| !self.revoke_lapsed(h)) {
                    return;
                }
                self.plain_locked = true;
                for side in &mut self.holders {
                    side.stolen |= side.locked && !side.revoked;
                }
            }
        }
        self.waiting = None;
    }

    fn pump(&mut self, h: usize, due: Due) {
        match due {
            // Split into one position each: the sender does not wait.
            Due::Entries { from: seq, .. } => {
                let side = &self.holders[h];
                let index = usize::try_from(seq - 1 - side.skipped).unwrap_or(usize::MAX);
                let entry = usize::try_from(seq - 1 - side.h.base).unwrap_or(usize::MAX);
                let number = side.h.entries.get(entry).map_or(0, |e| e.number);
                let boot = side.h.boot;
                if let Some(c) = side.history.get(index) {
                    let msg = Msg::Change {
                        owner: self.owner(h),
                        boot,
                        number,
                        seq,
                        id: c.id,
                        at: c.at,
                    };
                    self.net.insert(msg);
                } else {
                    self.broken = Some("the log names a change that was never made");
                }
            }
            Due::Sync { number, .. } => {
                self.net.insert(Msg::Sync {
                    owner: self.owner(h),
                    number,
                });
            }
            Due::GiveBack { number } => {
                if let Tell::Release { number } = self.tell(h, holder::Event::GiveBack { number }) {
                    self.net.insert(Msg::Release {
                        owner: self.owner(h),
                        number,
                    });
                }
            }
            // A server that has ended the grant may refuse; the holder keeps
            // the lock listed and its next renewal says it is stale.
            Due::Establish { id } => {
                if self.server_lock(h) {
                    self.tell(h, holder::Event::Established { id });
                } else if self.still_listed_live(h, id) {
                    self.broken = Some("a lock under a live grant was refused");
                }
            }
            Due::Confirm { id, number } => {
                let (owner, number) = (self.owner(h), number.0);
                self.net.insert(Msg::Confirm { owner, number, id });
            }
            Due::Renew => {
                let (sent, generation) = (self.clock(h).now, self.holders[h].generation);
                self.net.insert(Msg::Renew {
                    owner: self.owner(h),
                    sent,
                    generation,
                });
            }
            Due::Rejoin { boot } => {
                let owner = self.owner(h);
                self.net.insert(Msg::Rejoin { owner, boot });
            }
        }
    }

    fn deliver(&mut self, s: &Scenario, msg: Msg) {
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
            } => {
                self.heard(owner);
                self.change(owner, boot, number, seq, id, at);
            }
            Msg::Sync { owner, number } => {
                self.heard(owner);
                match self.serve(server::Event::Sync {
                    owner: OwnerId(owner),
                    number: GrantId(number),
                }) {
                    Reply::Flush { upto } => {
                        self.flushes.insert((owner, upto, self.disk.len()));
                    }
                    reply => self.refuse(owner, reply),
                }
            }
            Msg::Release { owner, number } => {
                self.serve(server::Event::Release {
                    owner: OwnerId(owner),
                    number: GrantId(number),
                });
            }
            Msg::Renew {
                owner,
                sent,
                generation,
            } => {
                let h = World::holder_of(owner);
                if self.ended.contains(&owner) {
                    self.reply(owner, Msg::Expired { h });
                } else {
                    self.heard(owner);
                    self.reply(
                        owner,
                        Msg::Renewed {
                            h,
                            sent,
                            generation,
                        },
                    );
                }
            }
            Msg::Confirm { owner, number, id } => {
                let h = World::holder_of(owner);
                match self.serve(server::Event::Renew {
                    owner: OwnerId(owner),
                    number: GrantId(number),
                }) {
                    Reply::Renewed { .. } => self.reply(owner, Msg::Confirmed { h, id }),
                    reply => self.refuse(owner, reply),
                }
            }
            Msg::Rejoin { owner, boot } => {
                self.heard(owner);
                let h = World::holder_of(owner);
                match self.serve(server::Event::Rejoin {
                    owner: OwnerId(owner),
                    boot,
                }) {
                    Reply::Rejoined { boot, upto } => {
                        self.reply(owner, Msg::Rejoined { h, boot, upto });
                    }
                    Reply::Flush { upto } => {
                        self.flushes.insert((owner, upto, self.disk.len()));
                    }
                    Reply::Stale { .. } => self.reply(owner, Msg::Unknown { h }),
                    reply => self.refuse(owner, reply),
                }
            }
            other => self.receive(other),
        }
    }

    fn change(&mut self, owner: u64, boot: u64, number: u64, seq: u64, id: u8, at: At) {
        let h = World::holder_of(owner);
        let live = self
            .server
            .grants
            .iter()
            .any(|g| g.owner == owner && g.number == number);
        let event = server::Event::Change {
            owner: OwnerId(owner),
            boot,
            number: GrantId(number),
            seq,
        };
        match self.serve(event) {
            Reply::Apply { .. } => {
                if !live {
                    self.broken = Some("a change under an old number was applied");
                }
                let change = Change {
                    by: h as u64,
                    epoch: u8::try_from(owner / 16).unwrap_or(u8::MAX),
                    id,
                    at,
                };
                self.running.push((owner, change));
            }
            Reply::Position { upto } => self.reply(owner, Msg::Position { h, upto }),
            reply => self.refuse(owner, reply),
        }
    }

    fn refuse(&mut self, owner: u64, reply: Reply) {
        let h = World::holder_of(owner);
        match reply {
            Reply::Stale { number } => self.reply(owner, Msg::Stale { h, number }),
            Reply::Failed { .. } => self.reply(owner, Msg::Failed { h }),
            _ => {}
        }
    }

    fn grant(&mut self, s: &Scenario, owner: u64, boot: u64, at: At, sent: u64, generation: u64) {
        let h = World::holder_of(owner);
        let mut busy = match self.delegated {
            Some(held) if self.known => World::names(s, held).0,
            _ => Vec::new(),
        };
        // A lock at the server, another's, is a use of the file.
        if self.plain_locked || self.lock.is_some_and(|by| by != h) {
            busy.extend(World::names(s, At::F).0);
        }
        let event = server::Event::Grant {
            owner: OwnerId(owner),
            boot,
            node: at.node(),
            busy,
            revoked: self.holders[h].revoked || self.ended.contains(&owner),
            room: s.room,
        };
        if let Reply::Granted { number, upto } = self.serve(event) {
            if self.issued.insert(number, h as u64).is_some() {
                self.broken = Some("a grant number was given twice");
            }
            self.reply(
                owner,
                Msg::Granted {
                    h,
                    number,
                    upto,
                    at,
                    sent,
                    generation,
                },
            );
        }
    }

    /// A message to a holder; a paused one receives nothing.
    fn receive(&mut self, msg: Msg) {
        let Some(h) = msg.for_holder() else { return };
        let event = match msg {
            Msg::Granted {
                number,
                upto,
                at,
                sent,
                generation,
                ..
            } => holder::Event::Granted {
                number,
                node: at.node(),
                upto,
                sent,
                generation,
            },
            Msg::Position { upto, .. } => holder::Event::Position { upto },
            Msg::Synced { upto, .. } => holder::Event::Synced { upto },
            Msg::Renewed {
                sent, generation, ..
            } => holder::Event::Renewed { sent, generation },
            Msg::Expired { .. } => holder::Event::Expired {
                at: self.clock(h).now,
            },
            Msg::Stale { number, .. } => holder::Event::Stale { number },
            Msg::Failed { .. } => holder::Event::Failed,
            Msg::Rejoined { boot, upto, .. } => holder::Event::Rejoined { boot, upto },
            Msg::Unknown { .. } => holder::Event::Unknown,
            Msg::Confirmed { id, .. } => holder::Event::Confirmed { id },
            Msg::Recall { number, .. } => holder::Event::Recall { number },
            _ => return,
        };
        let base = self.holders[h].h.base;
        let granted = matches!(event, holder::Event::Granted { .. });
        let rejoining = self.holders[h].h.rejoining;
        let expired = matches!(event, holder::Event::Expired { .. });
        if let Tell::Release { number } = self.tell(h, event) {
            self.net.insert(Msg::Release {
                owner: self.owner(h),
                number,
            });
        }
        if granted {
            self.holders[h].skipped += self.holders[h].h.base - base;
        }
        // An expired client is a new one.
        if expired && !self.holders[h].h.lost && holder::log_end(&self.holders[h].h) == 0 {
            self.new_owner(h);
        }
        if rejoining && !self.holders[h].h.rejoining && holder::log_end(&self.holders[h].h) > 0 {
            let upto = self.holders[h].h.base;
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
                | Msg::Expired { .. }
                | Msg::Stale { .. }
                | Msg::Failed { .. }
                | Msg::Rejoined { .. }
                | Msg::Unknown { .. }
                | Msg::Confirmed { .. }
        )
    }

    /// The holder this message is for, if it is for one.
    pub fn for_holder(&self) -> Option<usize> {
        match *self {
            Msg::Granted { h, .. }
            | Msg::Position { h, .. }
            | Msg::Synced { h, .. }
            | Msg::Renewed { h, .. }
            | Msg::Expired { h }
            | Msg::Stale { h, .. }
            | Msg::Failed { h }
            | Msg::Rejoined { h, .. }
            | Msg::Unknown { h }
            | Msg::Confirmed { h, .. }
            | Msg::Recall { h, .. } => Some(h),
            _ => None,
        }
    }
}
