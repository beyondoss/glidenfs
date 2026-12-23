//! What each action does to the world.
use glidenfs_kernels::courtesy::{self, Standing};
use glidenfs_kernels::ownership::{
    holder::{self, Answer, Due, Kind},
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
        if s.eager {
            let replies: Vec<Msg> = w
                .net
                .difference(&sent)
                .filter(|m| m.is_reply())
                .cloned()
                .collect();
            for msg in replies {
                if msg
                    .for_holder()
                    .is_some_and(|h| w.holders[h].paused == Paused::No)
                {
                    w.net.remove(&msg);
                    w.receive(msg);
                }
            }
        }
        (w != *self).then_some(w)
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
                self.tell(h, holder::Event::Restarted);
                let kept = holder::log_end(&self.holders[h].h);
                let side = &mut self.holders[h];
                side.history
                    .truncate(usize::try_from(kept - side.skipped).unwrap_or(usize::MAX));
                side.want = side.want.min(kept);
            }
            Action::Die(h) => {
                self.left.deaths -= 1;
                let side = &mut self.holders[h];
                (side.dead, side.paused) = (true, Paused::Cut);
                // Its programs died with it: nobody is owed the unsent changes.
                let unsent = side.history.iter().filter(|c| !self.disk.contains(c));
                self.cut.extend(unsent.map(|c| c.id));
            }
            Action::Report(h) => {
                self.serve(server::Event::Stopped { owner: h as u64 });
            }
            Action::Restart => self.restart(),
            Action::Reclaim => {
                self.known = true;
                self.serve(server::Event::GraceOver);
            }
            Action::Announce(h) => {
                self.left.pauses -= 1;
                self.holders[h].announced = true;
                self.serve(server::Event::WillSleep { owner: h as u64 });
            }
            Action::Slept(h) => self.holders[h].paused = Paused::Clean,
            Action::Bound(h) => {
                self.holders[h].paused = Paused::Cut;
                self.serve(server::Event::Stopped { owner: h as u64 });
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
        side.generation += 1;
        side.lag = self.now.min(side.lag + TICK * 2);
        side.paused = Paused::No;
        if side.announced {
            side.announced = false;
            self.serve(server::Event::Woke { owner: h as u64 });
        }
    }

    fn restart(&mut self) {
        self.left.restarts -= 1;
        self.disk.truncate(self.synced);
        self.known = self.delegated.is_none();
        self.serve(server::Event::Restarted);
        if self.known {
            self.serve(server::Event::GraceOver);
        }
    }

    fn ask(&mut self, h: usize, at: At) {
        let msg = Msg::Ask {
            h,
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
        self.holders[h].h = next;
        match answer {
            Answer::Local => {
                self.left.writes -= 1;
                // Only a crash can tell a change from its journal entry.
                if s.crashes == 0 {
                    let upto = holder::log_end(&self.holders[h].h);
                    self.tell(h, holder::Event::Journaled { upto });
                }
                let id = self.next_id;
                self.next_id += 1;
                let by = h as u64;
                self.holders[h].history.push(Change { by, id, at });
                self.changed(by, at);
            }
            Answer::Error if !self.holders[h].h.lost => self.broken = Some("a write failed"),
            _ => {}
        }
    }

    /// A rename or link across the grant's edge goes through the server.
    fn border(&mut self, s: &Scenario, h: usize, at: At) {
        let (next, answer) = self.answer(s, h, at, Kind::Outside);
        self.holders[h].h = next;
        if answer == Answer::Local {
            self.broken = Some("a change across the grant's edge was answered alone");
        }
        if answer != Answer::Server {
            return;
        }
        if !self.arrived(h) {
            self.broken = Some("a change sent past the log overtook it");
        }
        let by = h as u64;
        let touched = vec![at.node()];
        let access = server::Event::Access {
            who: by,
            touched,
            moves: true,
        };
        if self.serve(access) == Reply::Admit {
            self.left.writes -= 1;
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
            who: h as u64,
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
            grants.any(|g| g.owner == h as u64 && g.number == lock.number)
        })
    }

    fn unlock(&mut self, h: usize) {
        let id = u64::from(self.holders[h].taken);
        let answer = self.tell(h, holder::Event::Unlock { id });
        if matches!(
            answer,
            Answer::Done | Answer::Server | Answer::Unlock { .. }
        ) {
            self.holders[h].stolen = false;
        }
        match answer {
            Answer::Done => self.holders[h].locked = false,
            Answer::Unlock { .. } => {
                self.holders[h].locked = false;
                if self.lock == Some(h) {
                    self.lock = None;
                }
            }
            Answer::Server => {
                self.holders[h].locked = false;
                if self.lock == Some(h) {
                    self.lock = None;
                }
            }
            _ => {}
        }
    }

    /// A conflicting lock: a lease that lapsed is revoked (the courtesy
    /// kernel decides), a current one holds.
    fn revoke_lapsed(&mut self, h: usize) -> bool {
        let owner = h as u64;
        let deadline = self
            .server
            .logs
            .iter()
            .find(|l| l.owner == owner)
            .map_or(0, |l| l.deadline);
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
            who: PLAIN,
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
            Due::Journal { upto } => {
                self.tell(h, holder::Event::Journaled { upto });
            }
            // Split into one position each: the sender does not wait.
            Due::Entries { from: seq, .. } => {
                let side = &self.holders[h];
                let index = usize::try_from(seq - 1 - side.skipped).unwrap_or(usize::MAX);
                let entry = usize::try_from(seq - 1 - side.h.base).unwrap_or(usize::MAX);
                let number = side.h.entries.get(entry).map_or(0, |e| e.number);
                if let Some(c) = side.history.get(index) {
                    let msg = Msg::Change {
                        h,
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
            Due::Sync { number } => {
                self.net.insert(Msg::Sync { h, number });
            }
            Due::GiveBack { number } => {
                if let Answer::Release { number } = self.tell(h, holder::Event::GiveBack { number })
                {
                    self.net.insert(Msg::Release { h, number });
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
                self.net.insert(Msg::Confirm { h, number, id });
            }
            Due::Renew { number } => {
                let (sent, generation) = (self.clock(h).now, self.holders[h].generation);
                self.net.insert(Msg::Renew {
                    h,
                    number,
                    sent,
                    generation,
                });
            }
        }
    }

    fn deliver(&mut self, s: &Scenario, msg: Msg) {
        match msg {
            Msg::Ask {
                h,
                at,
                sent,
                generation,
            } => self.grant(s, h, at, sent, generation),
            Msg::Change {
                h,
                number,
                seq,
                id,
                at,
            } => {
                let owner = h as u64;
                let live = self
                    .server
                    .grants
                    .iter()
                    .any(|g| g.owner == owner && g.number == number);
                match self.serve(server::Event::Change { owner, number, seq }) {
                    Reply::Apply { upto } => {
                        if !live {
                            self.broken = Some("a change under an old number was applied");
                        }
                        self.disk.push(Change { by: owner, id, at });
                        self.net.insert(Msg::Position { h, upto });
                    }
                    Reply::Position { upto } => {
                        self.net.insert(Msg::Position { h, upto });
                    }
                    reply => self.stale(h, reply),
                }
            }
            Msg::Sync { h, number } => match self.serve(server::Event::Sync {
                owner: h as u64,
                number,
            }) {
                Reply::Synced { upto } => {
                    self.net.insert(Msg::Synced { h, upto });
                }
                reply => self.stale(h, reply),
            },
            Msg::Release { h, number } => {
                self.serve(server::Event::Release {
                    owner: h as u64,
                    number,
                });
            }
            Msg::Renew {
                h,
                number,
                sent,
                generation,
            } => {
                match self.serve(server::Event::Renew {
                    owner: h as u64,
                    number,
                }) {
                    Reply::Renewed { number } => {
                        self.net.insert(Msg::Renewed {
                            h,
                            number,
                            sent,
                            generation,
                        });
                    }
                    reply => self.stale(h, reply),
                }
            }
            Msg::Confirm { h, number, id } => {
                match self.serve(server::Event::Renew {
                    owner: h as u64,
                    number,
                }) {
                    Reply::Renewed { .. } => {
                        self.net.insert(Msg::Confirmed { h, id });
                    }
                    reply => self.stale(h, reply),
                }
            }
            other => self.receive(other),
        }
    }

    fn stale(&mut self, h: usize, reply: Reply) {
        if let Reply::Stale { number } = reply {
            self.net.insert(Msg::Stale { h, number });
        }
    }

    fn grant(&mut self, s: &Scenario, h: usize, at: At, sent: u64, generation: u64) {
        let mut busy = match self.delegated {
            Some(held) if self.known => World::names(s, held).0,
            _ => Vec::new(),
        };
        // A lock at the server, another's, is a use of the file.
        if self.plain_locked || self.lock.is_some_and(|by| by != h) {
            busy.extend(World::names(s, At::F).0);
        }
        let event = server::Event::Grant {
            owner: h as u64,
            node: at.node(),
            busy,
            revoked: self.holders[h].revoked,
            room: s.room,
        };
        if let Reply::Granted { number, upto } = self.serve(event) {
            if self.issued.insert(number, h as u64).is_some() {
                self.broken = Some("a grant number was given twice");
            }
            self.net.insert(Msg::Granted {
                h,
                number,
                upto,
                at,
                sent,
                generation,
            });
        }
    }

    /// A message to a holder; a paused one receives nothing.
    fn receive(&mut self, msg: Msg) {
        let (h, event) = match msg {
            Msg::Granted {
                h,
                number,
                upto,
                at,
                sent,
                generation,
            } => (
                h,
                holder::Event::Granted {
                    number,
                    node: at.node(),
                    upto,
                    sent,
                    generation,
                },
            ),
            Msg::Position { h, upto } => (h, holder::Event::Position { upto }),
            Msg::Synced { h, upto } => (h, holder::Event::Synced { upto }),
            Msg::Renewed {
                h,
                number,
                sent,
                generation,
            } => (
                h,
                holder::Event::Renewed {
                    number,
                    sent,
                    generation,
                },
            ),
            Msg::Stale { h, number } => (h, holder::Event::Stale { number }),
            Msg::Confirmed { h, id } => (h, holder::Event::Confirmed { id }),
            Msg::Recall { h, number } => (h, holder::Event::Recall { number }),
            _ => return,
        };
        let base = self.holders[h].h.base;
        let granted = matches!(event, holder::Event::Granted { .. });
        if let Answer::Release { number } = self.tell(h, event) {
            self.net.insert(Msg::Release { h, number });
        }
        if granted {
            self.holders[h].skipped += self.holders[h].h.base - base;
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
                | Msg::Stale { .. }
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
            | Msg::Stale { h, .. }
            | Msg::Confirmed { h, .. }
            | Msg::Recall { h, .. } => Some(h),
            _ => None,
        }
    }
}
