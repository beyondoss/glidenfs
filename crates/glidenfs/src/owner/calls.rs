//! What the owner procedures do: HELLO, GRANT, SYNC, RELEASE, SLEEP and WOKE
//! (`apply` has APPLY, `find` has FIND). A call is checked (connection, session, principal) before anything is looked at.
use super::{
    Effects, Ownership, Peer, Pusher, SLEEPERS,
    applied::{LogOf, Made},
    looks::View,
};
use crate::sync::Held;
use crate::{
    core::ObjectId,
    export::Export,
    report::report,
    status::{ACCESS, BAD_SESSION, DELAY, INVAL, IO, SERVERFAULT, STALE, STALE_CLIENT},
    sync::lock,
    xdr::{Result, Status},
};
use glidenfs_kernels::ownership::{
    Boot, GrantId, Millis, Node, OwnerId, Position, Principal,
    room::{Disk, left_of, low},
    server::{Event, Reply, bars},
};
use glidenfs_state::{ClientId, SessionId};
use glidenfs_wire::owner as wire;
use std::sync::{Arc, MutexGuard};

/// What a holder is told it may take under a grant: the disk kept for it, and
/// the opens and locks one client of State may hold.
fn told(kept: Disk) -> wire::Room {
    wire::Room {
        opens: 1024,
        locks: 4096,
        blocks: kept.blocks,
        inodes: kept.inodes,
    }
}

/// The connection a call came on.
#[derive(Clone, Copy)]
pub(super) struct From {
    pub conn: u64,
    /// The owner that said HELLO on it.
    pub owner: Option<OwnerId>,
}

/// The owner a call is for, checked.
pub(super) struct Caller {
    pub(super) owner: OwnerId,
    pub(super) client: ClientId,
    principal: Principal,
    pub(super) boot: u64,
}

/// What became of a HELLO.
pub(super) enum Greeting {
    Welcome {
        owner: OwnerId,
        applied: wire::Position,
        held: wire::List<wire::GrantId, { wire::GRANTS }>,
        /// Where the mark stands, for a log read from disk.
        mark: Option<wire::Seq>,
    },
    /// Nothing is held for it, as for any owner never granted anything.
    Unknown {
        owner: OwnerId,
    },
    Failed {
        at: wire::Position,
        status: Status,
    },
}

/// For a watcher, before a GRANT is decided: what other clients use, and
/// whether State waits for reclaims.
type Sample = (Vec<ObjectId>, bool);

/// An attested peer is the only kind of client that can be an owner.
pub(super) fn attested(principal: &glidenfs_kernels::admission::Principal) -> Result<Principal> {
    match principal {
        glidenfs_kernels::admission::Principal::Peer(peer) => Ok(Principal(u64::from(*peer))),
    }
}

impl Ownership {
    /// The client of `session`, which `principal` must have made.
    fn session(
        export: &Export,
        session: wire::SessionId,
        principal: &glidenfs_kernels::admission::Principal,
    ) -> Result<(ClientId, Principal)> {
        let session = SessionId(u128::from_be_bytes(session.0));
        let (client, made_by) = export.core.session_client(session).ok_or(BAD_SESSION)?;
        if made_by != *principal {
            return Err(ACCESS);
        }
        Ok((client, attested(principal)?))
    }

    pub(super) fn hello(
        &self,
        export: &Export,
        args: &wire::HelloArgs,
        principal: &glidenfs_kernels::admission::Principal,
        conn: u64,
        pusher: Arc<dyn Pusher>,
    ) -> Result<Greeting> {
        let (client, principal) = Self::session(export, args.session, principal)?;
        let owner = OwnerId(u128::from_be_bytes(args.owner.0));
        // Plain clients wait under ids whose upper half is zero.
        if owner.0 >> 64 == 0 {
            return Err(INVAL);
        }
        // Where nothing is lent, plain requests need not say what they touch.
        if self.lends {
            self.watch()?;
        }
        self.end_grace(&export.core)?;
        let now = self.now();
        let (reply, held, effects, old) = {
            let mut table = lock(&self.table)?;
            if table
                .peers
                .get(&owner)
                .is_some_and(|peer| peer.principal != principal)
            {
                return Err(ACCESS);
            }
            let event = Event::Hello {
                owner,
                principal,
                boot: Boot(args.at.boot.0),
            };
            let out = table.step(event, now);
            let mut old = None;
            if matches!(out.reply, Reply::Greeted { .. } | Reply::Unknown { .. }) {
                let peer = Peer {
                    client,
                    principal,
                    conn,
                    boot: args.at.boot.0,
                    pusher,
                };
                old = table.connected(owner, peer, now);
            }
            let held = table.held(owner);
            let effects = Self::effects(&mut table, &out.proceed, true);
            (out.reply, held, effects, old)
        };
        self.apply(&export.core, effects)?;
        if let Some(old) = old {
            old.pusher.close();
        }
        self.greeting(reply, owner, held, args.at)
    }

    /// `reply` as HELLO answers the owner whose log stands `at`.
    fn greeting(
        &self,
        reply: Reply,
        owner: OwnerId,
        held: Vec<wire::GrantId>,
        stands: wire::Position,
    ) -> Result<Greeting> {
        match reply {
            Reply::Greeted {
                boot,
                upto,
                restarted,
            } => Ok(Greeting::Welcome {
                owner,
                applied: position(boot.0, upto.0),
                held: wire::List::new(held).ok_or(SERVERFAULT)?,
                mark: if restarted {
                    Some(self.welcome_mark(owner, Position(stands.seq.0))?)
                } else {
                    None
                },
            }),
            Reply::Unknown { .. } => Ok(Greeting::Unknown { owner }),
            Reply::Failed {
                position: at,
                errno,
            } => Ok(Greeting::Failed {
                at: position(stands.boot.0, at.0),
                status: Status(errno),
            }),
            Reply::NotYours => Err(ACCESS),
            Reply::Wait | Reply::Flush { .. } => Err(DELAY),
            // An old boot, or an owner that is ending.
            _ => Err(STALE),
        }
    }

    /// The mark HELLO answers `owner`, whose log ends at `end`: cut there
    /// before anything is repeated, and the same at every later HELLO, as no
    /// APPLY runs before the first.
    fn welcome_mark(&self, owner: OwnerId, end: Position) -> Result<wire::Seq> {
        // Under the store's lock, so that two first HELLOs read one mark.
        let store = lock(&self.store)?;
        if let Some(mark) = lock(&self.table)?.marks.get(&owner) {
            return Ok(wire::Seq(mark.0));
        }
        let mark = store.mark_within(owner, end).map_err(|e| {
            report(format_args!("an owner's mark not read: {e}"));
            IO
        })?;
        lock(&self.table)?.marks.insert(owner, mark.position);
        Ok(wire::Seq(mark.position.0))
    }

    /// The owner of this connection, if `session` is its client's.
    /// STALE_CLIENT if the server does not know who calls: the holder says HELLO
    /// again. STALE is for a grant that is gone.
    pub(super) fn caller(
        &self,
        export: &Export,
        session: wire::SessionId,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
    ) -> Result<Caller> {
        let (client, principal) = Self::session(export, session, principal)?;
        let owner = from.owner.ok_or(STALE_CLIENT)?;
        let now = self.now();
        let mut table = lock(&self.table)?;
        table.heard.insert(owner, now);
        let peer = table.peer_of(owner, client, principal, from)?;
        Ok(Caller {
            owner,
            client,
            principal,
            boot: peer.boot,
        })
    }

    /// The caller's log, locked for a call that names objects by their ids.
    /// The connection is asked about again under the lock: a HELLO on a new
    /// one may have come during the wait, and the changes sent there move the
    /// window past calls the holder gave up on. HELLO comes first on a
    /// connection, so no call of a replaced one gets the log after a call of
    /// the new one (audit 14 C14-1, N14-1).
    pub(super) fn current_log<'a>(
        &self,
        log: &'a LogOf<'_>,
        caller: &Caller,
        from: From,
    ) -> Result<Held<MutexGuard<'a, Made>>> {
        crate::seam::before_log();
        let made = log.lock()?;
        lock(&self.table)?.peer_of(caller.owner, caller.client, caller.principal, from)?;
        Ok(made)
    }

    /// What other clients than `client` use, and whether State waits for
    /// reclaims, for a watcher; nothing while nobody watches.
    fn sample(&self, export: &Export, client: ClientId) -> Result<Option<Sample>> {
        if !crate::watch::watched() {
            return Ok(None);
        }
        let used = export.core.held_by_others(client)?;
        Ok(Some((used, export.core.in_grace())))
    }

    /// What the watcher is to hold the GRANT just decided to: what was so both
    /// before it was asked and after. Where each file is, is taken from `read`,
    /// what the GRANT itself was asked with: a file that could not be placed a
    /// moment earlier may be placed by then.
    fn tell_sample(
        &self,
        export: &Export,
        caller: &Caller,
        before: Option<Sample>,
        read: &[(ObjectId, Node)],
    ) -> Result<()> {
        let Some((used, waited)) = before else {
            return Ok(());
        };
        let still = export.core.held_by_others(caller.client)?;
        let mut used: Vec<ObjectId> = used;
        // Each file once: one of two opens may end while the GRANT reads.
        used.sort_unstable();
        used.dedup();
        used.retain(|id| still.contains(id));
        // One the GRANT did not read is placed now.
        let place = |id: &ObjectId| match read.iter().find(|(had, _)| had == id) {
            Some((_, chain)) => chain.clone(),
            None => export.volume.chains_of(&export.core, self, &[*id]).concat(),
        };
        let used: Vec<Node> = used.iter().map(place).collect();
        crate::watch::tell(&crate::watch::Fact::Granted {
            owner: caller.owner.0,
            used: &used,
            reclaiming: waited && export.core.in_grace(),
        });
        Ok(())
    }

    /// Every node a request has its hands on that bars `asker`: one noted
    /// where its file no longer is may have it in the folder asked for.
    fn busy(&self, table: &super::Table, asker: ClientId) -> Result<Vec<Node>> {
        // What a claim renames is its own change: see `running_at`.
        let placed = |c: &super::Claim| self.parents.running(&c.node, c.read_at, c.renames);
        let mut busy: Vec<Node> = table.running.values().map(placed).collect();
        busy.extend(bars(self.looks.running(&self.parents)?, asker.0));
        Ok(busy)
    }

    /// Every folder in which a running request takes a name, placed as
    /// [`Self::busy`] places what runs.
    fn taking(&self, table: &super::Table) -> Vec<Node> {
        let takes = table.running.values().filter(|claim| claim.takes);
        takes
            .map(|c| self.parents.running(&c.node, c.read_at, false))
            .collect()
    }

    /// `None` when refused: the holder carries on with plain NFS.
    pub(super) fn grant(
        &self,
        export: &Export,
        args: &wire::GrantArgs<'_>,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
    ) -> Result<Option<wire::Granted>> {
        let caller = self.caller(export, args.session, principal, from)?;
        if !self.lends {
            return Ok(None);
        }
        self.end_grace(&export.core)?;
        let before = self.sample(export, caller.client)?;
        let moved = lock(&self.table)?.moved;
        let chain = export.volume.folder_chain(&export.core, args.handle.0)?;
        let held = export.core.held_by_others(caller.client)?;
        // A file another client holds that cannot be placed may be anywhere:
        // its chain is empty.
        let chains = export.volume.chains_of(&export.core, self, &held);
        let read: Vec<(ObjectId, Node)> = if crate::watch::watched() {
            held.into_iter().zip(chains.iter().cloned()).collect()
        } else {
            Vec::new()
        };
        let held = chains;
        let revoked = export.core.client_revoked(caller.client);
        let free = export.volume.free_disk()?;
        let now = self.now();
        let (reply, effects) = {
            // Held until the copy says what was decided: a request is either
            // noted as running by now, or looks after the grant is there.
            let mut view = self.looks.exclude()?;
            let mut table = lock(&self.table)?;
            let moving = table.moving();
            table.step(Event::Tick, now);
            // The log this grant would make is paid for first: without room
            // the holder carries on with plain NFS.
            let logs = &table.server.logs;
            if !logs.iter().any(|log| log.owner == caller.owner)
                && !self.account.owner_logs(logs.len().saturating_add(1))
            {
                return Ok(None);
            }
            let busy = self.busy(&table, caller.client)?;
            let taking = self.taking(&table);
            let event = Event::Grant {
                owner: caller.owner,
                principal: caller.principal,
                boot: Boot(caller.boot),
                chain: chain.clone(),
                busy,
                held,
                moving,
                taking,
                revoked,
                stale: table.moved != moved,
                free,
                grace: export.core.in_grace(),
            };
            let out = table.step(event, now);
            if let Reply::Refused(reason) = out.reply {
                table.count_refused_grant(caller.owner, reason);
            }
            *view = View::of(&table);
            (out.reply, Self::effects(&mut table, &out.proceed, false))
        };
        self.apply(&export.core, effects)?;
        self.tell_sample(export, &caller, before, &read)?;
        // Before the holder hears of it, so that a small folder is indexed
        // before anything is asked of it.
        if let Reply::Granted { number, .. } = reply {
            self.build_index(export, Some(number));
        }
        self.told_of(export, &caller, &chain, reply)
    }

    /// What the holder is told of a grant decided, once its mark is on disk.
    fn told_of(
        &self,
        export: &Export,
        caller: &Caller,
        chain: &[glidenfs_kernels::ownership::NodeId],
        reply: Reply,
    ) -> Result<Option<wire::Granted>> {
        // The mark's file is made while there may still be room for it, and is
        // on disk before the holder can send anything.
        let times = if let Reply::Granted { number, .. } = reply {
            // The store's guard goes with this statement: the release below
            // writes the table under the same lock.
            let marked = lock(&self.store)?.ensure_mark(caller.owner);
            // What the holder must hear with the grant, too.
            let ready = marked
                .map_err(|e| format!("no mark file: {e}"))
                .and_then(|()| {
                    let times = export.volume.time_range();
                    times.map_err(|status| format!("file times not read: {}", status.0))
                });
            match ready {
                Ok(times) => times,
                Err(e) => {
                    report(format_args!("grant refused, {e}"));
                    let (_, effects) = self.step(Event::Release {
                        owner: caller.owner,
                        number,
                    })?;
                    self.apply(&export.core, effects)?;
                    return Ok(None);
                }
            }
        } else {
            (0, 0)
        };
        // After the step that said `upto`: every change up to it is counted.
        let keeps = match reply {
            Reply::Granted { .. } => match self.keeps_left(export, caller.owner) {
                Ok(keeps) => keeps,
                // None: what would be kept goes to the server.
                Err(status) => {
                    crate::report::report(format_args!("kept files not counted: {}", status.0));
                    0
                }
            },
            _ => 0,
        };
        match reply {
            Reply::Granted {
                number,
                depth,
                upto,
                room,
            } => Ok(Some(wire::Granted {
                grant: wire::GrantId(number.0),
                applied: position(caller.boot, upto.0),
                node: wire::List::new(chain.iter().take(depth).map(|node| node.0).collect())
                    .ok_or(SERVERFAULT)?,
                room: told(room),
                ids: crate::identity::ids(),
                oldest: times.0.cast_unsigned(),
                newest: times.1.cast_unsigned(),
                keeps,
            })),
            Reply::NotYours => Err(ACCESS),
            _ => Ok(None),
        }
    }

    /// How many more deleted files may be kept for `owner`.
    fn keeps_left(&self, export: &Export, owner: OwnerId) -> Result<u64> {
        let log = self.log_of(owner)?;
        let mut made = log.lock()?;
        if !made.restored {
            export.volume.restore_kept(owner.0, &mut made)?;
        }
        Ok(made.keeps_left(self.kept_most))
    }

    pub(super) fn release(
        &self,
        export: &Export,
        args: &wire::ReleaseArgs,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
    ) -> Result<wire::Released> {
        let caller = self.caller(export, args.session, principal, from)?;
        let number = GrantId(args.grant.0);
        // Held through the step: no change of this owner's runs while its
        // grant goes, on this connection or on one it has since replaced.
        let log = self.log_of(caller.owner)?;
        let _running = self.current_log(&log, &caller, from)?;
        // Read while nobody else can change it. A grant that has gone already
        // answers with nothing.
        let mut changed = Vec::new();
        if let Ok(node) = self.lent(caller.owner, number) {
            // What is said of the folder never keeps the grant here: the
            // holder takes a STALE answer to RELEASE for a grant already gone,
            // and would not give it back again.
            match export.volume.folder_at(&export.core, &node) {
                Ok(folder) => changed.push(wire::Changed {
                    fileid: node.last().ok_or(SERVERFAULT)?.0,
                    change: export.core.change_of(folder),
                }),
                Err(status) => report(format_args!(
                    "owner {:032x}: grant {} given back, its folder is not where it was lent: status {}",
                    caller.owner.0, number.0, status.0
                )),
            }
        }
        let (reply, effects) = self.step(Event::Release {
            owner: caller.owner,
            number,
        })?;
        self.apply(&export.core, effects)?;
        match reply {
            Reply::Released { .. } => {
                crate::watch::tell(&crate::watch::Fact::Released {
                    owner: caller.owner.0,
                    number: number.0,
                });
                Ok(wire::Released {
                    changed: wire::List::new(changed).ok_or(SERVERFAULT)?,
                })
            }
            _ => Err(DELAY),
        }
    }

    /// SLEEP (`sleeping`) or WOKE.
    pub(super) fn sleep(
        &self,
        export: &Export,
        session: wire::SessionId,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
        sleeping: bool,
    ) -> Result<()> {
        let caller = self.caller(export, session, principal, from)?;
        let owner = caller.owner;
        // An owner with no grant yet is remembered too: its GRANT may be on
        // the way. So the bound is by sandbox, not by log.
        let forgotten = lock(&self.table)?.slept(caller.principal, owner, sleeping);
        let announced = if sleeping {
            Event::WillSleep {
                owner,
                boot: Boot(caller.boot),
            }
        } else {
            Event::Woke { owner }
        };
        let woken = forgotten.map(|owner| Event::Woke { owner });
        for event in woken.into_iter().chain([announced]) {
            let (_, effects) = self.step(event)?;
            self.apply(&export.core, effects)?;
        }
        Ok(())
    }

    /// Answered once everything up to `args.upto` is on disk and marked.
    pub(super) fn sync(
        &self,
        export: &Export,
        args: &wire::SyncArgs,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
    ) -> Result<wire::Answer<wire::Synced>> {
        let caller = self.caller(export, args.session, principal, from)?;
        let owner = caller.owner;
        let upto = Position(args.upto.seq.0);
        let (reply, effects) = self.step(Event::Sync { owner, upto })?;
        let answers = self.apply(&export.core, effects)?;
        let reply = answers
            .into_iter()
            .rfind(|(of, _)| *of == owner)
            .map_or(reply, |(_, reply)| reply);
        match reply {
            Reply::Synced { upto } => {
                let (applied, kept) = self.set_aside(export, owner)?;
                Ok(wire::Answer::Done(wire::Synced {
                    at: position(caller.boot, upto.0),
                    applied: wire::Seq(applied.0),
                    kept,
                }))
            }
            Reply::Failed {
                position: at,
                errno,
            } => Ok(wire::Answer::Failed {
                at: position(caller.boot, at.0),
                status: Status(errno),
            }),
            Reply::Wait | Reply::Flush { .. } => Err(DELAY),
            _ => Err(STALE),
        }
    }

    /// What `owner` is told is kept for its grants, counted at the change
    /// given: what its changes took is first set aside again, where much of it
    /// is spent and as far as there is room, and is on disk before the holder
    /// hears. With its log held, no change is between having run and being
    /// counted.
    fn set_aside(
        &self,
        export: &Export,
        owner: OwnerId,
    ) -> Result<(Position, wire::List<wire::Kept, { wire::GRANTS }>)> {
        let log = self.log_of(owner)?;
        let _running = log.lock()?;
        let free = export.volume.free_disk()?;
        let now = self.now();
        let (effects, applied, kept) = {
            let mut table = lock(&self.table)?;
            let grants = table.server.grants.iter();
            let numbers: Vec<GrantId> = grants
                .filter(|grant| grant.owner == owner)
                .map(|grant| grant.number)
                .collect();
            let mut proceed = Vec::new();
            for &number in &numbers {
                if low(left_of(&table.server.rooms, number)) {
                    proceed.extend(table.step(Event::Topped { number, free }, now).proceed);
                }
            }
            let server = &table.server;
            let applied = server.logs.iter().find(|log| log.owner == owner);
            let applied = applied.map_or(Position(0), |log| log.applied);
            let kept = numbers.iter().map(|&number| {
                let left = left_of(&server.rooms, number);
                wire::Kept {
                    grant: wire::GrantId(number.0),
                    blocks: left.blocks,
                    inodes: left.inodes,
                }
            });
            let kept = wire::List::new(kept.collect()).ok_or(SERVERFAULT)?;
            (Self::effects(&mut table, &proceed, true), applied, kept)
        };
        let written = self.keep_rooms_of(owner);
        // Also when that failed: the effects were taken from the table, and a
        // log whose flush is among them waits for it.
        let done = self.apply(&export.core, effects);
        written?;
        done?;
        Ok((applied, kept))
    }

    /// List the room a restart is to keep for `owner`'s grants in its mark,
    /// where it would give less: also what an earlier call raised and could
    /// not write.
    fn keep_rooms_of(&self, owner: OwnerId) -> Result<()> {
        let store = lock(&self.store)?;
        let rooms = self.rooms_of(owner, None)?;
        store.keep_rooms(owner, &rooms).map_err(|e| {
            report(format_args!("an owner's room not listed: {e}"));
            Status::from(e)
        })
    }

    /// Leave a flush of `owner`'s in the table, as a step of another thread
    /// does before that thread takes it.
    #[cfg(test)]
    pub(crate) fn leave_flush_for_test(&self, owner: OwnerId) -> Result<()> {
        let now = self.now();
        let upto = Position(0);
        lock(&self.table)?.step(Event::Sync { owner, upto }, now);
        Ok(())
    }

    /// What SYNC does before it answers, alone.
    #[cfg(test)]
    pub(crate) fn set_aside_for_test(&self, export: &Export, owner: OwnerId) -> Result<()> {
        self.set_aside(export, owner).map(|_told| ())
    }

    /// One step of the table and what it leaves to do.
    pub(super) fn step(&self, event: Event) -> Result<(Reply, Effects)> {
        let now = self.now();
        let mut table = lock(&self.table)?;
        let out = table.step(event, now);
        let effects = Self::effects(&mut table, &out.proceed, true);
        Ok((out.reply, effects))
    }
}

pub(super) fn position(boot: u64, seq: u64) -> wire::Position {
    wire::Position {
        boot: wire::Boot(boot),
        seq: wire::Seq(seq),
    }
}

impl super::Table {
    /// What `owner` said at HELLO, if the call of `client` comes on the
    /// connection it said it on; else STALE_CLIENT.
    fn peer_of(
        &self,
        owner: OwnerId,
        client: ClientId,
        principal: Principal,
        from: From,
    ) -> Result<&Peer> {
        self.peers
            .get(&owner)
            .filter(|peer| {
                peer.conn == from.conn && peer.client == client && peer.principal == principal
            })
            .ok_or(STALE_CLIENT)
    }

    /// `owner` said HELLO as `peer`; the connection it had before, if any, is
    /// returned to be closed. A connection is one owner's: an earlier one of
    /// this connection is no longer connected, and is among the silent.
    fn connected(&mut self, owner: OwnerId, peer: Peer, now: Millis) -> Option<Peer> {
        let conn = peer.conn;
        self.clients.insert(owner, peer.client);
        self.heard.insert(owner, now);
        // It says again what it is ready to give back.
        let theirs = self.server.grants.iter().filter(|g| g.owner == owner);
        for grant in theirs {
            self.waiting.remove(&grant.number);
        }
        let old = self.peers.insert(owner, peer).filter(|o| o.conn != conn);
        self.peers
            .retain(|other, peer| *other == owner || peer.conn != conn);
        old
    }

    /// Note that `owner` of the sandbox `by` sleeps or woke; the owner that
    /// no longer fits is returned to be woken.
    fn slept(&mut self, by: Principal, owner: OwnerId, sleeping: bool) -> Option<OwnerId> {
        let theirs = self.sleepers.entry(by).or_default();
        theirs.retain(|other| *other != owner);
        if sleeping {
            theirs.push(owner);
        }
        let forgotten = (theirs.len() > SLEEPERS)
            .then(|| theirs.drain(..1).next())
            .flatten();
        // A sandbox with none asleep leaves no entry behind.
        if theirs.is_empty() {
            self.sleepers.remove(&by);
        }
        forgotten
    }

    /// Where moves and removes are running.
    fn moving(&self) -> Vec<Node> {
        let claims = self.running.values().filter(|claim| claim.moves);
        claims.map(|claim| claim.node.clone()).collect()
    }
}
