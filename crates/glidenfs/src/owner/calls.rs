//! What the owner procedures do: HELLO, GRANT, NAMES, APPLY, SYNC, RELEASE,
//! SLEEP and WOKE. A call
//! is checked (connection, session, principal) before anything is looked at.
use super::{Effects, Ownership, Peer, Pusher, replay::NameChange};
use crate::{
    core::ObjectId,
    export::Export,
    status::{ACCESS, BAD_SESSION, DELAY, GRACE, INVAL, IO, SERVERFAULT, STALE},
    sync::lock,
    volume::{Lent, Placed, Placing, redo::Recovering},
    xdr::{Result, Status},
};
use glidenfs_kernels::ownership::{
<<<<<<< HEAD
    Boot, CAP_BYTES, CAP_ENTRIES, GrantId, Node, OwnerId, Position, Principal, overlaps,
    redo::{self, Class, Redo, Replay},
=======
    Boot, CAP_BYTES, CAP_ENTRIES, GrantId, Node, OwnerId, Position, Principal,
>>>>>>> origin/thin/server-owner
    server::{Event, Reply},
};
use glidenfs_state::{ClientId, SessionId};
use glidenfs_wire::owner as wire;
use std::sync::Arc;

/// What a grant sets aside: a holder's whole cap of unsent changes. Opens and
/// locks are what one client of State may hold.
const ROOM: wire::Room = wire::Room {
    opens: 1024,
    locks: 4096,
    blocks: CAP_BYTES / 4096,
    inodes: CAP_ENTRIES,
};

/// The connection a call came on.
#[derive(Clone, Copy)]
pub(super) struct From {
    pub conn: u64,
    /// The owner that said HELLO on it.
    pub owner: Option<OwnerId>,
}

/// The owner a call is for, checked.
struct Caller {
    owner: OwnerId,
    client: ClientId,
    principal: Principal,
    boot: u64,
}

/// What became of a HELLO.
pub(super) enum Greeting {
    Welcome {
        owner: OwnerId,
        applied: wire::Position,
        held: wire::List<wire::GrantId, { wire::GRANTS }>,
        /// The owner sends its names before it applies.
        restarted: bool,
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

/// What a change the kernel tells to run does.
enum Planned {
    Run(Placed),
    /// Nothing: it ran before the crash.
    Skip,
    /// Nothing: what it names was removed by a later change.
    Gone,
}

/// What became of an APPLY.
pub(super) enum Ran {
    /// Nothing was done: where a file is is not known.
    Unplaced {
        at: wire::Position,
    },
    Done {
        upto: wire::Position,
        made: Option<(wire::Made, ObjectId)>,
    },
    Failed {
        at: wire::Position,
        status: Status,
    },
}

/// An attested peer is the only kind of client that can be an owner.
fn attested(principal: &glidenfs_kernels::admission::Principal) -> Result<Principal> {
    match principal {
        glidenfs_kernels::admission::Principal::Peer(peer) => Ok(Principal(u64::from(*peer))),
        glidenfs_kernels::admission::Principal::Gss(_) => Err(ACCESS),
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
        self.watch()?;
        self.end_grace(&export.core)?;
        let now = self.now();
        let (reply, held, effects, old, restarted) = {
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
                old = table.peers.insert(owner, peer).filter(|o| o.conn != conn);
            }
            let held: Vec<wire::GrantId> = table
                .server
                .grants
                .iter()
                .filter(|grant| grant.owner == owner)
                .map(|grant| wire::GrantId(grant.number.0))
                .collect();
            let effects = Self::effects(&mut table, &out.proceed, true);
            let restarted = table.unreplayed.contains(&owner);
            (out.reply, held, effects, old, restarted)
        };
        self.apply(&export.core, effects)?;
        if let Some(old) = old {
            old.pusher.close();
        }
        match reply {
            Reply::Greeted { boot, upto } => Ok(Greeting::Welcome {
                owner,
                applied: position(boot.0, upto.0),
                held: wire::List::new(held).ok_or(SERVERFAULT)?,
                restarted,
            }),
            Reply::Unknown { .. } => Ok(Greeting::Unknown { owner }),
            Reply::Failed {
                position: at,
                errno,
            } => Ok(Greeting::Failed {
                at: position(args.at.boot.0, at.0),
                status: Status(errno),
            }),
            Reply::NotYours => Err(ACCESS),
            Reply::Wait | Reply::Flush { .. } => Err(DELAY),
            // An old boot, or an owner that is ending.
            _ => Err(STALE),
        }
    }

    /// The owner of this connection, if `session` is its client's.
    fn caller(
        &self,
        export: &Export,
        session: wire::SessionId,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
    ) -> Result<Caller> {
        let (client, principal) = Self::session(export, session, principal)?;
        let owner = from.owner.ok_or(STALE)?;
        let table = lock(&self.table)?;
        let peer = table.peers.get(&owner).ok_or(STALE)?;
        if peer.conn != from.conn || peer.client != client || peer.principal != principal {
            return Err(STALE);
        }
        Ok(Caller {
            owner,
            client,
            principal,
            boot: peer.boot,
        })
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
        self.end_grace(&export.core)?;
        let moved = lock(&self.table)?.moved;
        let chain = export.volume.folder_chain(&export.core, args.handle.0)?;
        let held = export.core.held_by_others(caller.client);
        // A file another client holds that cannot be placed may be anywhere:
        // its chain is empty.
        let held = export.volume.chains_of(&export.core, self, &held);
        let revoked = export.core.client_revoked(caller.client);
        let room = export.volume.promisable()?;
        let now = self.now();
        let (reply, effects) = {
            let mut table = lock(&self.table)?;
            // A chain read before a move that has since ended is stale.
            if table.moved != moved {
                return Ok(None);
            }
            let moving: Vec<Node> = table
                .running
                .values()
                .filter(|claim| claim.moves)
                .map(|claim| claim.node.clone())
                .collect();
            table.step(Event::Tick, now);
            let mut busy: Vec<Node> = table.running.values().map(|c| c.node.clone()).collect();
            busy.extend(held);
            let event = Event::Grant {
                owner: caller.owner,
                principal: caller.principal,
                boot: Boot(caller.boot),
                chain: chain.clone(),
                busy,
                moving,
                revoked,
                room,
            };
            let out = table.step(event, now);
            (out.reply, Self::effects(&mut table, &out.proceed, false))
        };
        self.apply(&export.core, effects)?;
        match reply {
            Reply::Granted {
                number,
                depth,
                upto,
            } => Ok(Some(wire::Granted {
                grant: wire::GrantId(number.0),
                applied: position(caller.boot, upto.0),
                node: wire::List::new(chain.iter().take(depth).map(|node| node.0).collect())
                    .ok_or(SERVERFAULT)?,
                room: ROOM,
            })),
            Reply::NotYours => Err(ACCESS),
            _ => Ok(None),
        }
    }

    pub(super) fn release(
        &self,
        export: &Export,
        args: &wire::ReleaseArgs,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
    ) -> Result<()> {
        let caller = self.caller(export, args.session, principal, from)?;
        let (reply, effects) = self.step(Event::Release {
            owner: caller.owner,
            number: GrantId(args.grant.0),
        })?;
        self.apply(&export.core, effects)?;
        match reply {
            Reply::Released { .. } => Ok(()),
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
        let (_, effects) = self.step(if sleeping {
            Event::WillSleep { owner }
        } else {
            Event::Woke { owner }
        })?;
        self.apply(&export.core, effects)?;
        Ok(())
    }

    /// Take a page of the names a holder sends after a restart. The last page
    /// looks up what they made and says where the repeat stands.
    pub(super) fn names(
        &self,
        export: &Export,
        args: &wire::NamesArgs<'_>,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
    ) -> Result<crate::volume::redo::Handles> {
        let caller = self.caller(export, args.session, principal, from)?;
        let owner = caller.owner;
        let lent: Vec<Node> = {
            let table = lock(&self.table)?;
            if !table.unreplayed.contains(&owner) {
                return Err(INVAL);
            }
            table
                .server
                .grants
                .iter()
                .filter(|grant| grant.owner == owner)
                .map(|grant| grant.node.clone())
                .collect()
        };
        let log = Arc::clone(lock(&self.applying)?.entry(owner).or_default());
        let mut made = lock(&log)?;
        if args.before == 0 {
            made.recovery = None;
            made.repeat = None;
        }
        made.names.page(args.before, &args.names)?;
        if !args.last {
            return Ok(Vec::new());
        }
        let entries = std::mem::take(&mut made.names).into_entries();
        if !made.restored {
            export.volume.restore_kept(owner.0, &mut made)?;
        }
        let mark = lock(&self.store)?.mark_of(owner).map_err(|e| {
            crate::report::report(format_args!("an owner's mark not read: {e}"));
            IO
        })?;
        let recovering = Recovering {
            core: &export.core,
            owners: self,
            owner: owner.0,
            lent: &lent,
        };
        let (recovery, handles) =
            export
                .volume
                .recover(&recovering, &entries, &mut made, mark.position)?;
        made.repeat = Some(recovery.from);
        made.recovery = Some(Arc::new(recovery));
        Ok(handles)
    }

    /// Run one change of the caller's log, if it is the next one.
    pub(super) fn change(
        &self,
        export: &Export,
        args: &wire::ApplyArgs<'_>,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
    ) -> Result<Ran> {
        let caller = self.caller(export, args.session, principal, from)?;
        if args.at.boot.0 != caller.boot {
            return Err(STALE);
        }
        let owner = caller.owner;
        let log = Arc::clone(lock(&self.applying)?.entry(owner).or_default());
        let mut made = lock(&log)?;
        if !made.restored {
            export.volume.restore_kept(owner.0, &mut made)?;
        }
        let number = GrantId(args.grant.0);
        let seq = Position(args.at.seq.0);
        // A change that cannot be read fails where it is placed.
        let names = NameChange::of(&args.change).ok().flatten();
        let class = match args.change {
            wire::Change::Write { .. } | wire::Change::Setattr { .. } => Class::Data,
            _ => Class::Names,
        };
        // Only the next change is placed: any other the kernel only answers.
        let folder = {
            let table = lock(&self.table)?;
            if made.recovery.is_none() && table.unreplayed.contains(&owner) {
                return Err(GRACE);
            }
            let server = &table.server;
            let next = server
                .logs
                .iter()
                .any(|log| log.owner == owner && log.applied.0.checked_add(1) == Some(seq.0));
            server
                .grants
                .iter()
                .find(|grant| next && grant.number == number && grant.owner == owner)
                .map(|grant| grant.node.clone())
        };
        let (after, redo) = match made.repeat {
            Some(repeat) => redo::step(repeat, class, seq),
            None => (Replay::Over, Redo::Run),
        };
        let recovery = made.recovery.clone();
        let mut lent = folder.as_ref().map(|folder| Lent {
            core: &export.core,
            owners: self,
            folder,
            owner: owner.0,
            made: &mut made,
            at: seq.0,
            time: args.time,
            recovery: recovery.as_deref(),
            redo,
        });
        // Placed before the kernel is told: not knowing where a file is must
        // end nothing.
        let planned = match lent.as_ref() {
            None => None,
            Some(_) if redo == Redo::Skip => Some(Ok(Planned::Skip)),
            Some(lent) => match export.volume.place(lent, &args.change) {
                Ok(Placing::Unplaced) => return Ok(Ran::Unplaced { at: args.at }),
                Ok(Placing::At(placed)) => Some(Ok(Planned::Run(placed))),
                Ok(Placing::Gone) => Some(Ok(Planned::Gone)),
                Err(DELAY) => return Err(DELAY),
                Err(e) => Some(Err(e)),
            },
        };
        let (reply, effects) = self.step(Event::Change {
            owner,
            boot: Boot(caller.boot),
            number,
            seq,
        })?;
        self.apply(&export.core, effects)?;
        let seq = match reply {
            Reply::Apply { seq } => seq,
            // Not the next: the holder sends from what is answered here.
            Reply::Position { upto } => {
                return Ok(Ran::Done {
                    upto: position(caller.boot, upto.0),
                    made: None,
                });
            }
            Reply::Failed {
                position: at,
                errno,
            } => {
                return Ok(Ran::Failed {
                    at: position(caller.boot, at.0),
                    status: Status(errno),
                });
            }
            Reply::Wait => return Err(DELAY),
            _ => return Err(STALE),
        };
        lock(&self.table)?.unreplayed.remove(&owner);
        let ran = match (lent.as_mut(), planned) {
            (Some(lent), Some(planned)) => {
                planned.and_then(|planned| self.run(export, lent, args, planned, names.as_ref()))
            }
            _ => Err(STALE),
        };
        if made.repeat.is_some() {
            made.repeat = Some(after);
        }
        if matches!(
            args.change,
            wire::Change::Rename { .. } | wire::Change::Remove { .. }
        ) {
            // A chain read before this is not granted.
            lock(&self.table)?.moved += 1;
        }
        let errno = ran.as_ref().err().map(|status| status.0);
        let (_, effects) = self.step(Event::Finished { owner, seq, errno })?;
        self.apply(&export.core, effects)?;
        let at = position(caller.boot, seq.0);
        Ok(match ran {
            Ok(object) => Ran::Done {
                upto: at,
                made: match args.change {
                    wire::Change::Create { id, .. } => object.map(|object| (id, object)),
                    _ => None,
                },
            },
            Err(status) => Ran::Failed { at, status },
        })
    }

    /// Carry out a change the kernel told to run. A name change that will
    /// touch the folder first moves the mark, if it does not fit in the batch
    /// after it.
    fn run(
        &self,
        export: &Export,
        lent: &mut Lent<'_>,
        args: &wire::ApplyArgs<'_>,
        planned: Planned,
        names: Option<&NameChange>,
    ) -> Result<Option<ObjectId>> {
        let placed = match planned {
            Planned::Run(placed) => placed,
            Planned::Gone => return Ok(None),
            Planned::Skip => {
                return Ok(match args.change {
                    wire::Change::Create { id, .. } => lent.made.get(id.0),
                    _ => None,
                });
            }
        };
        if let Some(names) = names {
            let touch = names.touch(|id| lent.made.get(id));
            if lent.made.batch(touch) {
                let before = Position(lent.at - 1);
                lock(&self.store)?
                    .mark(OwnerId(lent.owner), before, false)
                    .map_err(|e| {
                        crate::report::report(format_args!("an owner's mark not moved: {e}"));
                        IO
                    })?;
            }
        }
        export.volume.enact(lent, &args.change, placed)
    }

    /// Answered once everything up to `args.upto` is on disk and marked.
    pub(super) fn sync(
        &self,
        export: &Export,
        args: &wire::SyncArgs,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
    ) -> Result<wire::Answer<wire::Position>> {
        let caller = self.caller(export, args.session, principal, from)?;
        let owner = caller.owner;
        if let Some(log) = lock(&self.applying)?.get(&owner) {
            lock(log)?.known(args.known.0);
        }
        let upto = Position(args.upto.seq.0);
        let (reply, effects) = self.step(Event::Sync { owner, upto })?;
        let answers = self.apply(&export.core, effects)?;
        let reply = answers
            .into_iter()
            .rfind(|(of, _)| *of == owner)
            .map_or(reply, |(_, reply)| reply);
        match reply {
            Reply::Synced { upto } => Ok(wire::Answer::Done(position(caller.boot, upto.0))),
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

    /// One step of the table and what it leaves to do.
    fn step(&self, event: Event) -> Result<(Reply, Effects)> {
        let now = self.now();
        let mut table = lock(&self.table)?;
        let out = table.step(event, now);
        let effects = Self::effects(&mut table, &out.proceed, true);
        Ok((out.reply, effects))
    }
}

fn position(boot: u64, seq: u64) -> wire::Position {
    wire::Position {
        boot: wire::Boot(boot),
        seq: wire::Seq(seq),
    }
}
