//! What the owner procedures do: HELLO, GRANT, RELEASE, SLEEP and WOKE. A call
//! is checked (connection, session, principal) before anything is looked at.
use super::{Effects, Ownership, Peer, Pusher};
use crate::{
    core::ObjectId,
    export::Export,
    status::{ACCESS, BAD_SESSION, DELAY, INVAL, SERVERFAULT, STALE},
    sync::lock,
    volume::Lent,
    xdr::{Result, Status},
};
use glidenfs_kernels::ownership::{
    Boot, CAP_BYTES, CAP_ENTRIES, GrantId, Node, OwnerId, Position, Principal,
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
        // Where nothing can be lent, plain requests need not say what they
        // touch.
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
                table.clients.insert(owner, client);
                table.heard.insert(owner, now);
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
            (out.reply, held, effects, old)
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
    pub(super) fn caller(
        &self,
        export: &Export,
        session: wire::SessionId,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
    ) -> Result<Caller> {
        let (client, principal) = Self::session(export, session, principal)?;
        let owner = from.owner.ok_or(STALE)?;
        let now = self.now();
        let mut table = lock(&self.table)?;
        table.heard.insert(owner, now);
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
        if !self.lends {
            return Ok(None);
        }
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
    ) -> Result<wire::Released> {
        let caller = self.caller(export, args.session, principal, from)?;
        let number = GrantId(args.grant.0);
        // Read while nobody else can change it. A grant that has gone already
        // answers with nothing.
        let mut changed = Vec::new();
        if let Ok(node) = self.lent(caller.owner, number) {
            let folder = export.volume.folder_at(&export.core, &node)?;
            changed.push(wire::Changed {
                fileid: node.last().ok_or(SERVERFAULT)?.0,
                change: export.core.change_of(folder),
            });
        }
        let (reply, effects) = self.step(Event::Release {
            owner: caller.owner,
            number,
        })?;
        self.apply(&export.core, effects)?;
        match reply {
            Reply::Released { .. } => Ok(wire::Released {
                changed: wire::List::new(changed).ok_or(SERVERFAULT)?,
            }),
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
        // Only the next change is placed: any other the kernel only answers.
        let folder = {
            let table = lock(&self.table)?;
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
        let mut lent = folder.as_ref().map(|folder| Lent {
            core: &export.core,
            owners: self,
            folder,
            owner: owner.0,
            made: &mut made,
            at: seq.0,
            time: args.time,
        });
        // Placed before the kernel is told: not knowing where a file is must
        // end nothing.
        let placed = match lent.as_ref() {
            Some(lent) => match export.volume.place(lent, &args.change) {
                Ok(None) => return Ok(Ran::Unplaced { at: args.at }),
                Err(DELAY) => return Err(DELAY),
                placed => placed.transpose(),
            },
            None => None,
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
        let ran = match (lent.as_mut(), placed) {
            (Some(lent), Some(placed)) => placed.and_then(|placed| {
                // Held before the write, so that its write-out can fail.
                if let wire::Change::Write { file, .. } = args.change {
                    let id = match file {
                        wire::Object::Held { handle } => export.volume.object_of(handle.0)?,
                        wire::Object::Created { id } => lent.made.get(id.0).ok_or(STALE)?,
                    };
                    self.touching(owner, id, seq.0, || export.volume.writer(&export.core, id))?;
                }
                export.volume.enact(lent, &args.change, placed)
            }),
            _ => Err(STALE),
        };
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
