//! APPLY: an owner's log, one change at a time, each with what the holder
//! decided the server does with it ([`wire::Redo`]).
use super::{
    Ownership,
    applied::Made,
    calls::{From, position},
    replay::touch,
};
use crate::{
    core::ObjectId,
    export::Export,
    status::{DELAY, DQUOT, NO_SPACE, SERVERFAULT, STALE},
    sync::lock,
    volume::{Lent, Placed, Placing},
    xdr::{Result, Status},
};
use glidenfs_kernels::ownership::{
    Boot, GrantId, Node, OwnerId, Position,
    redo::{self, Cause, Class, Reached, Redo},
    room::{Disk, takes},
    server::{Event, Reply},
};
use glidenfs_wire::owner as wire;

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

/// A change that stopped, and how far it got.
struct Stopped {
    status: Status,
    reached: Reached,
}

impl Stopped {
    /// What the machine's trouble is, or that it is none: the file system is
    /// full or over its quota, or the server has no memory or files left.
    fn cause(&self) -> Cause {
        match self.status {
            NO_SPACE | DQUOT | DELAY => Cause::Passing,
            _ => Cause::Final,
        }
    }
}

/// Stopped by something in the change: part of it may be done.
impl std::convert::From<Status> for Stopped {
    fn from(status: Status) -> Self {
        Self {
            status,
            reached: Reached::Part,
        }
    }
}

impl Ownership {
    /// The folder lent to the change at `seq` of `owner`'s log: only the next
    /// change of the log has one.
    fn lent_to_next(&self, owner: OwnerId, number: GrantId, seq: Position) -> Result<Option<Node>> {
        let table = lock(&self.table)?;
        let server = &table.server;
        let next = server
            .logs
            .iter()
            .any(|log| log.owner == owner && log.applied.0.checked_add(1) == Some(seq.0));
        Ok(server
            .grants
            .iter()
            .find(|grant| next && grant.number == number && grant.owner == owner)
            .map(|grant| grant.node.clone()))
    }

    /// A change the machine could not run yet is not taken: the holder sends
    /// it again, and it runs when the machine can.
    fn postponed(
        &self,
        export: &Export,
        owner: OwnerId,
        seq: Position,
        status: Status,
    ) -> Result<Ran> {
        let (_, effects) = self.step(Event::Postponed { owner, seq })?;
        self.apply(&export.core, effects)?;
        let mut table = lock(&self.table)?;
        table.stuck.insert(owner, (seq, status.0));
        table.postponed.bump(
            "owner_apply_postponed",
            &format_args!(
                "owner {:032x} position {}, errno {}",
                owner.0, seq.0, status.0
            ),
        );
        Err(DELAY)
    }

    /// A holder sent a change that takes more than its grant has left: one
    /// that keeps to what it was told never does.
    fn count_over_room(
        &self,
        owner: OwnerId,
        number: GrantId,
        seq: Position,
        took: Disk,
    ) -> Result<()> {
        lock(&self.table)?.over_room.bump(
            "owner_apply_over_room",
            &format_args!(
                "owner {:032x} position {}, grant {}: {} blocks, {} inodes",
                owner.0, seq.0, number.0, took.blocks, took.inodes
            ),
        );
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
        let log = self.log_of(owner)?;
        let mut made = self.current_log(&log, &caller, from)?;
        if !made.restored {
            export.volume.restore_kept(owner.0, &mut made)?;
        }
        let number = GrantId(args.grant.0);
        let seq = Position(args.at.seq.0);
        let class = class_of(&args.change);
        let folder = self.lent_to_next(owner, number, seq)?;
        let mut lent = folder.as_ref().map(|folder| Lent {
            core: &export.core,
            owners: self,
            folder,
            grant: number,
            owner: owner.0,
            made: &mut made,
            at: seq.0,
            time: args.time,
            redo: args.redo,
            moved: Vec::new(),
        });
        // Placed before the kernel is told: not knowing where a file is must
        // end nothing.
        let planned = match planned(export, lent.as_ref(), &args.change)? {
            Where::Unplaced => return Ok(Ran::Unplaced { at: args.at }),
            Where::Known(planned) => planned,
        };
        let took = takes(args.change.takes());
        let reply = self.start(export, owner, Boot(caller.boot), number, seq, took)?;
        let (seq, ran) = match reply {
            Reply::Apply { seq } => {
                let ran = match (lent.as_mut(), planned) {
                    (Some(lent), Some(planned)) => planned
                        .map_err(Stopped::from)
                        .and_then(|planned| self.run(export, lent, args, planned)),
                    _ => Err(Stopped::from(STALE)),
                };
                if let Err(stopped) = &ran
                    && redo::postpone(class, stopped.cause(), stopped.reached)
                {
                    return self.postponed(export, owner, seq, stopped.status);
                }
                (seq, ran.map_err(|stopped| stopped.status))
            }
            // Past its grant's room: it would write into another's. Not run,
            // and not tried again.
            Reply::NoRoom { seq } => {
                self.count_over_room(owner, number, seq, took)?;
                (seq, Err(NO_SPACE))
            }
            reply => return not_next(reply, caller.boot, again(&made, &args.change, seq)),
        };
        made.applied(seq);
        if let Err(status) = &ran {
            super::refusal::report_failed(owner, folder.as_ref(), seq.0, &args.change, *status);
            let stats = &self.account.stats;
            stats.error(super::refusal::op(&args.change), *status);
        }
        lock(&self.table)?.stuck.remove(&owner);
        let took = ran.is_ok().then_some((number, took));
        // What it took leaves its grant's room in the step that counts it run.
        let outcome = self.finished(export, owner, seq, &args.change, took, ran)?;
        Ok(outcome.booted(caller.boot))
    }

    /// Tell the kernel a change came: whether it is to run.
    fn start(
        &self,
        export: &Export,
        owner: OwnerId,
        boot: Boot,
        number: GrantId,
        seq: Position,
        took: Disk,
    ) -> Result<Reply> {
        let (reply, effects) = self.step(Event::Change {
            owner,
            boot,
            number,
            seq,
            took,
        })?;
        let saved = self.apply(&export.core, effects);
        // Noted as started and not run: the kernel must hear that it was not,
        // or every later change and the next boot wait for it for ever.
        if let (Reply::Apply { seq } | Reply::NoRoom { seq }, Err(status)) = (&reply, &saved) {
            self.postponed(export, owner, *seq, *status)?;
        }
        saved?;
        Ok(reply)
    }

    /// Tell the kernel the change ran, or could not.
    fn finished(
        &self,
        export: &Export,
        owner: OwnerId,
        seq: Position,
        change: &wire::Change<'_>,
        took: Option<(GrantId, Disk)>,
        ran: Result<Option<ObjectId>>,
    ) -> Result<Outcome> {
        if matches!(
            change,
            wire::Change::Rename { .. } | wire::Change::Remove { .. }
        ) {
            // A chain read before this is not granted.
            let mut table = lock(&self.table)?;
            table.moved = table.moved.saturating_add(1);
        }
        let errno = ran.as_ref().err().map(|status| status.0);
        let (_, effects) = self.step(Event::Finished {
            owner,
            seq,
            errno,
            took,
        })?;
        self.apply(&export.core, effects)?;
        let made = match *change {
            wire::Change::Create { id, .. } => Some(id),
            _ => None,
        };
        Ok(Outcome {
            seq,
            ran: ran.map(|object| made.zip(object)),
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
    ) -> std::result::Result<Option<ObjectId>, Stopped> {
        // Also one that turns out to be done or gone: the holder ends the batch
        // by what it sends, not by what ran (`redo::batches`).
        if redo::batches(decided(lent.redo))
            && let Some(touch) = touch(&args.change, |id| lent.made.get(id))
        {
            if lent.made.must_mark(&touch) {
                let before = Position(lent.at.saturating_sub(1));
                // Before the change: nothing of it is done if this fails, and
                // the batch is as it was.
                let marked = lock(&self.store)?.mark(OwnerId(lent.owner), before, None);
                if let Err(e) = marked {
                    crate::report::report(format_args!("an owner's mark not moved: {e}"));
                    return Err(Stopped {
                        status: <Status as std::convert::From<std::io::Error>>::from(e),
                        reached: Reached::Nothing,
                    });
                }
            }
            // It stays in the batch if it fails from here: it may have touched
            // its names.
            lent.made.joined(touch);
        }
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
        self.enact(export, lent, &args.change, placed)
    }

    /// What is held before a change, and the change.
    fn enact(
        &self,
        export: &Export,
        lent: &mut Lent<'_>,
        change: &wire::Change<'_>,
        mut placed: Placed,
    ) -> std::result::Result<Option<ObjectId>, Stopped> {
        let mut wrote = None;
        crate::watch::tell(&crate::watch::Fact::Ran {
            owner: lent.owner,
            seq: lent.at,
            makes: matches!(change, wire::Change::Create { .. }),
        });
        match change {
            // Held before the write, so that its write-out can fail.
            wire::Change::Write { data, .. } => {
                let (id, pin) = placed.first().ok_or(SERVERFAULT)?;
                wrote = Some((id, data.0.len()));
                let file = self.touching(OwnerId(lent.owner), id, lent.at, || {
                    export.volume.writer(pin)
                })?;
                placed.writes_to(file);
            }
            // Before the change: one that fails half way has dropped them too.
            wire::Change::Rename { .. }
            | wire::Change::Remove { .. }
            | wire::Change::Link { .. }
            | wire::Change::Drop { .. } => self.forget_kept(OwnerId(lent.owner))?,
            wire::Change::Create { .. }
            | wire::Change::Setattr { .. }
            | wire::Change::Skipped {} => {}
        }
        let ran = export.volume.enact(lent, change, placed);
        // Failed half way too: a plain client looks again at what was touched.
        export.core.made_outside(&std::mem::take(&mut lent.moved));
        let ran = ran?;
        if let Some((id, bytes)) = wrote {
            export.volume.account().unwritten().wrote(&id, bytes);
            crate::volume::hold_back(&export.volume, &export.core, Some(self));
        }
        Ok(ran)
    }
}

/// Where a change's objects are.
enum Where {
    /// One of them is not known.
    Unplaced,
    /// What is to be done with it; `None` with no folder lent.
    Known(Option<Result<Planned>>),
}

fn planned(export: &Export, lent: Option<&Lent<'_>>, change: &wire::Change<'_>) -> Result<Where> {
    let planned = match lent {
        None => None,
        Some(lent) if matches!(lent.redo, wire::Redo::Skip {}) => Some(Ok(Planned::Skip)),
        Some(lent) => match export.volume.place(lent, change) {
            Ok(Placing::Unplaced) => return Ok(Where::Unplaced),
            Ok(Placing::At(placed)) => Some(Ok(Planned::Run(placed))),
            Ok(Placing::Gone) => Some(Ok(Planned::Gone)),
            Err(DELAY) => return Err(DELAY),
            Err(e) => Some(Err(e)),
        },
    };
    Ok(Where::Known(planned))
}

/// The holder's decision, as the kernel names it.
fn decided(redo: wire::Redo<'_>) -> Redo {
    match redo {
        wire::Redo::Run {} => Redo::Run,
        wire::Redo::Skip {} => Redo::Skip,
        wire::Redo::Check { .. } => Redo::Check,
        wire::Redo::IfThere { .. } => Redo::RunIfThere,
    }
}

/// Whether running a change again ends as running it once.
fn class_of(change: &wire::Change<'_>) -> Class {
    match change {
        wire::Change::Write { .. } | wire::Change::Setattr { .. } | wire::Change::Skipped {} => {
            Class::Data
        }
        _ => Class::Names,
    }
}

/// A change that ran, before it is given its boot.
struct Outcome {
    seq: Position,
    ran: Result<Option<(wire::Made, ObjectId)>>,
}

impl Outcome {
    fn booted(self, boot: u64) -> Ran {
        let at = position(boot, self.seq.0);
        match self.ran {
            Ok(made) => Ran::Done { upto: at, made },
            Err(status) => Ran::Failed { at, status },
        }
    }
}

/// A create that ran is sent again by a holder that never read its handle: what
/// it made, for the answer to have it again.
fn again(made: &Made, change: &wire::Change<'_>, seq: Position) -> Option<(wire::Made, ObjectId)> {
    let wire::Change::Create { id, .. } = *change else {
        return None;
    };
    made.made_at(id.0, seq.0).map(|object| (id, object))
}

/// The answer to a change that is not the one to run.
fn not_next(reply: Reply, boot: u64, made: Option<(wire::Made, ObjectId)>) -> Result<Ran> {
    match reply {
        // Not the next: the holder sends from what is answered here.
        Reply::Position { upto } => Ok(Ran::Done {
            upto: position(boot, upto.0),
            made,
        }),
        Reply::Failed {
            position: at,
            errno,
        } => Ok(Ran::Failed {
            at: position(boot, at.0),
            status: Status(errno),
        }),
        Reply::Wait => Err(DELAY),
        _ => Err(STALE),
    }
}
