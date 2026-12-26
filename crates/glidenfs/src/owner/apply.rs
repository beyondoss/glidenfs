//! NAMES and APPLY: an owner's log, one change at a time, and after a restart
//! its names first.
use super::{
    Ownership,
    applied::{Made, Recovery},
    calls::{From, attested, position},
    replay::{NameChange, Names},
};
use crate::{
    core::ObjectId,
    export::Export,
    report::Counter,
    status::{DELAY, DQUOT, GRACE, INVAL, IO, NO_SPACE, SERVERFAULT, STALE},
    sync::lock,
    volume::{Lent, Placed, Placing, redo::Handles, redo::Recovering},
    xdr::{Result, Status},
};
use glidenfs_kernels::ownership::{
    Boot, GrantId, Millis, Node, OwnerId, Position, Principal,
    redo::{self, Cause, Class, Reached, Redo, Replay},
    room::{Disk, takes},
    server::{Event, Reply},
};
use glidenfs_wire::owner as wire;
use std::{collections::BTreeMap, sync::Arc};

/// First pages of NAMES told to wait for others to finish.
static NAMES_PUT_OFF: Counter = Counter::new();
/// CREATEs and first pages of NAMES told to wait: their sandbox or the export
/// holds all the creates it may that no SYNC has named as known.
static TOLD_PUT_OFF: Counter = Counter::new();
/// NAMES that name a position no holder's log reaches.
static NAMES_TOO_FAR: Counter = Counter::new();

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

/// Where one change of a log falls.
struct Turn {
    /// The folder lent to it: only the next change of the log has one.
    folder: Option<Node>,
    /// What the names said, while the repeat lasts.
    recovery: Option<Arc<Recovery>>,
    redo: Redo,
    /// Where the repeat stands after it.
    after: Replay,
}

impl Ownership {
    /// Take a page of the names a holder sends after a restart. The last page
    /// looks up what they made and says where the repeat stands.
    pub(super) fn names(
        &self,
        export: &Export,
        args: &wire::NamesArgs<'_>,
        principal: &glidenfs_kernels::admission::Principal,
        from: From,
    ) -> Result<Handles> {
        let caller = self.caller(export, args.session, principal, from)?;
        let owner = caller.owner;
        let lent: Vec<(GrantId, Node)> = {
            let table = lock(&self.table)?;
            if !table.server.replaying(owner) {
                return Err(INVAL);
            }
            table
                .server
                .grants
                .iter()
                .filter(|grant| grant.owner == owner)
                .map(|grant| (grant.number, grant.node.clone()))
                .collect()
        };
        let log = self.log_of(owner)?;
        let mut made = self.current_log(&log, &caller, from)?;
        made.charged_to(&self.told, attested(principal)?);
        // Held for as long as the names, or what is made of them, are in
        // memory: all but a first page that is also the last and names
        // nothing. Asked before anything is changed.
        if !args.last || (args.before == 0 && !args.names.is_empty()) {
            let sandbox = attested(principal)?;
            if args.before == 0 && !self.told.may_name(sandbox)? {
                return Err(put_off(owner));
            }
            let now = self.now();
            if !lock(&self.table)?.claim_names(owner, sandbox, now) {
                NAMES_PUT_OFF.bump(
                    "owner_names_over_budget",
                    &format_args!("owner {:032x}", owner.0),
                );
                return Err(DELAY);
            }
        }
        // Sent from the start: what was made of them before counts no more.
        if args.before == 0 {
            let now = self.now();
            lock(&self.table)?.drop_replay(owner, now);
        }
        // Out of the table while the page is read, so that none of that is done
        // under its lock. One whose slot was taken back finds nothing here, and
        // is told its count is wrong.
        let mut names = lock(&self.table)?
            .partial
            .remove(&owner)
            .unwrap_or_default();
        let taken = names.page(args.before, &args.names);
        if !args.last || taken.is_err() {
            self.keep_names(owner, names)?;
            return taken.map(|()| Vec::new());
        }
        // The entries are in memory until the lookups return, however long the
        // disk takes, and the slot is theirs as long. A later page whose slot
        // was taken back while it was read is dropped, as `keep_names` does.
        if args.before != 0 || !args.names.is_empty() {
            let now = self.now();
            let mut table = lock(&self.table)?;
            let lease = table.server.lease;
            if !table.held.work(owner, now, lease) {
                return Err(if args.before == 0 { DELAY } else { INVAL });
            }
        }
        let entries = names.into_entries();
        crate::seam::during_recovery();
        let looked = self.recover_names(export, owner, caller.end, &lent, &entries, &mut made);
        drop(entries);
        self.looked(owner, &mut made, looked)
    }

    /// The names are looked up: the repeat is under way, and its owner keeps
    /// its slot for it, unless there is nothing to repeat or the lookup failed.
    fn looked(
        &self,
        owner: OwnerId,
        made: &mut Made,
        looked: Result<(Recovery, Handles)>,
    ) -> Result<Handles> {
        let now = self.now();
        let mut table = lock(&self.table)?;
        let (recovery, handles) = match looked {
            Ok(looked) => looked,
            Err(e) => {
                table.held.release(owner);
                return Err(e);
            }
        };
        let repeat = redo::ran(recovery.from, table.applied(owner));
        table.step(Event::Named { owner }, now);
        made.repeat = Some(repeat);
        if repeat == Replay::Over {
            table.replays.remove(&owner);
            table.held.release(owner);
        } else {
            table.replays.insert(owner, Arc::new(recovery));
            table.held.renew(owner, now);
        }
        Ok(handles)
    }

    /// A change of a repeat ran, or ended the owner's log: the slot goes on for
    /// another lease, or what the repeat keeps is dropped.
    fn repeated(&self, owner: OwnerId, repeat: Replay, failed: bool) -> Result<()> {
        let now = self.now();
        let mut table = lock(&self.table)?;
        if failed || repeat == Replay::Over {
            if table.replays.remove(&owner).is_some() {
                table.held.release(owner);
            }
        } else if table.replays.contains_key(&owner) {
            table.held.renew(owner, now);
        }
        Ok(())
    }

    /// Put back the partial NAMES of `owner`, unless its slot is gone.
    fn keep_names(&self, owner: OwnerId, names: Names) -> Result<()> {
        let mut table = lock(&self.table)?;
        if table.held.held().iter().any(|turn| turn.owner == owner) {
            table.partial.insert(owner, names);
        }
        Ok(())
    }

    /// Look up what the log of `owner`, which ends at `end`, names and made.
    fn recover_names(
        &self,
        export: &Export,
        owner: OwnerId,
        end: u64,
        lent: &[(GrantId, Node)],
        entries: &BTreeMap<u64, NameChange>,
        made: &mut Made,
    ) -> Result<(Recovery, Handles)> {
        if !made.restored {
            export.volume.restore_kept(owner.0, made)?;
        }
        // Before anything is repeated: what the mark says past the holder's log
        // is of changes that are gone.
        let mark = lock(&self.store)?
            .mark_within(owner, Position(end))
            .map_err(|e| {
                crate::report::report(format_args!("an owner's mark not read: {e}"));
                IO
            })?;
        if let Some(last) = entries.keys().next_back() {
            let applied = lock(&self.table)?.applied(owner);
            if !redo::names_within(Position(*last), mark.position, applied) {
                NAMES_TOO_FAR.bump(
                    "owner_names_too_far",
                    &format_args!("owner {:032x}: position {last}", owner.0),
                );
                return Err(INVAL);
            }
        }
        let recovering = Recovering {
            core: &export.core,
            owners: self,
            owner: owner.0,
            lent,
        };
        export
            .volume
            .recover(&recovering, entries, made, mark.position)
    }

    fn turn(
        &self,
        owner: OwnerId,
        number: GrantId,
        seq: Position,
        class: Class,
        made: &Made,
    ) -> Result<Turn> {
        let table = lock(&self.table)?;
        // Asked before anything is placed; the kernel refuses the change too,
        // for one whose names are dropped from here on.
        if table.server.wants_names(owner) {
            return Err(GRACE);
        }
        let recovery = table.replays.get(&owner).map(Arc::clone);
        let server = &table.server;
        let next = server
            .logs
            .iter()
            .any(|log| log.owner == owner && log.applied.0.checked_add(1) == Some(seq.0));
        let folder = server
            .grants
            .iter()
            .find(|grant| next && grant.number == number && grant.owner == owner)
            .map(|grant| grant.node.clone());
        let (after, redo) = match made.repeat {
            Some(repeat) => redo::step(repeat, class, seq),
            None => (Replay::Over, Redo::Run),
        };
        Ok(Turn {
            folder,
            recovery,
            redo,
            after,
        })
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
        let sandbox = attested(principal)?;
        self.open_log(export, owner, sandbox, &mut made)?;
        let number = GrantId(args.grant.0);
        let seq = Position(args.at.seq.0);
        let (names, class) = kind_of(&args.change);
        let turn = self.turn(owner, number, seq, class, &made)?;
        self.admit_create(owner, sandbox, &turn, &args.change, &made)?;
        let mut lent = turn.folder.as_ref().map(|folder| Lent {
            core: &export.core,
            owners: self,
            folder,
            grant: number,
            owner: owner.0,
            made: &mut made,
            at: seq.0,
            time: args.time,
            recovery: turn.recovery.as_deref(),
            redo: turn.redo,
            moved: Vec::new(),
        });
        // Placed before the kernel is told: not knowing where a file is must
        // end nothing.
        let planned = match planned(export, turn.redo, lent.as_ref(), &args.change)? {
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
                        .and_then(|planned| self.run(export, lent, args, planned, names.as_ref())),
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
        made.repeat = made.repeat.map(|_| redo::ran(turn.after, seq));
        if let Err(status) = &ran {
            let folder = turn.folder.as_ref();
            super::refusal::report_failed(owner, folder, seq.0, &args.change, *status);
        }
        lock(&self.table)?.stuck.remove(&owner);
        let took = ran.is_ok().then_some((number, took));
        // What it took leaves its grant's room in the step that counts it run.
        let failed = ran.is_err();
        let outcome = self.finished(export, owner, seq, &args.change, took, ran)?;
        if let Some(repeat) = made.repeat {
            self.repeated(owner, repeat, failed)?;
        }
        Ok(outcome.booted(caller.boot))
    }

    /// What a log needs before a change: where its creates are counted, and
    /// the files an earlier instance kept for it.
    fn open_log(
        &self,
        export: &Export,
        owner: OwnerId,
        sandbox: Principal,
        made: &mut Made,
    ) -> Result<()> {
        made.charged_to(&self.told, sandbox);
        if !made.restored {
            export.volume.restore_kept(owner.0, made)?;
        }
        Ok(())
    }

    /// A CREATE that would run and be told apart past a budget is not taken:
    /// the holder sends it again, once a SYNC has named some as known.
    fn admit_create(
        &self,
        owner: OwnerId,
        sandbox: Principal,
        turn: &Turn,
        change: &wire::Change<'_>,
        made: &Made,
    ) -> Result<()> {
        let wire::Change::Create { id, .. } = *change else {
            return Ok(());
        };
        // Not the next, or nothing new would be put in.
        if turn.folder.is_none() || turn.redo == Redo::Skip || made.get(id.0).is_some() {
            return Ok(());
        }
        if self.told.may_tell(made.told(), sandbox)? {
            return Ok(());
        }
        Err(put_off(owner))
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
            lock(&self.table)?.moved += 1;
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
        names: Option<&NameChange>,
    ) -> std::result::Result<Option<ObjectId>, Stopped> {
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
            if lent.made.must_mark(&touch) {
                let before = Position(lent.at - 1);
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
        match change {
            // Held before the write, so that its write-out can fail.
            wire::Change::Write { .. } => {
                let (id, pin) = placed.first().ok_or(SERVERFAULT)?;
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
        Ok(ran?)
    }
}

fn put_off(owner: OwnerId) -> Status {
    TOLD_PUT_OFF.bump(
        "owner_creates_over_budget",
        &format_args!("owner {:032x}", owner.0),
    );
    DELAY
}

/// Where a change's objects are.
enum Where {
    /// One of them is not known.
    Unplaced,
    /// What is to be done with it; `None` with no folder lent.
    Known(Option<Result<Planned>>),
}

fn planned(
    export: &Export,
    redo: Redo,
    lent: Option<&Lent<'_>>,
    change: &wire::Change<'_>,
) -> Result<Where> {
    let planned = match lent {
        None => None,
        Some(_) if redo == Redo::Skip => Some(Ok(Planned::Skip)),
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

/// What a change takes and leaves by name, and how it is run again. One that
/// cannot be read fails where it is placed.
fn kind_of(change: &wire::Change<'_>) -> (Option<NameChange>, Class) {
    let class = match change {
        wire::Change::Write { .. } | wire::Change::Setattr { .. } | wire::Change::Skipped {} => {
            Class::Data
        }
        _ => Class::Names,
    };
    (NameChange::of(change).ok().flatten(), class)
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
        Reply::NamesWanted => Err(GRACE),
        _ => Err(STALE),
    }
}

impl super::Table {
    /// How much of `owner`'s log has run.
    fn applied(&self, owner: OwnerId) -> Position {
        let log = self.server.logs.iter().find(|log| log.owner == owner);
        log.map_or(Position(0), |log| log.applied)
    }

    /// Whether `owner`, of `sandbox`, has a slot for its names. One that has
    /// to wait, whatever for, is forgiven for a bounded time, and the kernel
    /// hears of it.
    fn claim_names(&mut self, owner: OwnerId, sandbox: Principal, now: Millis) -> bool {
        let claimed = self.held.claim(owner, sandbox, now, self.server.lease);
        if !claimed && self.held.forgive(owner, now, self.server.lease) {
            self.step(Event::Queued { owner }, now);
        }
        claimed
    }

    /// What was made of `owner`'s names is dropped, and they are wanted again.
    pub(super) fn drop_replay(&mut self, owner: OwnerId, now: Millis) {
        self.replays.remove(&owner);
        self.step(Event::Dropped { owner }, now);
    }
}
