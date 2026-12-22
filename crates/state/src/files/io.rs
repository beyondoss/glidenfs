//! READ, WRITE, SETATTR and COMMIT.
//!
//! A flush takes the writes finished when it starts, while none is running,
//! and their witness, and remembers the file's change value.
//! A COMMIT is answered by a flush that covers every write finished before it
//! arrived, or starts one.

use crate::holding::{Held, Named, Wants};
use crate::op::{Stable, StateId};
use crate::plan::{Done, ObjectKind, Work};
use crate::reply::{Res, Status};
use crate::reserve::{Claim, Resource};
use crate::session::{Next, Stage};
use crate::state::{Ctx, State};
use crate::types::{Key, Types};
use alloc::vec::Vec;
use glidenfs_kernels::{
    commit::{Batch, Target, observe, select},
    shares::Modes,
};

/// What a data operation asks of the file's opens and reservations.
#[derive(Clone, Copy)]
struct Access {
    stateid: StateId,
    /// Share access: 1 reads, 2 writes.
    mode: u32,
    /// No other I/O may run beside it.
    exclusive: bool,
}

impl<T: Types> State<T> {
    /// Queue for something that is waited for and never held.
    pub(crate) fn wait_for(&mut self, key: Key, claim: Claim<T>) {
        if let Some(req) = self.requests.get_mut(key) {
            self.reserved.wait(key, claim);
            req.queued = Vec::from([claim]);
        }
    }

    /// Give everything back and wait for the file's running flush. One
    /// already queued for it keeps its place: leaving and joining again would
    /// wake the others queued there, who would do the same and wake it, for
    /// ever.
    fn wait_for_flush(&mut self, ctx: &mut Ctx<T>, key: Key, file: T::Object) {
        let claim = Claim::shared(Resource::Flush(file));
        let waiting = self
            .requests
            .get(key)
            .is_some_and(|req| req.holds.is_empty() && req.queued == [claim]);
        if !waiting || cfg!(feature = "mut_wait_again_wakes") {
            self.release(ctx, key);
            self.wait_for(key, claim);
        }
    }

    /// Reserve every claim, or queue for all of them.
    pub(crate) fn acquire(&mut self, ctx: &mut Ctx<T>, key: Key, claims: &[Claim<T>]) -> bool {
        // What it waited for and no longer wants, like a flush that ended.
        if let Some(req) = self.requests.get_mut(key) {
            let (kept, stale): (Vec<_>, Vec<_>) = core::mem::take(&mut req.queued)
                .into_iter()
                .partition(|q| claims.iter().any(|c| c.resource == q.resource));
            req.queued = kept;
            let woken = self.reserved.leave(key, &stale);
            ctx.wake(woken.into_iter().filter(|k| *k != key));
        }
        let woken = self.reserved.acquire(key, claims);
        let Some(req) = self.requests.get_mut(key) else {
            return false;
        };
        req.queued.clear();
        match woken {
            Some(woken) => {
                req.holds.extend_from_slice(claims);
                ctx.wake(woken.into_iter().filter(|k| *k != key));
                true
            }
            None => {
                req.queued.extend_from_slice(claims);
                false
            }
        }
    }

    /// §9.1: I/O under an open or lock stateid needs the access of its open.
    /// I/O without state is checked against every deny mode, and reserves as
    /// an open would, so that a conflicting OPEN waits for it. Returns the
    /// open's descriptor.
    fn access(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        file: T::Object,
        want: Access,
    ) -> Result<Option<T::Fd>, Next<T>> {
        // §8.4.2.1: until every reclaim is in, a lock or share not yet
        // reclaimed could forbid this I/O, whatever stateid it carries.
        if self.book.waiting() && !cfg!(feature = "mut_grace_open_only") {
            return Err(Next::fail(Status::Grace));
        }
        let named = match self.resolve(key, want.stateid, file, Wants::Either) {
            Ok(named) => named,
            Err(status) => return Err(Next::fail(status)),
        };
        let resource = Resource::Object(file);
        let exclusive = want.exclusive;
        match named {
            Named::Anonymous => {
                if self.book.waiting() {
                    return Err(Next::fail(Status::Grace));
                }
                let claim = Claim {
                    resource,
                    exclusive,
                    share: Some((want.mode, 0)),
                };
                if !self.acquire(ctx, key, &[claim]) {
                    return Err(Next::Wait);
                }
                let modes = Modes {
                    access: want.mode,
                    deny: 0,
                };
                let holders = self.share_holders(file, modes, None);
                match self.clear(ctx, key, holders, Status::Locked, None) {
                    Some(next) => Err(next),
                    None => Ok(None),
                }
            }
            Named::Entry(id) => {
                let open = self.open_behind(id).and_then(|open| self.states.get(open));
                let fd = match open.map(|h| &h.held) {
                    Some(Held::Open { modes, fds, .. }) if modes.access & want.mode != 0 => {
                        fds.get(want.mode as usize - 1).cloned().flatten()
                    }
                    _ => return Err(Next::fail(Status::OpenMode)),
                };
                let claim = Claim {
                    resource,
                    exclusive,
                    share: None,
                };
                if !self.acquire(ctx, key, &[claim]) {
                    return Err(Next::Wait);
                }
                Ok(fd)
            }
        }
    }

    pub(crate) fn read(&mut self, ctx: &mut Ctx<T>, key: Key, stateid: StateId) -> Next<T> {
        let Some(file) = self.current(key) else {
            return Next::fail(Status::NoFileHandle);
        };
        let Some(pin) = self.nodes.get(file).map(|n| n.pin.clone()) else {
            return Next::fail(Status::Delay);
        };
        let want = Access {
            stateid,
            mode: 1,
            exclusive: false,
        };
        match self.access(ctx, key, file, want) {
            Ok(fd) => Next::Run(
                Stage::Applying([Some(file), None]),
                Work::Read { file, pin, fd },
            ),
            Err(next) => next,
        }
    }

    /// Every SETATTR. One that sets the size is a write (§18.30.3).
    pub(crate) fn set_attr(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        stateid: StateId,
        size: bool,
    ) -> Next<T> {
        let Some(object) = self.current(key) else {
            return Next::fail(Status::NoFileHandle);
        };
        let Some((pin, kind)) = self.nodes.get(object).map(|n| (n.pin.clone(), n.kind)) else {
            return Next::fail(Status::Delay);
        };
        let fd = if size {
            match kind {
                ObjectKind::File => {}
                ObjectKind::Directory => return Next::fail(Status::IsDir),
                _ => return Next::fail(Status::Inval),
            }
            let want = Access {
                stateid,
                mode: 2,
                exclusive: true,
            };
            match self.access(ctx, key, object, want) {
                Ok(fd) => fd,
                Err(next) => return next,
            }
        } else {
            if !self.acquire(ctx, key, &[Claim::exclusive(Resource::Object(object))]) {
                return Next::Wait;
            }
            None
        };
        if !self.can_change([object]) {
            return Next::fail(Status::Io);
        }
        Next::Run(
            Stage::Applying([Some(object), None]),
            Work::SetAttr {
                object,
                pin,
                fd,
                size,
            },
        )
    }

    pub(crate) fn write(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        stateid: StateId,
        stable: Stable,
    ) -> Next<T> {
        let Some(file) = self.current(key) else {
            return Next::fail(Status::NoFileHandle);
        };
        let Some(node) = self.nodes.get(file) else {
            return Next::fail(Status::Delay);
        };
        let (pin, witness, flushing) = (
            node.pin.clone(),
            node.witness.clone(),
            node.flush.flushing.is_some(),
        );
        // Without a witness to keep, the write is made stable.
        let no_room = witness.is_none() && self.witnesses >= self.limits.witnesses;
        let sync = stable == Stable::FileSync || node.detached || no_room;
        // A stable write drains the pending ones through their witness, which
        // a running flush has taken.
        if sync && flushing {
            self.wait_for_flush(ctx, key, file);
            return Next::Wait;
        }
        // The first write of a batch is alone, so that the witness is opened
        // before every write it has to speak for.
        let want = Access {
            stateid,
            mode: 2,
            exclusive: sync || witness.is_none(),
        };
        let fd = match self.access(ctx, key, file, want) {
            Ok(fd) => fd,
            Err(next) => return next,
        };
        if !self.can_change([file]) {
            return Next::fail(Status::Io);
        }
        // Faulty: write first, and open the witness for a later one.
        let opens = !sync && witness.is_none() && !cfg!(feature = "mut_witness_after_write");
        if opens {
            self.witnesses += 1;
        }
        let drain = witness.filter(|_| sync && !cfg!(feature = "mut_stable_skips_drain"));
        Next::Run(
            Stage::Writing { sync, opens },
            Work::Write {
                file,
                pin,
                fd,
                witness: opens,
                sync,
                drain,
            },
        )
    }

    pub(crate) fn wrote(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        (sync, opens): (bool, bool),
        done: Done<T>,
    ) -> Next<T> {
        let Some(file) = self.current(key) else {
            return Next::fail(Status::Io);
        };
        // `Err` says nothing changed. A failed flush, or a write of some
        // bytes, moved the file on.
        if !matches!(
            done,
            Done::Err | Done::Refused(_) | Done::Wrote { changed: false, .. }
        ) {
            self.bump(ctx, file);
        }
        let Done::Wrote {
            witness,
            synced,
            changed,
        } = done
        else {
            if opens {
                self.witnesses = self.witnesses.saturating_sub(1);
            }
            return Next::fail(match done {
                Done::Refused(status) => status,
                _ => Status::Io,
            });
        };
        // A witness nobody asked for, or one that speaks for no byte, is not
        // kept.
        let witness = match witness {
            Some(fd) if !opens || !changed && !cfg!(feature = "mut_empty_write_keeps_witness") => {
                ctx.out.retired.push(fd);
                None
            }
            other => other,
        };
        if opens && witness.is_none() {
            self.witnesses = self.witnesses.saturating_sub(1);
        }
        let Some(node) = self.nodes.get_mut(file) else {
            return Next::fail(Status::Io);
        };
        let committed = if sync || synced {
            // The plan flushed the pending writes through their witness too.
            if let Some(old) = node.witness.take() {
                node.flush.dirty = false;
                node.flush.taken = node.flush.taken.wrapping_add(1);
                ctx.out.retired.push(old);
                self.witnesses = self.witnesses.saturating_sub(1);
            }
            Stable::FileSync
        } else {
            if witness.is_some() {
                node.witness = witness;
            }
            if changed {
                node.flush.dirty = true;
            }
            Stable::Unstable
        };
        if self.failed {
            Next::fail(Status::Io)
        } else {
            Next::Done(Res::Written { committed })
        }
    }

    /// A COMMIT must cover the writes finished before it arrived.
    pub(crate) fn observe(&mut self, key: Key) -> Next<T> {
        let Some(file) = self.current(key) else {
            return Next::fail(Status::NoFileHandle);
        };
        let Some(node) = self.nodes.get(file) else {
            return Next::fail(Status::Delay);
        };
        match node.kind {
            ObjectKind::File => {}
            ObjectKind::Directory => return Next::fail(Status::IsDir),
            _ => return Next::fail(Status::Inval),
        }
        let flush = node.flush;
        // Any change since the flush began, to data or metadata, means a
        // COMMIT cannot share it.
        let generations = flush.flushing.map(|active| (active, node.change));
        let target = observe(flush.dirty, flush.taken, generations);
        // Faulty: take the running flush as covering, whenever it began.
        #[cfg(feature = "mut_commit_stale_flush")]
        let target = if flush.flushing.is_some() {
            Target::InFlight
        } else {
            target
        };
        Next::Again(Stage::CommitWait(target))
    }

    /// One flush per file at a time, and the writeback kernel decides what a
    /// COMMIT that waited still needs.
    ///
    /// RFC 8881 18.3.3: "The flushed data is that which was previously written
    /// with one or more WRITE operations that had the "committed" field of
    /// their results field set to UNSTABLE4."
    pub(crate) fn commit(&mut self, ctx: &mut Ctx<T>, key: Key, target: Target) -> Next<T> {
        let Some(file) = self.current(key) else {
            return Next::fail(Status::NoFileHandle);
        };
        let Some(node) = self.nodes.get(file) else {
            return Next::fail(Status::Delay);
        };
        let (pin, flush) = (node.pin.clone(), node.flush);
        if flush.flushing.is_some() {
            self.wait_for_flush(ctx, key, file);
            return Next::Wait;
        }
        let batch = select(target, flush.taken, flush.dirty);
        if batch == Batch::Covered {
            return Next::Done(Res::Ok);
        }
        // The batch is taken while no write runs, then the claim is given
        // back: the flush itself holds nothing, and writes go on beside it.
        #[cfg(not(feature = "mut_detach_beside_writes"))]
        if !self.acquire(ctx, key, &[Claim::exclusive(Resource::Object(file))]) {
            return Next::Wait;
        }
        let mut witness = None;
        if let Some(node) = self.nodes.get_mut(file) {
            if let Batch::Detach(next) = batch {
                witness = node.witness.take();
                node.flush.taken = next;
                node.flush.dirty = false;
            }
            node.flush.flushing = Some(node.change);
        }
        // Faulty: flush through a descriptor opened now.
        let through = witness
            .clone()
            .filter(|_| !cfg!(feature = "mut_flush_fresh_descriptor"));
        // The node names the flush before the claim goes, so whoever it wakes
        // sees one running.
        self.release(ctx, key);
        Next::Run(
            Stage::Flushing(witness),
            Work::Flush {
                file,
                pin,
                witness: through,
            },
        )
    }

    /// A failed flush fences the export in the same step that ends it.
    pub(crate) fn flushed(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        witness: Option<T::Fd>,
        done: Done<T>,
    ) -> Next<T> {
        let Some(file) = self.current(key) else {
            return Next::fail(Status::Io);
        };
        let ok = matches!(done, Done::Ok);
        // With no batch to lose, a descriptor that would not open is only this
        // COMMIT's failure.
        let refused = witness.is_none() && matches!(done, Done::Err);
        if let Some(node) = self.nodes.get_mut(file) {
            node.flush.flushing = None;
        }
        if let Some(witness) = witness {
            ctx.out.retired.push(witness);
            self.witnesses = self.witnesses.saturating_sub(1);
        }
        // The batch is detached and its witness spent: there is no second try.
        if !ok && !refused && !cfg!(feature = "mut_success_after_failed_flush") {
            self.fence(ctx);
        }
        self.wake(ctx, Resource::Flush(file));
        self.reap(&mut ctx.out, file);
        if ok && !self.failed {
            Next::Done(Res::Ok)
        } else {
            Next::fail(Status::Io)
        }
    }
}
