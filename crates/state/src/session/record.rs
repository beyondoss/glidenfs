//! Recovery record writes that no request owns. Requests that need one wait
//! for it, and the client's own requests are told to wait while it runs.

use super::{Next, Stage};
use crate::plan::{Done, Owner, Work};
use crate::reply::{Res, Status};
use crate::reserve::{Claim, Resource};
use crate::state::{Ctx, State};
use crate::types::{ClientId, Key, Types};
use alloc::vec::Vec;
use glidenfs_kernels::grace::{Kind, forfeit};

/// A disk change to the record that is running. Anything else that needs the
/// record is told to wait.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Busy {
    /// A CREATE_SESSION's confirmation.
    Confirming,
    /// A request's deletion of the record.
    Forgetting,
    /// A write of this record, `None` deleting it, that no request owns.
    Writing(Option<Kind>),
}

impl<T: Types> State<T> {
    /// Start writing a client's record. One at a time per client, so the
    /// plans no request owns are bounded by the client table.
    pub(crate) fn write_record(&mut self, ctx: &mut Ctx<T>, client: ClientId, kind: Option<Kind>) {
        if let Some(c) = self.clients.get_mut(client)
            && c.busy.is_none()
        {
            c.busy = Some(Busy::Writing(kind));
            let work = Work::Record {
                client,
                owner: c.owner.clone(),
                verifier: c.verifier ^ u64::from(cfg!(feature = "mut_record_misnamed")),
                kind,
            };
            ctx.plan(work, Owner::Client(client));
        }
    }

    /// Wait for a record write of `client`, then run the operation again. The
    /// caller holds nothing.
    fn await_record(&mut self, key: Key, client: ClientId) -> Next<T> {
        self.wait_for(key, Claim::shared(Resource::Record(client)));
        self.stage(key, Stage::AwaitRecord);
        Next::Wait
    }

    pub(crate) fn write_record_first(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        client: ClientId,
        kind: Kind,
    ) -> Next<T> {
        self.write_record(ctx, client, Some(kind));
        self.await_record(key, client)
    }

    /// §8.4.3 edge condition 1: put the loss on disk before the state is given
    /// to another.
    pub(crate) fn record_first(&mut self, ctx: &mut Ctx<T>, key: Key, loser: ClientId) -> Next<T> {
        self.release(ctx, key);
        let lost = self.clients.get(loser).and_then(|c| forfeit(c.record));
        self.write_record(ctx, loser, lost);
        self.await_record(key, loser)
    }

    /// Delete a dead client's record, and its state with it.
    pub(crate) fn record_first_forget(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        client: ClientId,
    ) -> Next<T> {
        self.write_record(ctx, client, None);
        self.await_record(key, client)
    }

    /// A plan no request owns finished.
    pub(crate) fn client_finished(&mut self, ctx: &mut Ctx<T>, client: ClientId, done: Done<T>) {
        let Some(c) = self.clients.get_mut(client) else {
            return;
        };
        let Some(Busy::Writing(kind)) = c.busy else {
            return;
        };
        c.busy = None;
        let waiting: Vec<Key> = self.reserved.waiters(Resource::Record(client)).collect();
        if matches!(done, Done::Ok) {
            match kind {
                Some(_) => c.record = kind,
                None => self.withdraw(ctx, client),
            }
            ctx.wake(waiting);
        } else {
            // The client keeps its state: the next conflict tries again.
            let status = if self.failed {
                Status::Io
            } else {
                Status::Delay
            };
            for key in waiting {
                self.settle(ctx, key, Res::Failed(status));
            }
        }
    }
}
