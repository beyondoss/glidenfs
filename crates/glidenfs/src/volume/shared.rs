//! The volume's side of `core`: the name State knows a file by, the call that
//! runs one operation with its disk work, and what State asks back.
use super::*;
use crate::core::Server;
use crate::status::SERVERFAULT;
use glidenfs_state::{Limit, Limits};

/// The `disk` of an operation that plans nothing.
pub(super) fn no_work(_: Work<Server>) -> execute::Outcome {
    Err(SERVERFAULT.into())
}

impl Files<'_> {
    /// Run one operation on shared state, doing its disk work with `disk`. An
    /// error of `disk` is the operation's status, in place of the general one
    /// State would answer; the first is the cause.
    pub(super) fn run(
        &self,
        op: Op<Server>,
        mut disk: impl FnMut(Work<Server>) -> execute::Outcome,
    ) -> Result<Res<Server>> {
        let mut own = None;
        let uncached = self.must_not_wait.as_ref();
        let result = self.core.run(self.running, op, uncached, &mut |work| {
            #[cfg(test)]
            if matches!(work, Work::Write { sync: true, .. }) {
                crate::nfs::seam::slow(self.running.client(), None, true);
            }
            disk(work).unwrap_or_else(|failure| {
                own.get_or_insert(failure.status);
                failure.done
            })
        });
        result.map_err(|status| own.unwrap_or(status))
    }
}

impl Volume {
    /// The recovery records, for `Core::new`, which keeps them from then on.
    pub(crate) fn take_records(&mut self) -> Option<records::Records> {
        self.records.take()
    }

    /// The limits of this export's State.
    pub(crate) fn limits(&self) -> Limits {
        // A LOCK needs an OPEN, so the lock-owners share the table the
        // opens are bounded in.
        let export = Limits::export();
        let states = self.open_limit + export.lock_states;
        // Bytes never bind here: the counts are the descriptor budget's.
        let counted = |count: usize| Limit {
            count,
            bytes: count.saturating_mul(1024),
            share: count,
        };
        Limits {
            states: Limit {
                count: states,
                bytes: states.saturating_mul(glidenfs_state::MAX_OWNER),
                share: states,
            },
            opens: self.open_limit,
            handles: counted(self.table),
            cold: counted(self.names),
            witnesses: execute::SHAPE.ceiling,
            ..export
        }
    }
}
