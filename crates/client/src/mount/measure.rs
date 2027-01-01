//! For an operator: what a mount's owners hold now. None is waited for.
use super::{Mount, own::now};
use crate::{
    fuse::On,
    metrics::{Cause, Now, Part, Stats, What},
};
use glidenfs_kernels::ownership::Position;
use std::time::Duration;

impl Mount {
    /// What is counted as it serves.
    pub(crate) fn stats(&self) -> &Stats {
        &self.client.stats
    }

    /// What it holds and waits for now; a part that is busy is said to be
    /// unread.
    pub(crate) fn measure(&self, now: &Now) {
        self.client.measure(now);
        match self.calls.get().and_then(crate::fuse::Calls::count) {
            Some(counted) => {
                for (on, (count, oldest)) in On::ALL.into_iter().zip(counted) {
                    if let Some(in_flight) = now.in_flight.of(on) {
                        in_flight.set(count);
                    }
                    if let Some(age) = now.oldest_call.of(on) {
                        age.set(oldest.map(|began| began.elapsed()));
                    }
                }
            }
            None => now.unread(Part::Calls),
        }
        if self.measure_lent(now).is_none() {
            now.unread(Part::Lending);
        }
    }

    fn measure_lent(&self, now: &Now) -> Option<()> {
        // Found under the state, read and checked outside it.
        let first = {
            let state = self.owner.try_state()?;
            let holder = state.owned.holder();
            now.grants.set(holder.grants.len());
            let asked = holder.grants.iter().filter(|g| g.recalled.is_some());
            now.asked.set(asked.count());
            for (cause, count) in [
                (Cause::OpensRoom, holder.given.opens_room),
                (Cause::OtherRoom, holder.given.other_room),
                (Cause::OwnCall, holder.given.own_call),
                (Cause::Recall, holder.given.server),
            ] {
                if let Some(given) = now.given_back.of(cause) {
                    given.set(count);
                }
            }
            now.unsent_entries.set(holder.entries.len());
            now.unsent_bytes.set(holder.bytes);
            now.lost.set(holder.losses);
            let entries = u64::try_from(holder.entries.len()).unwrap_or(u64::MAX);
            for (what, used, limit) in [
                (What::Entries, entries, holder.cap_entries),
                (What::Bytes, holder.bytes, holder.cap_bytes),
            ] {
                if let (Some(a), Some(b)) = (now.used.of(what), now.limit.of(what)) {
                    a.set(used);
                    b.set(limit);
                }
            }
            if holder.entries.is_empty() {
                now.oldest_unsent.set(None);
                return Some(());
            }
            let next = Position(holder.base.0.saturating_add(1));
            state.owned.locate(next).ok()??
        };
        let entry = first.read().ok()?;
        let (made, _) = entry.change().ok()?;
        let age = |of: glidenfs_wire::attr::Time| Duration::new(of.seconds, of.nanos);
        now.oldest_unsent
            .set(Some(age(self::now()).saturating_sub(age(made))));
        Some(())
    }
}
