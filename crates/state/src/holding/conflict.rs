//! Who stands in the way of a request, and whether they must give way.

use super::{Held, retire};
use crate::state::{Ctx, State};
use crate::types::{ClientId, Types};
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use glidenfs_kernels::{
    courtesy::{self, Action},
    grace::forfeit,
};

/// The answer to "these hold what I want".
pub(crate) enum Claimants {
    /// One of them has its lease: the request is refused because of it.
    Refuse(u64),
    /// This lapsed client's loss is not on disk yet.
    Record(ClientId),
    /// All have lapsed and are recorded: take these.
    Revoke(Vec<u64>),
}

impl<T: Types> State<T> {
    /// RFC 8881 §8.4.3: "locks associated with an expired lease do not prevent
    /// such a conflicting lock from being granted but MUST be revoked as
    /// necessary".
    pub(crate) fn claimants(&self, holders: impl IntoIterator<Item = u64>, now: u64) -> Claimants {
        let mut record = None;
        let mut lapsed = Vec::new();
        // Stops at the first live one, however many stand behind it.
        for id in holders {
            lapsed.push(id);
            let Some((client, c)) = self
                .states
                .get(id)
                .and_then(|h| Some((h.client, self.clients.get(h.client)?)))
            else {
                return Claimants::Refuse(id);
            };
            if courtesy::step(c.standing, courtesy::Event::Conflict, now).action != Action::Revoke {
                return Claimants::Refuse(id);
            }
            // Edge condition 1 of §8.4.3: the loser may not reclaim after a
            // restart, and that is on disk before anything is taken.
            if self.book.enabled() && forfeit(c.record) != c.record {
                record = Some(client);
            }
        }
        match record {
            Some(client) => Claimants::Record(client),
            _ => Claimants::Revoke(lapsed),
        }
    }

    /// Take from its client the open each entry stands under, with the lock
    /// states under it, keeping the stateids as revoked.
    ///
    /// A conflicting lock takes the whole open (§8.4.3 lets the server free
    /// more than the conflict needs). The Linux client tests and frees a
    /// revoked open stateid, but after SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED
    /// it forgets its lock stateids without a FREE_STATEID, so a lock state
    /// revoked alone would leave the flag set for ever.
    pub(crate) fn revoke(&mut self, ctx: &mut Ctx<T>, ids: &[u64]) {
        // Each client's states are passed over once, however many of its
        // holdings conflict.
        let opens: BTreeSet<u64> = ids.iter().filter_map(|&id| self.open_behind(id)).collect();
        let clients: BTreeSet<ClientId> = opens
            .iter()
            .filter_map(|open| self.states.get(*open).map(|h| h.client))
            .collect();
        let mut taken: Vec<(u64, Option<u64>)> = clients
            .into_iter()
            .flat_map(|client| self.of_client(client))
            .filter_map(|id| match self.states.get(id)?.held {
                Held::Lock { open } if opens.contains(&open) => Some((id, Some(open))),
                _ => None,
            })
            .collect();
        // A lock state goes before its open.
        taken.extend(opens.iter().map(|open| (*open, None)));
        for (id, under) in taken {
            self.unlock_all(id);
            if let Some(holding) = self.states.get_mut(id) {
                retire(&holding.held, &mut ctx.out.retired);
                let file = holding.file;
                let was = core::mem::replace(&mut holding.held, Held::Revoked { under });
                self.uncount(&was);
                self.count(&Held::Revoked { under });
                self.reap(&mut ctx.out, file);
            }
        }
    }
}
