//! Who stands in the way of a request, and whether they must give way.

use super::{Held, retire};
use crate::state::{Ctx, State};
use crate::types::{ClientId, Types};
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
    pub(crate) fn claimants(&self, holders: Vec<u64>, now: u64) -> Claimants {
        let mut record = None;
        for &id in &holders {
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
            Some(client) if !cfg!(feature = "mut_give_before_record") => Claimants::Record(client),
            _ => Claimants::Revoke(holders),
        }
    }

    /// Take each entry from its client, keeping the stateid as revoked. An
    /// open takes the lock states under it.
    pub(crate) fn revoke(&mut self, ctx: &mut Ctx<T>, ids: Vec<u64>) {
        for id in ids {
            let Some(holding) = self.states.get(id) else {
                continue;
            };
            let under: Vec<u64> = self
                .of_client(holding.client)
                .into_iter()
                .filter(|other| {
                    matches!(self.states.get(*other), Some(h) if matches!(h.held, Held::Lock { open } if open == id))
                })
                .collect();
            for id in under.into_iter().chain([id]) {
                #[cfg(feature = "mut_revoke_forgets")]
                {
                    self.discard(id, &mut ctx.out);
                    continue;
                }
                #[allow(unreachable_code)]
                {
                    self.unlock_all(id);
                    if let Some(holding) = self.states.get_mut(id) {
                        retire(&holding.held, &mut ctx.out.retired);
                        let file = holding.file;
                        let counted = !cfg!(feature = "mut_revoked_uncounted");
                        if counted && !matches!(holding.held, Held::Revoked) {
                            self.revoked = self.revoked.saturating_add(1);
                        }
                        holding.held = Held::Revoked;
                        self.reap(&mut ctx.out, file);
                    }
                }
            }
        }
    }
}
