//! What the server does about owners without being asked: end the grace after a
//! restart, send again the recalls that were not answered, and end the owners
//! that have been silent too long (`ownership::expiry`). What the server had
//! stays; what a holder had not sent is lost, and every end is reported.
use super::{Ownership, replay::Names};
use crate::{core::Core, report::Counter, sync::lock, xdr::Result};
use crate::{core::ObjectId, export::Export};
#[cfg(test)]
use glidenfs_kernels::ownership::server::Cooled;
use glidenfs_kernels::ownership::{
    Millis, OwnerId,
    expiry::{Silent, expired},
    forgets,
    server::Event,
};
use glidenfs_state::ClientId;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Partial NAMES dropped for not being finished.
static NAMES_DROPPED: Counter = Counter::new();

/// One owner's hidden names, each with its file.
type Hidden = (OwnerId, Vec<(Vec<u8>, ObjectId)>);

impl Ownership {
    /// As if every lease of the grace after a restart had run out.
    #[cfg(test)]
    pub(crate) fn run_grace_out_for_test(&self) {
        if let Ok(mut table) = lock(&self.table) {
            table.server.lease = Millis(0);
        }
    }

    /// As if others had just contended for `node`, and would for ever.
    #[cfg(test)]
    pub(crate) fn contend_for_test(&self, node: glidenfs_kernels::ownership::Node) {
        if let Ok(mut table) = lock(&self.table) {
            table.server.cooled.push(Cooled {
                node,
                whole: true,
                until: Millis(u64::MAX),
            });
        }
    }

    /// As if others kept contending for `node` alone: what is below it can
    /// still be lent.
    #[cfg(test)]
    pub(crate) fn keep_from_lending_for_test(&self, node: glidenfs_kernels::ownership::Node) {
        if let Ok(mut table) = lock(&self.table) {
            table.server.cooled.push(Cooled {
                node,
                whole: false,
                until: Millis(u64::MAX),
            });
        }
    }

    /// Once a second.
    pub(crate) fn tick(&self, export: &Export) {
        let core = &export.core;
        if let Err(status) = self.sweep(export) {
            crate::report::report(format_args!("kept files not swept: {}", status.0));
        }
        if !self.watched() {
            return;
        }
        if let Err(status) = self.look_over(core) {
            crate::report::report(format_args!("owners not looked over: {}", status.0));
        }
        self.build_index(export, None);
    }

    /// Remove the hidden names of files nobody will ask for: their owner
    /// holds no grant, so has nothing left to adopt, and no open holds them.
    fn sweep(&self, export: &Export) -> Result<()> {
        {
            let mut table = lock(&self.table)?;
            if table.server.grace || !table.unswept {
                return Ok(());
            }
            table.unswept = false;
        }
        let swept = self.sweep_names(export, |_| Ok(()));
        if !matches!(swept, Ok(false)) {
            lock(&self.table)?.unswept = true;
        }
        swept.map(drop)
    }

    /// Whether a name that may go later is left. `reached` hears each owner
    /// as the sweep comes to it, with nothing locked: a test acts there.
    pub(crate) fn sweep_names(
        &self,
        export: &Export,
        mut reached: impl FnMut(OwnerId) -> Result<()>,
    ) -> Result<bool> {
        let kept = export.volume.kept_names()?;
        if kept.is_empty() {
            return Ok(false);
        }
        let mut owners: Vec<Hidden> = Vec::new();
        let mut at = HashMap::new();
        for (owner, name, object) in kept {
            let owner = OwnerId(owner);
            let next = owners.len();
            let index = *at.entry(owner).or_insert(next);
            if index == next {
                owners.push((owner, Vec::new()));
            }
            if let Some((_, files)) = owners.get_mut(index) {
                files.push((name, object));
            }
        }
        let mut left = false;
        for (owner, files) in owners {
            reached(owner)?;
            // Held so that no change or ADOPT of this owner's runs meanwhile.
            // Never waited for: this is the thread that accepts connections and
            // says the server lives, and a change may run for long. A busy owner
            // is looked at again in a second.
            let log = self.log_of(owner)?;
            let Some(mut made) = log.try_lock()? else {
                left = true;
                continue;
            };
            let (grace, holds) = {
                let table = lock(&self.table)?;
                let mut grants = table.server.grants.iter();
                (table.server.grace, grants.any(|grant| grant.owner == owner))
            };
            // Asked only now: with no grant and the log held, no more of this
            // owner's files can be handed over, so the answer stands. No
            // client has this id: every open and lock there is.
            let open: HashSet<ObjectId> = if holds {
                HashSet::new()
            } else {
                export
                    .core
                    .held_by_others(ClientId(0))
                    .into_iter()
                    .collect()
            };
            for (name, object) in files {
                if !forgets(grace, holds, open.contains(&object)) {
                    left = true;
                    continue;
                }
                export.volume.forget_kept(&name)?;
                made.unkept(object);
            }
        }
        Ok(left)
    }

    fn look_over(&self, core: &Core) -> Result<()> {
        self.end_grace(core)?;
        self.drop_stale_names()?;
        // Who has something here, and the client it speaks through: asked of
        // State once the table is unlocked.
        let owners: Vec<(OwnerId, Option<ClientId>, Millis)> = {
            let table = lock(&self.table)?;
            let grants = table.server.grants.iter().map(|grant| grant.owner);
            let logs = table.server.logs.iter().map(|log| log.owner);
            grants
                .chain(logs)
                .collect::<BTreeSet<OwnerId>>()
                .into_iter()
                .map(|owner| {
                    let client = table.peers.get(&owner).map(|peer| peer.client);
                    let heard = table.heard.get(&owner).copied().unwrap_or(Millis(0));
                    (owner, client, heard)
                })
                .collect()
        };
        let silent: Vec<Silent> = owners
            .into_iter()
            .filter(|(_, client, _)| client.is_none_or(|client| core.client_lapsed(client)))
            .map(|(owner, _, since)| Silent { owner, since })
            .collect();
        let now = self.now();
        let effects = {
            let mut table = lock(&self.table)?;
            let mut proceed = Vec::new();
            for owner in expired(&silent, now) {
                proceed.extend(table.step(Event::OwnerEnded { owner }, now).proceed);
            }
            Self::effects(&mut table, &proceed, true)
        };
        self.apply(core, effects)?;
        Ok(())
    }

    /// Drop the partial NAMES held for a lease: whoever still sends it is told
    /// its count is wrong, and starts again from the first page.
    fn drop_stale_names(&self) -> Result<()> {
        let now = self.now();
        let stale = {
            let table = lock(&self.table)?;
            table.held.stale(now, table.server.lease)
        };
        for owner in stale {
            // The log before the table. One that is busy waits a second.
            let log = self.log_of(owner)?;
            let Some(mut made) = log.try_lock()? else {
                continue;
            };
            // Asked again: it may have finished and begun anew meanwhile.
            let still = {
                let mut table = lock(&self.table)?;
                let lease = table.server.lease;
                let still = table.held.stale(now, lease).contains(&owner);
                if still {
                    table.held.release(owner);
                }
                still
            };
            if still {
                made.names = Names::default();
                NAMES_DROPPED.bump(
                    "owner_names_dropped",
                    &format_args!("owner {:032x}: not finished in a lease", owner.0),
                );
            }
        }
        Ok(())
    }
}
