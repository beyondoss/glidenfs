//! What the server does about owners without being asked: end the grace after a
//! restart, send again the recalls that were not answered, and end the owners
//! that have been silent too long (`ownership::expiry`). What the server had
//! stays; what a holder had not sent is lost, and every end is reported.
use super::Ownership;
use crate::{core::Core, sync::lock, xdr::Result};
#[cfg(test)]
use glidenfs_kernels::ownership::server::Cooled;
use glidenfs_kernels::ownership::{
    Millis, OwnerId,
    expiry::{Silent, expired},
    server::Event,
};
use glidenfs_state::ClientId;
use std::collections::BTreeSet;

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
                until: Millis(u64::MAX),
            });
        }
    }

    /// Once a second.
    pub(crate) fn tick(&self, core: &Core) {
        if !self.watched() {
            return;
        }
        if let Err(status) = self.look_over(core) {
            crate::report::report(format_args!("owners not looked over: {}", status.0));
        }
    }

    fn look_over(&self, core: &Core) -> Result<()> {
        self.end_grace(core)?;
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
}
