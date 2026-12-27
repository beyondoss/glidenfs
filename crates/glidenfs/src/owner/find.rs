//! FIND: where what a holder's log made is now, for a holder that lacks the
//! handles: after a restart, after a lost reply, or a successor worker.
use super::{Ownership, calls::From};
use crate::{core::ObjectId, export::Export, sync::lock, volume::redo::Recovering, xdr::Result};
use glidenfs_kernels::{
    admission::Principal,
    ownership::{GrantId, Node, server::Event},
};
use glidenfs_wire::owner as wire;

impl Ownership {
    /// Answer one page of FIND. Nothing is kept of it, and an answered one is
    /// progress towards giving back what the owner holds.
    pub(super) fn find(
        &self,
        export: &Export,
        args: &wire::FindArgs<'_>,
        principal: &Principal,
        from: From,
    ) -> Result<Vec<Option<ObjectId>>> {
        let caller = self.caller(export, args.session, principal, from)?;
        let owner = caller.owner;
        // Held so that no change of this owner's runs while it is looked at.
        let log = self.log_of(owner)?;
        let _running = self.current_log(&log, &caller, from)?;
        // Read with the log held: what was lent before the wait for it may
        // since have been given back and lent to another.
        let lent: Vec<(GrantId, Node)> = lock(&self.table)?
            .server
            .grants
            .iter()
            .filter(|grant| grant.owner == owner)
            .map(|grant| (grant.number, grant.node.clone()))
            .collect();
        let looking = Recovering {
            core: &export.core,
            owners: self,
            owner: owner.0,
            lent: &lent,
        };
        let found = export.volume.find(&looking, &args.items)?;
        let (_, effects) = self.step(Event::Found { owner })?;
        self.apply(&export.core, effects)?;
        Ok(found)
    }
}
