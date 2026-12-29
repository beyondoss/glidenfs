//! What changes found under a folder that is lent, kept so that the next
//! change to the same object looks nothing up. What is kept lies under the
//! folder until a name in the folder is moved or taken away, or the grant
//! ends: nobody else can change the folder meanwhile, and both drop it.
use super::Ownership;
use crate::{account::Data, core::ObjectId, sync::lock, volume::data::Descriptor, xdr::Result};
use glidenfs_kernels::ownership::{GrantId, OwnerId, server::Grant};
use std::{collections::HashMap, sync::Arc};

/// The most objects kept for one owner. One more drops them all.
const KEPT: usize = 64;

struct Of {
    grant: GrantId,
    pins: HashMap<ObjectId, (Arc<Descriptor>, Option<Data>)>,
}

#[derive(Default)]
pub(super) struct Kept(HashMap<OwnerId, Of>);

impl Kept {
    /// Drop what was found under a grant that has gone.
    pub(super) fn retain(&mut self, grants: &[Grant]) {
        self.0.retain(|owner, of| {
            grants
                .iter()
                .any(|g| g.number == of.grant && g.owner == *owner)
        });
    }

    fn keep(
        &mut self,
        owner: OwnerId,
        grant: GrantId,
        id: ObjectId,
        pin: (Arc<Descriptor>, Option<Data>),
    ) {
        let of = self.0.entry(owner).or_insert_with(|| Of {
            grant,
            pins: HashMap::new(),
        });
        if of.grant != grant || of.pins.len() >= KEPT {
            of.grant = grant;
            of.pins.clear();
        }
        of.pins.insert(id, pin);
    }
}

impl Ownership {
    /// The descriptor of `id`, if it was found under `grant` and nothing has
    /// happened since that could move it.
    pub(crate) fn kept(
        &self,
        owner: OwnerId,
        grant: GrantId,
        id: ObjectId,
    ) -> Result<Option<Arc<Descriptor>>> {
        let table = lock(&self.table)?;
        let of = table.kept.0.get(&owner).filter(|of| of.grant == grant);
        Ok(of.and_then(|of| of.pins.get(&id).map(|(pin, _)| Arc::clone(pin))))
    }

    /// Keep `pin`, found under `grant`, if the grant still stands and the
    /// volume has a descriptor for it: what is not kept is looked up again.
    pub(crate) fn keep(
        &self,
        owner: OwnerId,
        grant: GrantId,
        id: ObjectId,
        pin: &Arc<Descriptor>,
    ) -> Result<()> {
        let Some(charge) = self.account.data() else {
            return Ok(());
        };
        let mut table = lock(&self.table)?;
        let stands = table
            .server
            .grants
            .iter()
            .any(|g| g.number == grant && g.owner == owner);
        if stands {
            table
                .kept
                .keep(owner, grant, id, (Arc::clone(pin), Some(charge)));
        }
        Ok(())
    }

    /// A name is about to move or go: nothing kept for `owner` holds.
    pub(super) fn forget_kept(&self, owner: OwnerId) -> Result<()> {
        lock(&self.table)?.kept.0.remove(&owner);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn kept_count(&self) -> Result<usize> {
        let table = lock(&self.table)?;
        Ok(table.kept.0.values().map(|of| of.pins.len()).sum())
    }
}
