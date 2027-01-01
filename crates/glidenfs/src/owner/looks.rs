//! The question every plain request asks, answered without the table: is a
//! grant in the way? A copy of what decides it is read by all at once, and a
//! request that moves nothing and finds nothing there (`server::clear`, proven
//! to be what a step would answer) is admitted on that copy and is noted as
//! running. Anything else goes to the table.
//!
//! A grant is decided holding the copy to itself: a request has either been
//! noted by then, and the grant waits for it, or looks only once the grant is
//! in the copy. Whatever takes a grant or a waiter away may reach the copy
//! late: it then only sends more requests to the table.
use super::{Running, Table, parents::Parents};
use crate::sync::{Held, Rank, Ranked, RankedRw};
use glidenfs_kernels::ownership::{
    Node, OwnerId,
    parents::read_again,
    server::{Grant, Look, Waiter, clear},
};
use glidenfs_state::ClientId;
use std::sync::{
    RwLockWriteGuard,
    atomic::{AtomicU64, Ordering},
};

use crate::{status::SERVERFAULT, sync::lock, xdr::Result};

/// Requests noted here are spread so that they do not wait for one another.
const SHARDS: usize = 16;

/// One chain a request admitted on the copy has its hands on.
struct Noted {
    id: u64,
    client: u64,
    node: Node,
    read_at: u64,
}

#[derive(Default, PartialEq)]
pub(super) struct View {
    grants: Vec<Grant>,
    waiters: Vec<Waiter>,
    /// The owners that are connected, and those holding a grant, by their NFS
    /// client.
    holders: Vec<(ClientId, OwnerId)>,
    /// The grace after a restart still runs.
    grace: bool,
}

impl View {
    pub(super) fn of(table: &Table) -> Self {
        let mut holders: Vec<_> = table
            .peers
            .iter()
            .map(|(owner, peer)| (peer.client, *owner))
            .collect();
        // A holder between two connections is still itself.
        let gone: Vec<_> = table
            .server
            .grants
            .iter()
            .filter(|grant| !table.peers.contains_key(&grant.owner))
            .filter_map(|grant| Some((*table.clients.get(&grant.owner)?, grant.owner)))
            .filter(|(client, _)| !holders.iter().any(|(of, _)| of == client))
            .collect();
        holders.extend(gone);
        holders.sort_unstable_by_key(|(client, owner)| (client.0, owner.0));
        Self {
            grants: table.server.grants.clone(),
            waiters: table.server.waiters.clone(),
            holders,
            grace: table.server.grace,
        }
    }

    fn owner_of(&self, client: ClientId) -> Option<OwnerId> {
        self.holders
            .iter()
            .find(|(of, _)| *of == client)
            .map(|(_, owner)| *owner)
    }
}

pub(super) struct Looks {
    view: RankedRw<View>,
    noted: [Ranked<Vec<Noted>>; SHARDS],
    next: AtomicU64,
}

impl Looks {
    pub(super) fn new(view: View) -> Self {
        Self {
            view: RankedRw::new(Rank::OwnerView, view),
            noted: std::array::from_fn(|_| Ranked::new(Rank::OwnerNoted, Vec::new())),
            next: AtomicU64::new(0),
        }
    }

    /// Admit a request of `client` that moves nothing, if nothing is to be
    /// settled, and note it until `pass` is dropped.
    pub(super) fn admit(
        &self,
        pass: &mut Running<'_>,
        client: ClientId,
        touched: &Vec<Node>,
    ) -> Result<bool> {
        let view = self.view.read().map_err(|e| {
            crate::sync::poisoned(&e);
            SERVERFAULT
        })?;
        let who = view
            .owner_of(client)
            .unwrap_or(OwnerId(u128::from(client.0)));
        // Looked at under the copy: a grant made after a move is seen with it.
        let moved = pass.owners.parents.folders_moved();
        if view.grace
            || read_again(false, false, moved, pass.read_at)
            || !clear(&view.grants, &view.waiters, who, touched)
        {
            return Ok(false);
        }
        for node in touched {
            let id = self.next.fetch_add(1, Ordering::Relaxed);
            let noted = Noted {
                id,
                client: client.0,
                node: node.clone(),
                read_at: pass.read_at,
            };
            lock(self.shard(id))?.push(noted);
            pass.noted.push(id);
        }
        Ok(true)
    }

    #[allow(clippy::indexing_slicing, reason = "a remainder of the length")]
    fn shard(&self, id: u64) -> &Ranked<Vec<Noted>> {
        let at = usize::try_from(id.checked_rem(SHARDS as u64).unwrap_or(0)).unwrap_or(0);
        &self.noted[at]
    }

    pub(super) fn drop_noted(&self, ids: &[u64]) {
        for id in ids {
            if let Ok(mut shard) = lock(self.shard(*id))
                && let Some(at) = shard.iter().position(|noted| noted.id == *id)
            {
                shard.swap_remove(at);
            }
        }
    }

    /// Hold the copy to itself: for deciding a grant.
    pub(super) fn exclude(&self) -> Result<Held<RwLockWriteGuard<'_, View>>> {
        self.view.write().map_err(|e| {
            crate::sync::poisoned(&e);
            SERVERFAULT
        })
    }

    /// Where what is noted as running counts as being, by `parents`. Only
    /// whole while [`Self::exclude`] is held.
    pub(super) fn running(&self, parents: &Parents) -> Result<Vec<Look>> {
        let mut nodes = Vec::new();
        for shard in &self.noted {
            let placed = |n: &Noted| Look {
                client: n.client,
                // A request noted here moves nothing.
                node: parents.running(&n.node, n.read_at, false),
            };
            nodes.extend(lock(shard)?.iter().map(placed));
        }
        Ok(nodes)
    }

    /// Whether the copy still says what `now` does.
    pub(super) fn says(&self, now: &View) -> bool {
        self.view.read().is_ok_and(|view| *view == *now)
    }

    /// The owner `client` is and the folders it is lent, if it has any.
    pub(super) fn lent_to(&self, client: ClientId) -> Option<(OwnerId, Vec<Grant>)> {
        let view = self.view.read().ok()?;
        let owner = view.owner_of(client)?;
        let lent: Vec<Grant> = view
            .grants
            .iter()
            .filter(|grant| grant.owner == owner)
            .cloned()
            .collect();
        (!lent.is_empty()).then_some((owner, lent))
    }
}
