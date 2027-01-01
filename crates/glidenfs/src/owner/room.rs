//! What is kept for grants (`ownership::room`) counts as used: in the space and
//! file counts others read, and before what anyone writes or makes as a plain
//! client, so that the holder's log still finds room. Where only that is in a
//! plain request's way, the grants are taken back and it waits; it gets
//! NFS4ERR_NOSPC only of a volume that is full.
use super::Ownership;
use crate::{
    core::Core,
    status::{DELAY, NO_SPACE},
    sync::lock,
    xdr::Result,
};
use glidenfs_kernels::ownership::{
    Node,
    room::{BLOCK, Disk, Plain, Takes, plain, promised, takes},
    server::{self, Event},
};
use glidenfs_state::ClientId;
use std::sync::atomic::Ordering;

impl Ownership {
    /// Say what a step left kept.
    pub(super) fn set_promise(&self, kept: Disk) {
        self.kept_blocks.store(kept.blocks, Ordering::Release);
        self.kept_inodes.store(kept.inodes, Ordering::Release);
    }

    fn promise(&self) -> Disk {
        Disk {
            blocks: self.kept_blocks.load(Ordering::Acquire),
            inodes: self.kept_inodes.load(Ordering::Acquire),
        }
    }

    /// What `client` is told is used: what is kept for others. Its own share is
    /// still its to fill, in the folders lent to it.
    pub(crate) fn promised_from(&self, client: Option<ClientId>) -> Disk {
        let kept = self.promise();
        if kept == Disk::default() {
            return kept;
        }
        if let (Some(client), Ok(table)) = (client, lock(&self.table))
            && let Some(owner) = table.owner_of(client)
        {
            return promised(&table.server.grants, &table.server.rooms, Some(owner));
        }
        kept
    }

    /// Before a plain request of `client` takes `change` of the volume. A
    /// holder's own are held to the same: what it takes this way is not what it
    /// logs, and would leave its log no room. A holder has given back every
    /// grant over what it asks the server for, so it can give back the rest
    /// while that request waits.
    pub(crate) fn room_for(&self, core: &Core, client: ClientId, change: Takes) -> Result<()> {
        let kept = self.promise();
        if kept == Disk::default() {
            return Ok(());
        }
        // With what the request itself takes beside its bytes.
        let need = takes(change);
        let stat = rustix::fs::fstatvfs(&self.filesystem)?;
        let free = Disk {
            blocks: stat.f_bavail.saturating_mul(stat.f_frsize) / BLOCK,
            inodes: stat.f_favail,
        };
        match plain(free, kept, need) {
            Plain::Runs => Ok(()),
            Plain::Waits => {
                self.take_back(core, client)?;
                Err(DELAY)
            }
            Plain::Full => Err(NO_SPACE),
        }
    }

    /// Ask for every grant back, all at once, so that the wait is that of the
    /// slowest holder and not of all in turn. It is the access of a folder that
    /// is not known, which every grant is in the way of: nothing is lent anew
    /// while `client` waits, nor for a while after.
    fn take_back(&self, core: &Core, client: ClientId) -> Result<()> {
        self.end_grace(core)?;
        let now = self.now();
        let (effects, holders) = {
            let mut table = lock(&self.table)?;
            let who = Self::who(&table, client);
            let grants = table.server.grants.iter().map(|grant| grant.node.clone());
            let nodes: Vec<Node> = std::iter::once(Node::new()).chain(grants).collect();
            let mut proceed = Vec::new();
            // One step asks back the first grant in the way, so one for each.
            for node in nodes {
                let event = Event::Access {
                    who,
                    touched: vec![node],
                    moves: server::moves_below(true),
                    arrives: false,
                    stale: false,
                };
                proceed.extend(table.step(event, now).proceed);
            }
            let holders = table.holders();
            (Self::effects(&mut table, &proceed, true), holders)
        };
        self.apply(core, effects)?;
        let lapsed = self.over_among(core, holders);
        if !lapsed.is_empty() {
            self.lapse(core, lapsed)?;
        }
        Ok(())
    }
}
