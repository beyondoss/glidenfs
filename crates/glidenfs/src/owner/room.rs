//! What is kept for grants (`ownership::room`) counts as used: in the space and
//! file counts others read, and before what anyone writes or makes as a plain
//! client, so that one gets NFS4ERR_NOSPC at its own call and the holder's log
//! still finds room.
use super::Ownership;
use crate::{status::NO_SPACE, sync::lock, xdr::Result};
use glidenfs_kernels::ownership::room::{BLOCK, Disk, OWN, Takes, promised, takes};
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

    /// Before a plain request takes `change` of the volume. A holder's own are
    /// held to the same: what it takes this way is not what it logs, and would
    /// leave its log no room.
    pub(crate) fn room_for(&self, change: Takes) -> Result<()> {
        let kept = self.promise();
        if kept == Disk::default() {
            return Ok(());
        }
        // With what the request itself takes beside its bytes.
        let need = takes(change);
        let stat = rustix::fs::fstatvfs(&self.filesystem)?;
        let free = stat.f_bavail.saturating_mul(stat.f_frsize) / BLOCK;
        if free < kept.blocks.saturating_add(need.blocks + OWN.blocks)
            || stat.f_favail < kept.inodes.saturating_add(need.inodes + OWN.inodes)
        {
            return Err(NO_SPACE);
        }
        Ok(())
    }
}
