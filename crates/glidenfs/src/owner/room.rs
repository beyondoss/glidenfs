//! What was set aside for grants counts as used for everyone else: in the
//! space and file counts they read, and before what they write or make, so a
//! plain writer gets NFS4ERR_NOSPC first. It follows the grants: a restart
//! reads them back, and a grant that ends gives its share back.
use super::Ownership;
use crate::{status::NO_SPACE, sync::lock, xdr::Result};
use glidenfs_kernels::ownership::{CAP_BYTES, CAP_ENTRIES};
use glidenfs_state::ClientId;
use std::sync::atomic::Ordering;

/// Room nobody but its holder may take.
#[derive(Clone, Copy, Default)]
pub(crate) struct Aside {
    pub(crate) bytes: u64,
    pub(crate) inodes: u64,
}

impl Ownership {
    /// What is set aside for others than `client`.
    pub(crate) fn aside(&self, client: Option<ClientId>) -> Aside {
        let mut holders = self.holders.load(Ordering::Acquire);
        if holders == 0 {
            return Aside::default();
        }
        if let (Some(client), Ok(table)) = (client, lock(&self.table))
            && table.holds(client)
        {
            holders = holders.saturating_sub(1);
        }
        Aside {
            bytes: holders.saturating_mul(CAP_BYTES),
            inodes: holders.saturating_mul(CAP_ENTRIES),
        }
    }

    /// Before `client` takes `bytes` more of the file system, or a new file
    /// when `inodes` is 1.
    pub(crate) fn room_for(&self, client: Option<ClientId>, bytes: u64, inodes: u64) -> Result<()> {
        let aside = self.aside(client);
        if aside.bytes == 0 {
            return Ok(());
        }
        let stat = rustix::fs::fstatvfs(&self.filesystem)?;
        let free = stat.f_bavail.saturating_mul(stat.f_frsize);
        if free < aside.bytes.saturating_add(bytes)
            || stat.f_favail < aside.inodes.saturating_add(inodes)
        {
            return Err(NO_SPACE);
        }
        Ok(())
    }
}
