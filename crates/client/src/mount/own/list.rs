//! Listings of lent folders, which the guest kernel is let keep.
//!
//! A kept listing is served without asking us, so one must never outlive the
//! grant it was read under: the first handle of each grant is answered so that
//! the kernel drops what it has, and a handle may keep the listing only once a
//! READDIR has come through such a one. When a grant goes, the folders with a
//! handle open are forgotten ([`crate::notices`]).
use crate::{
    fuse::{fopen, reply},
    mount::{Asked, Handled, Mount, Reply, Step, attr, own::Owned},
    tree,
};
use glidenfs_kernels::ownership::{GrantId, NodeId};
use glidenfs_wire::attr::FileType;
use rustix::io::Errno;

/// A directory handle of ours: the grant it was opened under, and whether it
/// was answered so that the kernel dropped its listing.
#[derive(Clone, Copy)]
struct Handle {
    grant: GrantId,
    dropped: bool,
}

impl Handle {
    fn number(self) -> u64 {
        self.grant.0 << 1 | u64::from(self.dropped)
    }

    /// `None`: a handle that keeps nothing, as OPENDIR at the server answers.
    fn of(number: u64) -> Option<Self> {
        (number > 0).then_some(Self {
            grant: GrantId(number >> 1),
            dropped: number & 1 == 1,
        })
    }
}

/// Where a listing goes on after `name`: the same whatever else the folder
/// gains or loses. After `.` and `..`, and below the server's largest.
fn cookie(name: &[u8]) -> u64 {
    let hash = blake3::hash(name);
    let low = hash
        .as_bytes()
        .first_chunk()
        .map_or(0, |b| u64::from_le_bytes(*b));
    (low >> 2) + 3
}

impl Mount {
    pub(super) fn opendir(&self, asked: &mut Asked<'_, '_>) -> Handled {
        let node = asked.node;
        let Some(grant) = self.holding(node) else {
            return Ok(Reply::Data(reply::opened(0, 0).to_vec()));
        };
        let mut state = self.owner.state();
        let keep = state.tree.listed_under(node) == Some(grant);
        // Before the reply: whom to tell must never be too few.
        state.tree.listing_opened(node)?;
        let handle = Handle {
            grant,
            dropped: !keep,
        };
        let flags = fopen::CACHE_DIR | if keep { fopen::KEEP_CACHE } else { 0 };
        Ok(Reply::Data(reply::opened(handle.number(), flags).to_vec()))
    }

    /// RELEASEDIR, however the folder is ruled now.
    pub(in crate::mount) fn releasedir(&self, node: NodeId, handle: u64) -> Handled {
        if Handle::of(handle).is_some() {
            self.owner.state().tree.listing_closed(node)?;
        }
        Ok(Reply::Data(Vec::new()))
    }

    /// A folder that is not lent is asked about while a handle that keeps its
    /// listing may be open: the kernel reads it again from the server.
    pub(in crate::mount) fn not_owned(&self, node: NodeId) {
        if self.owner.state().tree.has_listing(node) {
            self.owner.notices().forget([node]);
        }
    }

    /// READDIR of a lent folder, from the tree once it has every name; else
    /// from the server, which has to have what was logged first.
    pub(super) fn list(
        &self,
        asked: &mut Asked<'_, '_>,
        handle: u64,
        offset: u64,
        size: u32,
    ) -> Owned {
        let node = asked.node;
        // A listing goes on from where its cookies are from: one begun at the
        // server ends there.
        let Some(ours) = Handle::of(handle) else {
            self.settle(asked.unique)?;
            return Ok(None);
        };
        if ours.dropped && self.holding(node) == Some(ours.grant) {
            self.owner.state().tree.listing_read(node, ours.grant)?;
        }
        // Past the first page the names that are held will do; a successor
        // holds none until it has learnt them again.
        if offset > 0
            && let Some(data) = self.names_held(node, offset, size).map_err(Step::fail)?
        {
            return Ok(Some(Reply::Data(data)));
        }
        if self.filled(asked, node)?.is_some()
            && let Some(data) = self.names_held(node, offset, size).map_err(Step::fail)?
        {
            return Ok(Some(Reply::Data(data)));
        }
        // Listed by the server, once it has what was logged: nothing has to
        // be given back for that.
        self.settle(asked.unique)?;
        Ok(None)
    }

    /// The listing from the tree; `None` if it does not have every name.
    fn names_held(&self, node: NodeId, offset: u64, size: u32) -> Result<Option<Vec<u8>>, Errno> {
        let state = self.owner.state();
        let Some(names) = state.tree.names(node) else {
            return Ok(None);
        };
        let mut after: Vec<(u64, &[u8], NodeId)> = names
            .map(|(name, child)| (cookie(name), name, child))
            .filter(|(at, ..)| *at > offset)
            .collect();
        after.sort_unstable_by_key(|(at, name, _)| (*at, *name));
        let mut out = reply::Dirents::new(size);
        let folder = attr::entry_type(FileType::Directory);
        // Every listing holds these: an empty kept one is never dropped.
        let dots: [(u64, &[u8]); 2] = [(1, b"."), (2, b"..")];
        for (next, name) in dots {
            if offset < next && !out.push(tree::ino(node), next, folder, name, None) {
                return Ok(Some(out.bytes().to_vec()));
            }
        }
        for (next, name, child) in after {
            let shown = state.tree.attr(child).ok_or(Errno::STALE)?;
            let kind = attr::entry_type(shown.kind);
            if !out.push(tree::ino(child), next, kind, name, None) {
                break;
            }
        }
        Ok(Some(out.bytes().to_vec()))
    }
}
