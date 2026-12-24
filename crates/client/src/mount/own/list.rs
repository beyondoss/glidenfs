//! Listings of lent folders, which the guest kernel is let keep.
//!
//! A kept listing is served without asking us, so one must never outlive the
//! grant it was read under: the first handle of each grant is answered so that
//! the kernel drops what it has, and a handle may keep the listing only once a
//! READDIR has come through such a one. When a grant goes, the folders with a
//! handle open are forgotten ([`crate::notices`]).
use crate::{
    fuse::{fopen, reply},
    mount::{Asked, Handled, Mount, Reply, Step, attr, rule},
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
    /// The grant `node` is under.
    fn grant_of(&self, node: NodeId) -> Option<GrantId> {
        let chain = rule::chain(&self.owner.state(), node);
        self.owner.holder(|h| {
            let grant = h.grants.iter().find(|g| chain.starts_with(&g.node));
            grant.map(|g| g.number)
        })
    }

    pub(super) fn opendir(&self, asked: &mut Asked<'_, '_>) -> Handled {
        let node = asked.node;
        let Some(grant) = self.grant_of(node) else {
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

    /// READDIR of a lent folder: from the tree if it has every name, else from
    /// the server once the server has everything logged here.
    pub(super) fn list(
        &self,
        asked: &mut Asked<'_, '_>,
        handle: u64,
        offset: u64,
        size: u32,
    ) -> Handled {
        let node = asked.node;
        if let Some(handle) = Handle::of(handle)
            && handle.dropped
            && self.grant_of(node) == Some(handle.grant)
        {
            self.owner.state().tree.listing_read(node, handle.grant)?;
        }
        if let Some(data) = self.names_held(node, offset, size).map_err(Step::fail)? {
            return Ok(Reply::Data(data));
        }
        match self.fsync(asked, None)? {
            Reply::Data(_) => self.readdir(asked, offset, size),
            failed => Ok(failed),
        }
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
