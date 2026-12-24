//! Listings of lent folders, which the guest kernel is let keep.
//!
//! A kept listing is served without asking us, so one must never outlive the
//! grant it was read under: the first handle of each grant is answered so that
//! the kernel drops what it has, and a handle may keep the listing only once a
//! READDIR has come through such a one. When a grant goes, the folders with a
//! handle open are forgotten ([`crate::notices`]).
use crate::{
    fuse::{fopen, reply},
    mount::{Asked, Handled, Mount, Reply, Step, attr, files::listed, held, own::Owned},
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

/// A page from after `offset`, with `.` and `..` where they belong. Every
/// listing holds these: an empty kept one is never dropped.
fn after_dots(node: NodeId, offset: u64, size: u32) -> reply::Dirents {
    let mut out = reply::Dirents::new(size);
    let folder = attr::entry_type(FileType::Directory);
    let dots: [(u64, &[u8]); 2] = [(1, b"."), (2, b"..")];
    for (next, name) in dots {
        if offset < next && !out.push(tree::ino(node), next, folder, name, None) {
            break;
        }
    }
    out
}

impl Mount {
    pub(super) fn opendir(&self, asked: &mut Asked<'_, '_>) -> Handled {
        let node = asked.node;
        // A handle of ours lists in our order for as long as it is open, so
        // it is one only if every name can be had now.
        let lent = self.filled(asked, node)?;
        let Some(grant) = lent else {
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
        // The grant went in the middle of this listing: the server's names,
        // once it has what was logged, in the order the listing began in.
        self.settle(asked.unique)?;
        let data = self.server_names(asked, offset, size)?;
        Ok(Some(Reply::Data(data)))
    }

    /// READDIR of a folder that is not lent. A listing goes on from where its
    /// cookies are from, which its handle says: one of ours never hands our
    /// cookie to the server.
    pub(in crate::mount) fn unowned_list(
        &self,
        asked: &mut Asked<'_, '_>,
        handle: u64,
        offset: u64,
        size: u32,
    ) -> Handled {
        if Handle::of(handle).is_none() {
            return self.readdir(asked, offset, size);
        }
        self.settle(asked.unique)?;
        let data = self.server_names(asked, offset, size)?;
        Ok(Reply::Data(data))
    }

    /// The server's listing of the folder, from after the cookie of ours.
    fn server_names(&self, asked: &Asked<'_, '_>, offset: u64, size: u32) -> Result<Vec<u8>, Step> {
        let node = asked.node;
        let folder = held(&self.owner.state(), node)?;
        let mut after = Vec::new();
        let (mut from, mut verifier) = (0, [0; 8]);
        loop {
            let page = self
                .client
                .readdir(asked.caller.cred(), &folder.0, from, verifier)?;
            verifier = page.verifier;
            let last = page.entries.last().map(|entry| entry.cookie);
            let state = self.owner.state();
            for entry in page.entries {
                let at = cookie(&entry.name);
                if at <= offset {
                    continue;
                }
                let known = match state.tree.find(node, &entry.name) {
                    tree::Find::Node(known) => Some(known),
                    tree::Find::Absent | tree::Find::Unknown => None,
                };
                let (ino, kind) = listed(known, &entry);
                after.push((at, entry.name, ino, kind));
            }
            match last {
                Some(last) if !page.end => from = last,
                _ => break,
            }
        }
        after.sort_unstable_by(|(a, x, ..), (b, y, ..)| (a, x).cmp(&(b, y)));
        let mut out = after_dots(node, offset, size);
        for (next, name, ino, kind) in &after {
            if !out.push(*ino, *next, *kind, name, None) {
                break;
            }
        }
        Ok(out.bytes().to_vec())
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
        let mut out = after_dots(node, offset, size);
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
