//! An object the server named has an id that says which it is, its inode and
//! generation: after a remount the guest kernel's file handle holds nothing
//! else, and the server opens it by those.
//!
//! The id is this bit, then the inode (31 bits), then the generation. A counted
//! id and one made from the log never have it.
use super::{Handle, Loss, NodeRecord, Result, Tree};
use glidenfs_kernels::{
    handle::bare_openable,
    ownership::{NodeId, Position},
};
use glidenfs_wire::attr::Attr;

const SERVED: u64 = 1 << 63;
/// Inodes from here up do not fit: their ids are counted, and their handles do
/// not outlive the mount. ext4 gets here at 32 TiB of 16 KiB an inode.
const INODES: u32 = 1 << 31;

/// The id of the object of `handle`, whose first 8 bytes are its inode and
/// generation; `None` if they cannot be an id the server would open.
fn id(handle: Handle) -> Option<NodeId> {
    let [i0, i1, i2, i3, g0, g1, g2, g3, ..] = handle.0;
    let inode = u32::from_le_bytes([i0, i1, i2, i3]);
    let generation = u32::from_le_bytes([g0, g1, g2, g3]);
    let fits = inode < INODES && bare_openable(inode, generation);
    fits.then(|| NodeId(SERVED | u64::from(inode) << 32 | u64::from(generation)))
}

/// The inode and generation `node` says it is, as an 8-byte handle.
pub fn native(node: NodeId) -> Option<[u8; 8]> {
    if node.0 & SERVED == 0 {
        return None;
    }
    let both = node.0 & !SERVED;
    let inode = u32::try_from(both >> 32).ok()?;
    let generation = u32::try_from(both & u64::from(u32::MAX)).ok()?;
    let [i0, i1, i2, i3] = inode.to_le_bytes();
    let [g0, g1, g2, g3] = generation.to_le_bytes();
    Some([i0, i1, i2, i3, g0, g1, g2, g3])
}

impl Tree {
    /// For an id that says which object it is, 4 bytes of the server's check of
    /// it, which every mount of the export is told alike.
    pub fn check_of(&self, node: NodeId) -> Option<u32> {
        native(node)?;
        let [_, _, _, _, _, _, _, _, c0, c1, c2, c3, ..] = self.handle(node)?.0;
        Some(u32::from_le_bytes([c0, c1, c2, c3]))
    }

    /// The node of an object the server named by its id alone, with no name of
    /// it known: the one it has, or a new one.
    pub fn adopt(&mut self, handle: Handle, attr: Attr) -> Result<NodeId> {
        self.object(handle, attr, NodeId(0), None)
    }

    /// The node of `handle`, in `folder` if it is new.
    pub(super) fn object(
        &mut self,
        handle: Handle,
        attr: Attr,
        folder: NodeId,
        spare: Option<NodeId>,
    ) -> Result<NodeId> {
        if let Some(id) = self.by_handle.get(&handle) {
            return Ok(*id);
        }
        let served = id(handle).filter(|id| !self.nodes.contains_key(id));
        let id = served.unwrap_or(NodeId(self.next));
        let record = NodeRecord {
            id,
            handle: Some(handle),
            parents: [folder, NodeId(0)],
            base: attr,
            laid: Position(0),
            lookups: 0,
            listings: 0,
            listed_under: 0,
            loss: Loss::None,
        };
        self.keep(record, spare)?;
        if served.is_none() {
            self.next += 1;
        }
        Ok(id)
    }
}
