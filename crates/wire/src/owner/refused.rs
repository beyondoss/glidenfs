//! What the server refuses of a holder's change whatever the volume holds, so
//! that the holder can ask before it answers one. The server asks here too:
//! the two cannot differ.
use super::Change;
use crate::{
    status::{BADNAME, INVAL, NAMETOOLONG},
    xdr::Status,
};
use glidenfs_kernels::STAGED_PREFIX;

/// The longest name a folder of the volume holds.
pub const NAME_MOST: u32 = 255;

/// Why `name` cannot be a component of a path (RFC 8881 §14.2), or is one of
/// the server's own.
pub fn name_refused(name: &[u8]) -> Option<Status> {
    if name.len() > NAME_MOST as usize {
        Some(NAMETOOLONG)
    } else if name.is_empty() {
        Some(INVAL)
    } else if name == b"."
        || name == b".."
        || name.contains(&b'/')
        || name.contains(&0)
        || name.starts_with(STAGED_PREFIX)
    {
        Some(BADNAME)
    } else {
        None
    }
}

impl Change<'_> {
    /// Why this cannot be carried out on a volume whose user and group ids are
    /// `0..ids`.
    pub fn refused(&self, ids: u32) -> Option<Status> {
        let id = |id: u32| (id >= ids).then_some(INVAL);
        match *self {
            Self::Setattr { set, .. } => set.uid.and_then(id).or_else(|| set.gid.and_then(id)),
            Self::Create { name, uid, gid, .. } => {
                name_refused(name.0).or_else(|| id(uid)).or_else(|| id(gid))
            }
            Self::Link { name, .. } | Self::Remove { name, .. } => name_refused(name.0),
            Self::Rename { old, new, .. } => name_refused(old.0).or_else(|| name_refused(new.0)),
            Self::Write { .. } | Self::Drop { .. } | Self::Skipped {} => None,
        }
    }
}
