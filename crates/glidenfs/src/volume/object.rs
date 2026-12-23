//! What a filehandle is: how one is made from an object and how the bytes a
//! client sends are read. Nothing else derives a handle.
use super::*;
use name_to_handle_at::{AT_EMPTY_PATH, name_to_handle_at};
use std::{io, time::UNIX_EPOCH};

/// The length of every handle of an export with recovery, the root's included.
pub(super) const HANDLE_BYTES: usize = 16;

/// The handle of what `file` pins, whose status is `metadata`.
pub(crate) fn of(key: &[u8; 32], file: &File, metadata: &Metadata) -> io::Result<ObjectId> {
    of_name(key, file, Path::new(""), AT_EMPTY_PATH, metadata.created()?)
}

/// The handle of what `name` shows in `dir`, born at `created`. `flags` are
/// `name_to_handle_at`'s.
pub(super) fn of_name(
    key: &[u8; 32],
    dir: &File,
    name: &Path,
    flags: i32,
    created: std::time::SystemTime,
) -> io::Result<ObjectId> {
    let (native, _) = name_to_handle_at(dir, name, flags)?;
    let created = created
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let mut id = [0; HANDLE_BYTES];
    blake3::Hasher::new_keyed(key)
        .update(b"glidenfs/object/v1")
        .update(&created.as_nanos().to_be_bytes())
        .update(&native.handle_type.to_be_bytes())
        .update(&native.handle)
        .finalize_xof()
        .fill(&mut id);
    ObjectId::new(&id).ok_or_else(|| io::Error::other("a handle too long"))
}

/// The object named by the bytes of a PUTFH. `root` is the export's: an
/// export with no recovery has a shorter one. An impossible encoding differs
/// from a valid handle whose object disappeared.
pub(super) fn parse(bytes: &[u8], root: &ObjectId) -> Result<ObjectId> {
    if bytes.len() != HANDLE_BYTES && bytes.len() != root.len() {
        return Err(BADHANDLE);
    }
    ObjectId::new(bytes).ok_or(BADHANDLE)
}
