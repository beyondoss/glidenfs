//! What a filehandle is: how one is made from an object and how the bytes a
//! client sends are read. Nothing else derives a handle.
//!
//! A handle is the object's ext4 handle, inode and generation, and a keyed
//! check of them: nothing a rename, a link, a chmod or a restart changes. The
//! pseudo-root's is that of inode 0, which no object has.
//!
//! The client of a mount also sends the first 8 bytes alone, the inode and the
//! generation: all it has of a file after a remount (ARCHITECTURE.md,
//! Filehandles).
use super::*;
use name_to_handle_at::{AT_EMPTY_PATH, name_to_handle_at};
use std::io;

/// The object's ext4 handle: inode and generation, little-endian.
pub(super) const NATIVE: usize = 8;
/// The length of every handle: the ext4 handle and its check.
pub(super) const HANDLE_BYTES: usize = NATIVE + 8;
/// `FILEID_INO32_GEN`: the type of an ext4 handle.
pub(super) const EXT4_HANDLE: i32 = 1;

/// The handle of what `file` pins.
pub(crate) fn of(key: &[u8; 32], file: &File) -> io::Result<ObjectId> {
    of_name(key, file, Path::new(""), AT_EMPTY_PATH)
}

/// The handle of what `name` shows in `dir`. `flags` are
/// `name_to_handle_at`'s.
pub(super) fn of_name(key: &[u8; 32], dir: &File, name: &Path, flags: i32) -> io::Result<ObjectId> {
    let (handle, _) = name_to_handle_at(dir, name, flags)?;
    let native = match <[u8; NATIVE]>::try_from(handle.handle.as_slice()) {
        Ok(native) if handle.handle_type == EXT4_HANDLE => native,
        // Only a test's export is on another file system (recovery takes ext4
        // alone). Its handles differ by object and are never opened.
        _ => {
            let mut other = [0; NATIVE];
            blake3::Hasher::new()
                .update(&handle.handle_type.to_be_bytes())
                .update(&handle.handle)
                .finalize_xof()
                .fill(&mut other);
            other
        }
    };
    seal(key, native)
}

/// The pseudo-root's handle.
pub(super) fn pseudo(key: &[u8; 32]) -> io::Result<ObjectId> {
    seal(key, [0; NATIVE])
}

fn check(key: &[u8; 32], native: &[u8; NATIVE]) -> u64 {
    let mut bytes = [0; 8];
    blake3::Hasher::new_keyed(key)
        .update(b"glidenfs/handle/v1")
        .update(native)
        .finalize_xof()
        .fill(&mut bytes);
    u64::from_be_bytes(bytes)
}

pub(super) fn seal(key: &[u8; 32], native: [u8; NATIVE]) -> io::Result<ObjectId> {
    let mut id = [0; HANDLE_BYTES];
    let sum = check(key, &native).to_be_bytes();
    for (to, from) in id.iter_mut().zip(native.into_iter().chain(sum)) {
        *to = from;
    }
    ObjectId::new(&id).ok_or_else(|| io::Error::other("a handle too long"))
}

/// The object named by the bytes of a PUTFH. An impossible encoding differs
/// from a valid handle whose object disappeared.
pub(super) fn parse(bytes: &[u8]) -> Result<ObjectId> {
    if bytes.len() != HANDLE_BYTES {
        return Err(BADHANDLE);
    }
    ObjectId::new(bytes).ok_or(BADHANDLE)
}

/// The ext4 handle `id` names, if this export made it.
pub(super) fn verified(key: &[u8; 32], id: &[u8]) -> Option<[u8; NATIVE]> {
    let (native, sum) = id.split_first_chunk::<NATIVE>()?;
    let sum = u64::from_be_bytes(sum.try_into().ok()?);
    // One comparison of two words: its time says nothing of where they differ.
    (check(key, native) == sum).then_some(*native)
}
