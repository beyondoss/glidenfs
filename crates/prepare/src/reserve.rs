//! The blocks ext4 keeps back go to the export's private id, so that clients
//! who fill their volume leave the server room for its own records: it starts,
//! takes reclaims and stops cleanly. No id a client can act as may use them:
//! the private id is outside every window, and the reserve's group is root's,
//! which the kernel never counts.
//!
//! The mount option lasts as long as the file system is mounted, and is set
//! again by every preparation.
use rustix::mount::{FsPickFlags, fsconfig_reconfigure, fsconfig_set_string, fspick};
use std::{
    fs::{self, File},
    io,
    os::unix::fs::{FileExt, MetadataExt},
    path::Path,
};

/// The least a volume may keep back. A save of the client records and of the
/// write verifier takes under 128 KiB; the rest is for the opens and locks a
/// clean stop saves, about 200 bytes each. `mkfs.ext4` keeps 5 % by default.
const LEAST: u64 = 512 << 10;

/// Where an ext4 superblock is, and how much of it is read here.
const SUPERBLOCK_AT: u64 = 1024;
const SUPERBLOCK_BYTES: usize = 1024;
/// Offsets in it (`struct ext4_super_block`).
const R_BLOCKS_LOW_AT: usize = 0x08;
const LOG_BLOCK_SIZE_AT: usize = 0x18;
const MAGIC_AT: usize = 0x38;
const INCOMPAT_AT: usize = 0x60;
const R_BLOCKS_HIGH_AT: usize = 0x154;
const MAGIC: u16 = 0xef53;
const INCOMPAT_64BIT: u32 = 0x80;
/// The largest ext4 block is 64 KiB: 1024 << 6.
const MAX_LOG_BLOCK_SIZE: u32 = 6;

/// The bytes the superblock keeps back.
fn kept(superblock: &[u8; SUPERBLOCK_BYTES]) -> Option<u64> {
    let word = |at: usize| Some(u32::from_le_bytes(*superblock.get(at..)?.first_chunk()?));
    let magic = u16::from_le_bytes(*superblock.get(MAGIC_AT..)?.first_chunk()?);
    let log = word(LOG_BLOCK_SIZE_AT)?;
    if magic != MAGIC || log > MAX_LOG_BLOCK_SIZE {
        return None;
    }
    let high = if word(INCOMPAT_AT)? & INCOMPAT_64BIT == 0 {
        0
    } else {
        word(R_BLOCKS_HIGH_AT)?
    };
    let blocks = u64::from(high) << 32 | u64::from(word(R_BLOCKS_LOW_AT)?);
    blocks.checked_mul(1024 << log)
}

/// Give the reserve of the file system mounted at `root` to `owner`, a host
/// id. A volume that keeps back less than [`LEAST`] is refused.
pub(crate) fn give(root: &Path, owner: u32) -> io::Result<()> {
    let device = fs::metadata(root)?.dev();
    let device = format!(
        "/dev/block/{}:{}",
        rustix::fs::major(device),
        rustix::fs::minor(device)
    );
    let mut superblock = [0; SUPERBLOCK_BYTES];
    File::open(&device)
        .and_then(|f| f.read_exact_at(&mut superblock, SUPERBLOCK_AT))
        .map_err(|e| io::Error::other(format!("{}: {device}: {e}", root.display())))?;
    let kept = kept(&superblock)
        .ok_or_else(|| io::Error::other(format!("{device}: not an ext4 superblock")))?;
    if kept < LEAST {
        return Err(io::Error::other(format!(
            "{}: the volume keeps back {kept} bytes for the server and needs {LEAST}: a full \
             volume could not restart. Make it without `mkfs.ext4 -m 0`, or raise the reserve \
             of {device} with `tune2fs -m 5`",
            root.display()
        )));
    }
    let owned = |e: rustix::io::Errno| {
        io::Error::other(format!(
            "{}: giving the reserve to {owner}: {e}",
            root.display()
        ))
    };
    let mounted = fspick(rustix::fs::CWD, root, FsPickFlags::FSPICK_CLOEXEC).map_err(owned)?;
    fsconfig_set_string(&mounted, "resuid", owner.to_string()).map_err(owned)?;
    fsconfig_set_string(&mounted, "resgid", "0").map_err(owned)?;
    fsconfig_reconfigure(&mounted).map_err(owned)
}
