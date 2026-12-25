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
    os::unix::fs::{FileExt, FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

/// The least a volume may keep back. A save of the client records (at most
/// 66,640 bytes, twice) and of the write verifier takes under 192 KiB; the
/// rest is for the opens and locks a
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

/// The name under `/dev` that `sys`, a sysfs, gives block device `device`: the
/// kernel's own, there with or without udev and its links.
fn name_of(sys: &Path, device: u64) -> io::Result<PathBuf> {
    let (major, minor) = (rustix::fs::major(device), rustix::fs::minor(device));
    let uevent = sys.join(format!("dev/block/{major}:{minor}/uevent"));
    let said = fs::read_to_string(&uevent)
        .map_err(|e| io::Error::other(format!("{}: {e}", uevent.display())))?;
    said.lines()
        .find_map(|line| line.strip_prefix("DEVNAME="))
        // Below /dev only.
        .filter(|name| !name.is_empty() && !name.starts_with('/') && !name.contains(".."))
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other(format!("{}: no DEVNAME", uevent.display())))
}

/// Whether a node that is `block` and stands for `found` is device `wanted`.
fn is_that_device(block: bool, found: u64, wanted: u64) -> bool {
    block && found == wanted
}

/// Block device `device`, opened to read: a node that is another device is
/// refused.
fn open_device(sys: &Path, dev: &Path, device: u64) -> io::Result<(File, PathBuf)> {
    let node = dev.join(name_of(sys, device)?);
    let named = |e: io::Error| io::Error::other(format!("{}: {e}", node.display()));
    let file = File::open(&node).map_err(named)?;
    let found = file.metadata().map_err(named)?;
    if !is_that_device(found.file_type().is_block_device(), found.rdev(), device) {
        return Err(named(io::Error::other(
            "not the block device the volume is mounted from",
        )));
    }
    Ok((file, node))
}

/// Give the reserve of the file system mounted at `root` to `owner`, a host
/// id. A volume that keeps back less than [`LEAST`] is refused.
pub(crate) fn give(root: &Path, owner: u32) -> io::Result<()> {
    let failed = |e: io::Error| io::Error::other(format!("{}: {e}", root.display()));
    let device = fs::metadata(root)?.dev();
    let (file, device) =
        open_device(Path::new("/sys"), Path::new("/dev"), device).map_err(failed)?;
    let device = device.display();
    let mut superblock = [0; SUPERBLOCK_BYTES];
    file.read_exact_at(&mut superblock, SUPERBLOCK_AT)
        .map_err(|e| failed(io::Error::other(format!("{device}: {e}"))))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A sysfs that says `uevent` of device 7:3, below a fresh folder.
    fn sys(name: &str, uevent: &str) -> io::Result<PathBuf> {
        let root = std::env::temp_dir().join(format!("gnfs-sys-{name}-{}", std::process::id()));
        let device = root.join("dev/block/7:3");
        fs::create_dir_all(&device)?;
        fs::write(device.join("uevent"), uevent)?;
        Ok(root)
    }

    #[test]
    fn a_device_is_found_by_the_name_its_kernel_gives_it() -> io::Result<()> {
        let device = rustix::fs::makedev(7, 3);
        let root = sys("named", "MAJOR=7\nMINOR=3\nDEVNAME=vdb\nDEVTYPE=disk\n")?;
        assert_eq!(name_of(&root, device)?, PathBuf::from("vdb"));
        fs::remove_dir_all(&root)?;
        for (case, uevent) in [("none", "MAJOR=7\n"), ("out", "DEVNAME=../etc/shadow\n")] {
            let root = sys(case, uevent)?;
            assert!(name_of(&root, device).is_err(), "{uevent}");
            fs::remove_dir_all(&root)?;
        }
        Ok(())
    }

    #[test]
    fn only_the_block_device_asked_for_is_taken() -> io::Result<()> {
        assert!(is_that_device(true, 5, 5));
        assert!(!is_that_device(true, 4, 5), "another device");
        assert!(!is_that_device(false, 5, 5), "no block device");
        // A file that lies where the node should be is opened and refused.
        let root = sys("file", "DEVNAME=vdb\n")?;
        fs::write(root.join("vdb"), b"not a device")?;
        let refused = open_device(&root, &root, rustix::fs::makedev(7, 3));
        assert!(refused.is_err_and(|e| e.to_string().contains("not the block device")));
        fs::remove_dir_all(&root)
    }
}
