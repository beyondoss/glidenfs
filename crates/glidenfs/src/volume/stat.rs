//! The fields of an object's status that attributes are encoded from, read
//! through its pin (GETATTR) or by name under a directory's pin (READDIR).
use super::*;
use crate::status::{ACCESS, SERVERFAULT, WRONG_TYPE};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy)]
pub(super) struct Stat {
    pub(super) mode: u32,
    pub(super) len: u64,
    pub(super) ino: u64,
    pub(super) nlink: u64,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) rdev: (u32, u32),
    pub(super) blocks: u64,
    pub(super) atime: (i64, i64),
    pub(super) mtime: (i64, i64),
    pub(super) ctime: (i64, i64),
}

impl From<&Metadata> for Stat {
    fn from(m: &Metadata) -> Self {
        Self {
            mode: m.mode(),
            len: m.len(),
            ino: m.ino(),
            nlink: m.nlink(),
            uid: m.uid(),
            gid: m.gid(),
            rdev: (fs::major(m.rdev()), fs::minor(m.rdev())),
            blocks: m.blocks(),
            atime: (m.atime(), m.atime_nsec()),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

/// A status read by name, with what names the object and its mount.
pub(super) struct Named {
    pub(super) stat: Stat,
    pub(super) created: SystemTime,
}

/// The mount of the directory behind `dir`.
pub(super) fn mount_of(dir: &File) -> Result<u64> {
    let stat = fs::statx(dir, c"", AtFlags::EMPTY_PATH, fs::StatxFlags::MNT_ID)?;
    Ok(stat.stx_mnt_id)
}

/// The status of what `name` shows in `dir`, on the export's own mount: an
/// entry on another is refused as LOOKUP refuses it.
pub(super) fn named(_: &ForCaller<'_>, dir: &File, mount: u64, name: &[u8]) -> Result<Named> {
    let want = fs::StatxFlags::BASIC_STATS | fs::StatxFlags::BTIME | fs::StatxFlags::MNT_ID;
    let x = fs::statx(dir, name, AtFlags::SYMLINK_NOFOLLOW, want)?;
    if x.stx_mnt_id != mount {
        return Err(ACCESS);
    }
    let mode = u32::from(x.stx_mode);
    if fs::FileType::from_raw_mode(mode) == fs::FileType::Unknown {
        return Err(WRONG_TYPE);
    }
    if x.stx_mask & fs::StatxFlags::BTIME.bits() == 0 {
        return Err(SERVERFAULT);
    }
    let time = |t: fs::StatxTimestamp| (t.tv_sec, i64::from(t.tv_nsec));
    let born = Duration::new(
        u64::try_from(x.stx_btime.tv_sec).unwrap_or_default(),
        x.stx_btime.tv_nsec,
    );
    Ok(Named {
        stat: Stat {
            mode,
            len: x.stx_size,
            ino: x.stx_ino,
            nlink: u64::from(x.stx_nlink),
            uid: x.stx_uid,
            gid: x.stx_gid,
            rdev: (x.stx_rdev_major, x.stx_rdev_minor),
            blocks: x.stx_blocks,
            atime: time(x.stx_atime),
            mtime: time(x.stx_mtime),
            ctime: time(x.stx_ctime),
        },
        created: UNIX_EPOCH + born,
    })
}
