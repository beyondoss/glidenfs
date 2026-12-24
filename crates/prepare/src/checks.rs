//! What a volume root must be before an export of it starts. Every path below
//! it that root later acts on is then fixed: no one else can change a name on
//! the way.
use crate::arguments::Request;
use glidenfs_kernels::identity::PRIVATE;
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, Statx, StatxFlags};
use std::{
    io,
    os::fd::{AsFd, OwnedFd},
    path::{Component, Path},
};

const MODE: u16 = 0o7777;
/// Group and other write.
const OTHERS_WRITE: u16 = 0o022;
/// Any access by group or other.
const OTHERS: u16 = 0o077;
const ROOT_MODE: u16 = 0o700;
/// The inode of an ext4 file system's own root directory.
const EXT4_ROOT: u64 = 2;
/// `statfs`'s magic number of ext2, ext3 and ext4.
const EXT4_MAGIC: fs::FsWord = 0xef53;
/// The one answer for any other layout: none is converted.
const NOT_A_VOLUME: &str = "not a volume: it needs a directory v000 and a directory private \
     (owned by the private id 4294967294, closed to everyone else), both on the root's own mount; \
     no other layout is converted";

fn refused(path: &Path, why: &str) -> io::Error {
    io::Error::other(format!("{}: {why}", path.display()))
}

/// No two roots are one inside the other: a root's tree would hold another
/// export.
pub(crate) fn apart(exports: &[Request]) -> io::Result<()> {
    for (index, one) in exports.iter().enumerate() {
        for other in exports.iter().skip(index + 1) {
            if one.root.starts_with(&other.root) || other.root.starts_with(&one.root) {
                return Err(refused(&one.root, "two exports share a volume root"));
            }
        }
    }
    Ok(())
}

/// The volume carries no revocation marker. [`volume_root`] has checked that
/// only root and the private id can change what is here.
pub(crate) fn not_revoked(root: &Path) -> io::Result<()> {
    let marker = root.join("private/.glidenfs-revoked");
    match fs::lstat(&marker) {
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Ok(_) => Err(refused(root, "revoked")),
        Err(e) => Err(refused(&marker, &e.to_string())),
    }
}

/// The directory `name` in `parent`, never through a link.
fn directory(parent: impl AsFd, name: &Path, shown: &Path) -> io::Result<(OwnedFd, Statx)> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = fs::openat(parent, name, flags, Mode::empty())
        .map_err(|e| refused(shown, &e.to_string()))?;
    let want = StatxFlags::BASIC_STATS | StatxFlags::MNT_ID;
    let stat = fs::statx(&fd, c"", AtFlags::EMPTY_PATH, want)?;
    if FileType::from_raw_mode(stat.stx_mode.into()) != FileType::Directory {
        return Err(refused(
            shown,
            "not a directory (a symbolic link is not followed)",
        ));
    }
    Ok((fd, stat))
}

/// `root` is the root directory of an ext4 file system, root's, mode 0700,
/// below directories only root can write, and holds `v000` and a `private`
/// directory of the private id (which no window holds) closed to everyone
/// else, both on its own mount.
pub(crate) fn volume_root(root: &Path) -> io::Result<()> {
    let mut components = root.components();
    if components.next() != Some(Component::RootDir) {
        return Err(refused(root, "not an absolute path"));
    }
    let (mut here, mut stat) = directory(fs::CWD, Path::new("/"), Path::new("/"))?;
    let mut shown = Path::new("/").to_path_buf();
    for component in components {
        let Component::Normal(name) = component else {
            return Err(refused(root, "not a plain path"));
        };
        if stat.stx_uid != 0 || stat.stx_mode & OTHERS_WRITE != 0 {
            return Err(refused(
                &shown,
                "a parent that someone besides root can write",
            ));
        }
        shown.push(name);
        (here, stat) = directory(&here, Path::new(name), &shown)?;
    }
    if stat.stx_uid != 0 || stat.stx_mode & MODE != ROOT_MODE {
        return Err(refused(root, "a volume root is owned by root, mode 0700"));
    }
    // One export a file system: the open helper reaches every inode of it, and
    // two exports of one file system would not exclude each other.
    if stat.stx_ino != EXT4_ROOT || fs::fstatfs(&here)?.f_type != EXT4_MAGIC {
        return Err(refused(
            root,
            "not a volume: a volume root is the root directory of an ext4 file system of its own",
        ));
    }
    for (name, private) in [("v000", false), ("private", true)] {
        let path = root.join(name);
        // The one message, then which directory failed which rule.
        let not_a_volume =
            |why: &str| refused(root, &format!("{NOT_A_VOLUME} ({}: {why})", path.display()));
        let (_, inner) =
            directory(&here, Path::new(name), &path).map_err(|e| not_a_volume(&e.to_string()))?;
        if inner.stx_mnt_id != stat.stx_mnt_id {
            return Err(not_a_volume("not on the volume root's own mount"));
        }
        if private && (inner.stx_uid != PRIVATE || inner.stx_mode & OTHERS != 0) {
            return Err(not_a_volume(&format!(
                "owned by {} with mode {:o}",
                inner.stx_uid,
                inner.stx_mode & MODE
            )));
        }
    }
    Ok(())
}
