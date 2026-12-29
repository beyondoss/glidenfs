//! The export's backing store must be able to keep what FILE_SYNC4 and
//! DATA_SYNC4 acknowledge (RFC 8881 §18.32.4 stable storage). Refuse to start
//! on one that cannot, with a typed error, rather than claim durability the
//! filesystem does not give.
use rustix::fs;
use std::{fmt, fs::File, io, os::unix::fs::MetadataExt};

const TMPFS: u64 = 0x0102_1994;
const RAMFS: u64 = 0x8584_58f6;
const EXT4: u64 = 0xef53;

/// Where the server's empty root has what it keeps of the host.
pub(crate) const HOST: &str = "/host";

/// Why a backing store cannot persist an acknowledged write.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotDurable {
    /// Memory-backed filesystem: `fsync` succeeds and nothing is kept.
    Volatile(&'static str),
    /// Mount option that turns the device flush into a no-op.
    NoFlush(&'static str),
    /// An ext4 that does not write data before the names and sizes that
    /// point to it.
    Unordered,
}

impl fmt::Display for NotDurable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Volatile(kind) => write!(f, "export is on {kind}, which cannot persist writes"),
            Self::NoFlush(opt) => write!(f, "export mount option {opt} disables device flush"),
            Self::Unordered => write!(f, "export is on ext4 without data=ordered"),
        }
    }
}

impl std::error::Error for NotDurable {}

/// Pure decision: filesystem type and every mount/superblock option string
/// that applies to the export's device.
pub(crate) fn verdict<'a>(
    f_type: u64,
    options: impl IntoIterator<Item = &'a str>,
) -> Result<(), NotDurable> {
    match f_type {
        TMPFS => return Err(NotDurable::Volatile("tmpfs")),
        RAMFS => return Err(NotDurable::Volatile("ramfs")),
        _ => {}
    }
    for opts in options {
        for opt in opts.split(',') {
            match opt {
                "nobarrier" => return Err(NotDurable::NoFlush("nobarrier")),
                "barrier=0" => return Err(NotDurable::NoFlush("barrier=0")),
                _ => {}
            }
        }
    }
    Ok(())
}

/// Pure decision: `options` as `/proc/fs/ext4` lists them, one a line, every
/// one in force whether or not it is a default. The server relies on
/// `data=ordered`: a new object's flush and an owner's sync commit data
/// written earlier before the metadata that shows it.
fn ordered(options: &str) -> Result<(), NotDurable> {
    if options.lines().any(|line| line == "data=ordered") {
        Ok(())
    } else {
        Err(NotDurable::Unordered)
    }
}

/// Where a confined server has the two directories of the host that say what
/// an ext4 was mounted with.
fn host() -> &'static str {
    if crate::identity::confined() {
        HOST
    } else {
        ""
    }
}

/// The options in force on the ext4 of device `id` (a "major:minor" id).
fn ext4_options(id: &str) -> io::Result<String> {
    #[allow(
        clippy::disallowed_methods,
        reason = "a fact about the host, not the export"
    )]
    let device = std::fs::read_link(format!("{}/sys/dev/block/{id}", host()))?;
    let name = device
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other(format!("no name for device {id}")))?;
    #[allow(
        clippy::disallowed_methods,
        reason = "a fact about the host, not the export"
    )]
    let options = std::fs::read_to_string(format!("{}/proc/fs/ext4/{name}/options", host()));
    options
}

/// Refuse to lend folders of an export that is not on ext4: an owner's sync
/// rests on the order its journal commits in.
pub(crate) fn require_ext4(file: &File) -> io::Result<()> {
    if fs::fstatfs(file)?.f_type.cast_unsigned() != EXT4 {
        return Err(io::Error::other("--owners needs the export on ext4"));
    }
    Ok(())
}

/// Option strings of every mountinfo entry on `dev` (a "major:minor" id).
fn device_options(mountinfo: &str, dev: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in mountinfo.lines() {
        let Some((head, tail)) = line.split_once(" - ") else {
            continue;
        };
        let mut head = head.split(' ');
        if head.nth(2) != Some(dev) {
            continue;
        }
        out.extend(head.nth(2).map(str::to_owned)); // per-mount options
        out.extend(tail.split(' ').nth(2).map(str::to_owned)); // superblock options
    }
    out
}

/// Fail before READY unless the export's store can persist acknowledged writes.
pub(crate) fn require_durable(file: &File) -> io::Result<()> {
    let st = fs::fstatfs(file)?;
    let dev = file.metadata()?.dev();
    let id = format!("{}:{}", fs::major(dev), fs::minor(dev));
    #[allow(
        clippy::disallowed_methods,
        reason = "a fact about the host, not the export"
    )]
    let info = std::fs::read_to_string("/proc/self/mountinfo")?;
    let options = device_options(&info, &id);
    let f_type = st.f_type.cast_unsigned();
    verdict(f_type, options.iter().map(String::as_str)).map_err(io::Error::other)?;
    // A detached mount of a device mounted nowhere this process sees has no
    // line there. ext4 lists its own options below; nothing else is judged.
    if f_type != EXT4 && options.is_empty() {
        return Err(io::Error::other(
            "export's mount options are not to be seen: it is not on ext4",
        ));
    }
    if f_type == EXT4 {
        ordered(&ext4_options(&id)?).map_err(io::Error::other)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Kept: a pure decision over a mountinfo line; a wire test cannot provision a memory filesystem.
    #[test]
    fn memory_filesystems_are_refused() {
        assert_eq!(verdict(TMPFS, []), Err(NotDurable::Volatile("tmpfs")));
        assert_eq!(verdict(RAMFS, []), Err(NotDurable::Volatile("ramfs")));
        assert_eq!(
            verdict(0xef53, ["rw,relatime", "rw,errors=remount-ro"]),
            Ok(())
        );
    }

    // Kept: a pure decision over mount options; no wire path provisions nobarrier.
    #[test]
    fn disabled_flush_is_refused() {
        assert_eq!(
            verdict(0xef53, ["rw,nobarrier"]),
            Err(NotDurable::NoFlush("nobarrier"))
        );
        assert_eq!(
            verdict(0xef53, ["rw", "rw,barrier=0"]),
            Err(NotDurable::NoFlush("barrier=0"))
        );
    }

    // Kept: a pure decision over the listed options; the fixtures mount ordered.
    #[test]
    fn only_ordered_journaling_is_taken() {
        assert_eq!(ordered("rw\ndata=ordered\nbarrier"), Ok(()));
        assert_eq!(ordered("rw\ndata=writeback"), Err(NotDurable::Unordered));
        assert_eq!(ordered("rw\ndata=journal"), Err(NotDurable::Unordered));
    }

    // Kept: a mountinfo parser edge; no wire path.
    #[test]
    fn options_are_read_per_device() {
        let info = "36 35 8:1 / /x rw,relatime shared:1 - ext4 /dev/sda1 rw,nobarrier\n\
                    37 35 8:2 / /y rw master:2 - ext4 /dev/sda2 rw\n";
        assert_eq!(device_options(info, "8:1"), ["rw,relatime", "rw,nobarrier"]);
        assert_eq!(device_options(info, "8:2"), ["rw", "rw"]);
    }

    #[test]
    fn a_real_tmpfs_directory_is_refused() -> io::Result<()> {
        let dir = std::path::Path::new("/dev/shm");
        let file = File::open(dir)?;
        if fs::fstatfs(&file)?.f_type.cast_unsigned() != TMPFS {
            return Err(io::Error::other("/dev/shm is not tmpfs"));
        }
        let err = require_durable(&file).err().ok_or(io::ErrorKind::Other)?;
        let inner = err.get_ref().ok_or(io::ErrorKind::Other)?;
        assert_eq!(
            inner.downcast_ref::<NotDurable>(),
            Some(&NotDurable::Volatile("tmpfs"))
        );
        Ok(())
    }
}
