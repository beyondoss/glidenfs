//! The mount and what serves it: made once, kept while processes come and go
//! ([`crate::mounts`]), and its settings undone when it ends.
use super::{Config, abi, folder};
use crate::{haltpoll, log, sync::lock};
use rustix::{
    io::Errno,
    mount::{MountFlags, UnmountFlags},
};
use std::{
    ffi::CString,
    fs::File,
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    path::Path,
    sync::{Arc, Mutex},
};

/// What the file system is called in the mount table.
const SOURCE: &str = "glidenfs";
/// Read-ahead of the mount, in KiB: 16 MiB was measured to read 1.6 times as
/// fast as 4 MiB.
const READ_AHEAD_KIB: u32 = 16 << 10;
/// Compaction moving locked memory turns a kill into EIO (`slots.rs`).
const COMPACTION: &str = "/proc/sys/vm/compact_unevictable_allowed";
const MOUNTS: &str = "/proc/self/mountinfo";
/// `FUSE_MIN_READ_BUFFER`: what the kernel needs to hand over INIT.
const INIT_BUFFER: usize = 8192;

/// What outlives the process that serves a mount.
pub struct Device {
    /// `/dev/fuse`, mounted.
    pub(super) fuse: OwnedFd,
    /// The request slots.
    pub(super) memory: OwnedFd,
    /// The mount's root folder ([`folder`]), until the mount is unmounted.
    folder: Mutex<Option<Arc<OwnedFd>>>,
    /// What the compaction setting was before [`attach`].
    compaction: Option<String>,
    /// Halt polling raised while this is held.
    _halt_poll: Option<haltpoll::Hold>,
}

impl Device {
    /// A mount as an earlier process left it: its device, its memory file,
    /// its folder and the compaction setting it found.
    pub fn kept(
        fuse: OwnedFd,
        memory: OwnedFd,
        folder: Option<OwnedFd>,
        compaction: Option<String>,
    ) -> Self {
        Self {
            fuse,
            memory,
            folder: Mutex::new(folder.map(Arc::new)),
            compaction,
            _halt_poll: haltpoll::Paths::default().hold(),
        }
    }

    /// A device whose other end has had its INIT answered, with new slots.
    #[cfg(feature = "fixture")]
    pub fn unmounted(fuse: OwnedFd, config: Config) -> io::Result<Self> {
        Ok(Self::kept(fuse, super::slots::memory(config)?, None, None))
    }

    /// The device and the memory file, to keep for a successor.
    pub fn descriptors(&self) -> (BorrowedFd<'_>, BorrowedFd<'_>) {
        (self.fuse.as_fd(), self.memory.as_fd())
    }

    /// The mount's root folder, unless [`Device::let_go`] has closed it.
    pub fn folder(&self) -> Option<Arc<OwnedFd>> {
        lock(&self.folder).clone()
    }

    /// Close the folder of a mount that is in no mount table any more: it
    /// alone kept the file system, whose end the readers then see.
    pub fn let_go(&self) {
        lock(&self.folder).take();
    }

    /// What the compaction setting was before the mount.
    pub fn compaction(&self) -> Option<&str> {
        self.compaction.as_deref()
    }

    /// The requests of earlier processes that have no answer: what
    /// [`serve`](super::serve) will hand out again.
    pub fn unanswered(&self, config: Config) -> io::Result<Vec<u64>> {
        super::slots::held(&self.memory, config)
    }

    /// Have `bytes` more of the memory file outlive the process, for what the
    /// caller keeps there. Once, before the mount is served.
    pub fn reserve(&self, config: Config, bytes: u64) -> io::Result<()> {
        super::slots::reserve(&self.memory, config, bytes).map(drop)
    }

    /// Where in a memory file of `config` the reserved bytes start.
    pub fn kept_base(config: Config) -> io::Result<u64> {
        super::slots::reserved(config)
    }

    /// The memory file, and where in it the reserved bytes start.
    pub fn reserved(&self, config: Config) -> io::Result<(File, u64)> {
        let file = File::from(self.memory.try_clone()?);
        Ok((file, super::slots::reserved(config)?))
    }
}

impl Drop for Device {
    /// Put compaction back, unless another mount of ours still needs it off.
    fn drop(&mut self) {
        let Some(before) = self.compaction.take() else {
            return;
        };
        let others = std::fs::read_to_string(MOUNTS).map_or(true, |m| ours(&m));
        if !others && let Err(e) = std::fs::write(COMPACTION, before) {
            log(format_args!("restoring {COMPACTION}: {e}"));
        }
    }
}

/// Mount at `target`, make the slots, answer the kernel's INIT and open the
/// root folder. Needs CAP_SYS_ADMIN. Stops compaction moving locked memory,
/// for the whole machine, until the [`Device`] is dropped.
pub fn attach(target: &Path, config: Config) -> io::Result<Device> {
    let uname = rustix::system::uname();
    let release = uname.release().to_string_lossy();
    if syncs_past_writes(&release) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "Linux {release} ends a sync of a FUSE mount with its writes still out, so a lock \
                 would be let go before them: use 6.18.20, 6.19.10 or an earlier kernel"
            ),
        ));
    }
    // A mount left by a process that had nowhere to keep it answers nothing.
    if matches!(rustix::fs::stat(target), Err(Errno::NOTCONN)) {
        detach(target)?;
    }
    let fuse: OwnedFd = File::options()
        .read(true)
        .write(true)
        .open("/dev/fuse")?
        .into();
    let memory = super::slots::memory(config)?;
    let options = format!(
        "fd={},rootmode=40000,user_id={},group_id={},allow_other,default_permissions",
        fuse.as_raw_fd(),
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    let options = CString::new(options)?;
    rustix::mount::mount(
        SOURCE,
        target,
        "fuse",
        MountFlags::NOSUID | MountFlags::NODEV,
        options.as_c_str(),
    )?;
    let mut device = Device::kept(fuse, memory, None, None);
    device.compaction = stop_compaction();
    let made = init(&device.fuse, config).and_then(|()| {
        // Only now: the INIT reply caps the read-ahead it was offered.
        read_ahead(target)?;
        folder::open(&device.fuse, target, config)
    });
    match made {
        Ok(folder) => device.folder = Mutex::new(Some(Arc::new(folder))),
        Err(e) => {
            if let Err(e) = detach(target) {
                log(format_args!("a mount half made stays: {e}"));
            }
            return Err(e);
        }
    }
    Ok(device)
}

/// Whether `release` is a kernel where no wait for one mount's writes exists:
/// it counts none in `/proc/meminfo` (6.16 and later) and its `syncfs` skips
/// FUSE ([`syncer`](crate::syncer)), which upstream marks with
/// `SB_I_NO_DATA_INTEGRITY` from 6.18.21, 6.19.11 and 7.0. The releases just
/// before those skip only a mount with the writeback cache, which ours is not.
fn syncs_past_writes(release: &str) -> bool {
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|part| part.parse::<u32>().unwrap_or(0));
    let mut next = || parts.next().unwrap_or(0);
    match (next(), next(), next()) {
        (6, 18, patch) => patch >= 21,
        (6, 19, patch) => patch >= 11,
        (major, ..) => major >= 7,
    }
}

/// Unmount what [`attach`] mounted, at once.
pub fn detach(target: &Path) -> io::Result<()> {
    Ok(rustix::mount::unmount(target, UnmountFlags::DETACH)?)
}

/// What the setting was, if it could be turned off. Without it the mount
/// works and a kill under compaction may show a program EIO.
fn stop_compaction() -> Option<String> {
    let stopped = std::fs::read_to_string(COMPACTION)
        .and_then(|before| std::fs::write(COMPACTION, "0").map(|()| before));
    match stopped {
        Ok(before) => Some(before),
        Err(e) => {
            log(format_args!("{COMPACTION} stays as it is: {e}"));
            None
        }
    }
}

/// INIT is the first request of a mount and comes once: whoever mounts answers
/// it, so no server has to know whether it is the first.
fn init(fuse: &OwnedFd, config: Config) -> io::Result<()> {
    let mut request = [0; INIT_BUFFER];
    let read = rustix::io::read(fuse, &mut request)?;
    let offer = request
        .get(..read)
        .and_then(|r| Some((abi::Header::read(r)?, r.get(abi::IN_HEADER..)?)))
        .filter(|(header, _)| header.opcode == abi::opcode::INIT)
        .and_then(|(header, body)| Some((header.unique, abi::InitIn::read(body)?)));
    let mut out = [0; abi::OUT_HEADER + abi::INIT_OUT];
    let Some((unique, offer)) = offer else {
        return Err(Errno::PROTO.into());
    };
    let reply = abi::InitOut::answer(offer, config).bytes();
    Ok(abi::reply(fuse.as_fd(), &mut out, unique, 0, &reply)?)
}

/// Set the read-ahead of the mount at `target`.
fn read_ahead(target: &Path) -> io::Result<()> {
    let table = std::fs::read_to_string(MOUNTS)?;
    let device = device_in(&table, &std::path::absolute(target)?)
        .ok_or_else(|| io::Error::other("the mount is not in the mount table"))?;
    std::fs::write(
        format!("/sys/class/bdi/{device}/read_ahead_kb"),
        READ_AHEAD_KIB.to_string(),
    )
}

/// The `major:minor` of the mount at `target` in the mount table now.
pub(crate) fn device_at(target: &Path) -> io::Result<Option<String>> {
    let table = std::fs::read_to_string(MOUNTS)?;
    Ok(device_in(&table, &std::path::absolute(target)?).map(str::to_owned))
}

/// Whether a mount of the file system `device` is in `table`, anywhere.
pub(crate) fn listed(table: &str, device: &str) -> bool {
    table
        .lines()
        .any(|line| line.split(' ').nth(2) == Some(device))
}

fn device_in<'a>(table: &'a str, target: &Path) -> Option<&'a str> {
    device_of(table, &target.to_string_lossy())
}

/// The `major:minor` of the last mount at `target` in a `mountinfo` table:
/// found there, because asking the mount would be asking a server.
fn device_of<'a>(table: &'a str, target: &str) -> Option<&'a str> {
    table.lines().rev().find_map(|line| {
        let mut fields = line.split(' ').skip(2);
        let device = fields.next()?;
        let point = unescaped(fields.nth(1)?);
        (point == target).then_some(device)
    })
}

/// `mountinfo` writes space, tab, newline and backslash as octal.
fn unescaped(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Whether the table still holds a mount of ours.
fn ours(table: &str) -> bool {
    let ours = format!(" - fuse {SOURCE} ");
    table.lines().any(|line| line.contains(&ours))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unit test, because no run has a mount point with a space or a second
    /// mount to leave behind. The line format is proc(5)'s.
    #[test]
    fn a_mount_is_found_by_its_point() {
        let table = "36 35 98:0 / /mnt rw - ext4 /dev/root rw\n\
                     41 36 0:52 / /mnt/a\\040b rw shared:1 - fuse glidenfs rw\n";
        assert_eq!(device_of(table, "/mnt/a b"), Some("0:52"));
        assert_eq!(device_of(table, "/mnt/a"), None);
        assert!(ours(table));
        assert!(!ours("36 35 98:0 / /mnt rw - ext4 /dev/root rw\n"));
    }
}
