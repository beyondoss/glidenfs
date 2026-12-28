//! The mount and what only the process holding it does: made once, kept while
//! servers come and go, and its settings undone when it ends.
use super::{Config, abi};
use crate::{haltpoll, log, syncer::Mounted};
use rustix::{
    io::Errno,
    mount::{MountFlags, UnmountFlags},
};
use std::{
    ffi::CString,
    fs::File,
    io,
    os::fd::{AsFd, AsRawFd, OwnedFd},
    path::Path,
    process::{Command, Stdio},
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

/// What the parent keeps so that a server can be started, and started again.
pub struct Device {
    /// `/dev/fuse`, mounted.
    pub(super) fuse: OwnedFd,
    /// The request slots.
    pub(super) memory: OwnedFd,
    /// What the compaction setting was before [`attach`].
    compaction: Option<String>,
    /// Halt polling raised, from [`attach`] until the drop.
    _halt_poll: Option<haltpoll::Hold>,
    /// Where it is mounted: known to the process that mounted it only.
    pub(crate) mounted: Option<Mounted>,
}

impl Device {
    /// The device and slots a parent handed over as stdin and stdout. Stdout
    /// becomes stderr, so that nothing printed lands in the slots.
    pub fn inherited() -> io::Result<Self> {
        let device = Self {
            fuse: rustix::io::dup(rustix::stdio::stdin())?,
            memory: rustix::io::dup(rustix::stdio::stdout())?,
            compaction: None,
            _halt_poll: None,
            mounted: None,
        };
        rustix::stdio::dup2_stdout(rustix::stdio::stderr())?;
        Ok(device)
    }

    /// Give `server`, a command yet to be run, the device and the slots as its
    /// stdin and stdout, where [`Device::inherited`] finds them.
    pub fn hand_over(&self, server: &mut Command) -> io::Result<()> {
        let pass = |fd: &OwnedFd| fd.try_clone().map(Stdio::from);
        server.stdin(pass(&self.fuse)?).stdout(pass(&self.memory)?);
        Ok(())
    }

    /// The requests of earlier servers that have no answer: what
    /// [`serve`](super::serve) will hand out again.
    pub fn unanswered(&self, config: Config) -> io::Result<Vec<u64>> {
        super::slots::held(&self.memory, config)
    }

    /// Have `bytes` more of the memory file outlive the servers, for what
    /// the caller keeps there. Once, before any server starts.
    pub fn reserve(&self, config: Config, bytes: u64) -> io::Result<()> {
        super::slots::reserve(&self.memory, config, bytes).map(drop)
    }

    /// The memory file, and where in it the reserved bytes start.
    pub fn reserved(&self, config: Config) -> io::Result<(File, u64)> {
        let file = File::from(self.memory.try_clone()?);
        Ok((file, super::slots::reserved(config)?))
    }

    /// How many servers have got as far as serving: what tells a supervisor
    /// that a start worked.
    pub fn served(&self) -> io::Result<u64> {
        super::slots::served(&self.memory)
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

/// Mount at `target`, make the slots and answer the kernel's INIT. The caller
/// then opens nothing on the mount: a successor it starts would close that
/// file while it has no server, and both would wait for ever. Needs
/// CAP_SYS_ADMIN. Stops compaction moving locked memory, for the whole
/// machine, until the [`Device`] is dropped.
pub fn attach(target: &Path, config: Config) -> io::Result<Device> {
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
    let mut device = Device {
        fuse,
        memory,
        compaction: None,
        _halt_poll: haltpoll::Paths::default().hold(),
        mounted: None,
    };
    device.compaction = stop_compaction();
    init(&device.fuse, config)?;
    // Only now: the INIT reply caps the read-ahead it was offered.
    device.mounted = Some(read_ahead(target)?);
    Ok(device)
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

/// Set the read-ahead of the mount at `target`, and say what is there.
fn read_ahead(target: &Path) -> io::Result<Mounted> {
    let target = std::path::absolute(target)?;
    let table = std::fs::read_to_string(MOUNTS)?;
    let device = device_of(&table, &target.to_string_lossy())
        .ok_or_else(|| io::Error::other("the mount is not in the mount table"))?;
    std::fs::write(
        format!("/sys/class/bdi/{device}/read_ahead_kb"),
        READ_AHEAD_KIB.to_string(),
    )?;
    let device = device.to_owned();
    Ok(Mounted { target, device })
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
