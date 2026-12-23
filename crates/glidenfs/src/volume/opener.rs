//! The export's end of its volume's open helper (`glidenfs-prepare --open`):
//! one request at a time on each lane.
use super::*;
use crate::handover;
use name_to_handle_at::{AT_EMPTY_PATH, name_to_handle_at};
use rustix::net::sockopt;
use std::{
    os::fd::OwnedFd,
    sync::{TryLockError, atomic::AtomicUsize},
    time::Duration,
};

/// How long a reply may take.
const REPLY: Duration = Duration::from_secs(5);
/// An ext4 handle: inode and generation, little-endian.
pub(crate) const NATIVE: usize = 8;

pub(crate) struct Opener {
    lanes: Vec<Mutex<OwnedFd>>,
    next: AtomicUsize,
}

impl Opener {
    pub(crate) fn new(lanes: Vec<OwnedFd>) -> io::Result<Self> {
        if lanes.is_empty() {
            return Err(io::Error::other("no lane to the open helper"));
        }
        for lane in &lanes {
            sockopt::set_socket_timeout(lane, sockopt::Timeout::Recv, Some(REPLY))?;
        }
        Ok(Self {
            lanes: lanes.into_iter().map(Mutex::new).collect(),
            next: AtomicUsize::new(0),
        })
    }

    /// Refuse to serve unless the helper opens what `root` serves.
    pub(crate) fn check(&self, root: &VolumeRoot) -> io::Result<()> {
        let (handle, _) = name_to_handle_at(&root.tree, Path::new(""), AT_EMPTY_PATH)?;
        let asked = <[u8; NATIVE]>::try_from(handle.handle.as_slice())
            .map_err(|e| io::Error::other(format!("a volume that is not ext4: {e}")))?;
        let opened = self.open(&asked)?;
        if Key::from(&opened.metadata()?) != Key::from(&root.tree.metadata()?) {
            return Err(io::Error::other("the open helper serves another volume"));
        }
        Ok(())
    }

    /// The object `asked` names, as a descriptor that only names it. The
    /// caller checks that it is the object it asked for.
    pub(crate) fn open(&self, asked: &[u8; NATIVE]) -> io::Result<File> {
        let lane = self.lane()?;
        handover::send(&*lane, asked, &[])?;
        loop {
            let mut reply = [0; NATIVE + 4];
            let (length, mut fds) = handover::message(&*lane, &mut reply)?;
            if length == 0 {
                return Err(io::Error::other("the open helper is gone"));
            }
            // A reply to a request that was given up on, by this process or an
            // earlier one, is dropped.
            let (echo, errno) = reply.split_at(NATIVE);
            if length != reply.len() || echo != asked {
                continue;
            }
            let errno = i32::from_le_bytes(errno.try_into().map_err(io::Error::other)?);
            if errno != 0 {
                return Err(io::Error::from_raw_os_error(errno));
            }
            return fds
                .pop()
                .map(File::from)
                .ok_or_else(|| io::Error::other("no descriptor from the open helper"));
        }
    }

    /// A free lane, else the one next in turn.
    fn lane(&self) -> io::Result<std::sync::MutexGuard<'_, OwnedFd>> {
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let in_turn = |step: usize| {
            self.lanes
                .get(start.wrapping_add(step) % self.lanes.len().max(1))
        };
        for step in 0..self.lanes.len() {
            match in_turn(step).map(Mutex::try_lock) {
                Some(Ok(lane)) => return Ok(lane),
                Some(Err(TryLockError::Poisoned(_))) => {
                    return Err(io::Error::other("a poisoned lane"));
                }
                _ => {}
            }
        }
        let lane = in_turn(0).ok_or_else(|| io::Error::other("no lane"))?;
        crate::sync::lock_io(lane)
    }
}
