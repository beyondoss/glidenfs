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

/// Why an object was not opened.
pub(crate) enum NotOpened {
    /// The helper asked the file system, which refused.
    Refused(Errno),
    /// No reply in [`REPLY`].
    Slow,
    /// The helper is gone, or cannot be spoken to: nothing will open again.
    Gone(io::Error),
}

impl From<NotOpened> for io::Error {
    fn from(why: NotOpened) -> Self {
        match why {
            NotOpened::Refused(e) => e.into(),
            NotOpened::Slow => io::ErrorKind::TimedOut.into(),
            NotOpened::Gone(e) => e,
        }
    }
}

/// End this export's process: it can no longer resolve a handle, and its
/// supervisor says why when it gives up.
pub(crate) fn gone(cause: &io::Error) -> ! {
    crate::report::report(format_args!("stopping: the open helper is gone: {cause}"));
    std::process::exit(handover::HELPER_GONE)
}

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
        let opened = match self.open(&asked) {
            Ok(opened) => opened,
            Err(NotOpened::Gone(e)) => gone(&e),
            Err(why) => return Err(why.into()),
        };
        if Key::from(&opened.metadata()?) != Key::from(&root.tree.metadata()?) {
            return Err(io::Error::other("the open helper serves another volume"));
        }
        Ok(())
    }

    /// The object `asked` names, as a descriptor that only names it. The
    /// caller checks that it is the object it asked for.
    pub(crate) fn open(&self, asked: &[u8; NATIVE]) -> std::result::Result<File, NotOpened> {
        let lane = self.lane().map_err(NotOpened::Gone)?;
        handover::send(&*lane, asked, &[]).map_err(failed)?;
        loop {
            let mut reply = [0; NATIVE + 4];
            let (length, mut fds) = handover::message(&*lane, &mut reply).map_err(failed)?;
            if length == 0 {
                return Err(NotOpened::Gone(io::ErrorKind::UnexpectedEof.into()));
            }
            // A reply to a request that was given up on, by this process or an
            // earlier one, is dropped.
            let Some((echo, errno)) = reply.split_at_checked(NATIVE) else {
                continue;
            };
            if length != reply.len() || echo != asked {
                continue;
            }
            let errno = <[u8; 4]>::try_from(errno).map(i32::from_le_bytes);
            return match (errno, fds.pop()) {
                (Ok(0), Some(fd)) => Ok(File::from(fd)),
                (Ok(0), None) | (Err(_), _) => Err(NotOpened::Gone(io::Error::other(
                    "a reply that is none from the open helper",
                ))),
                (Ok(errno), _) => Err(NotOpened::Refused(Errno::from_raw_os_error(errno))),
            };
        }
    }

    /// The first free lane, else the one next in turn. The first, so that the
    /// helper has a thread at no more lanes than requests overlap.
    fn lane(&self) -> io::Result<std::sync::MutexGuard<'_, OwnedFd>> {
        for lane in &self.lanes {
            match lane.try_lock() {
                Ok(lane) => return Ok(lane),
                Err(TryLockError::Poisoned(_)) => {
                    return Err(io::Error::other("a poisoned lane"));
                }
                Err(TryLockError::WouldBlock) => {}
            }
        }
        let turn = self.next.fetch_add(1, Ordering::Relaxed);
        let lane = self
            .lanes
            .get(turn.checked_rem(self.lanes.len()).unwrap_or(0))
            .ok_or_else(|| io::Error::other("no lane"))?;
        crate::sync::lock_io(lane)
    }
}

/// A lane that timed out may be asked again; any other failure is its end.
fn failed(e: io::Error) -> NotOpened {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => NotOpened::Slow,
        _ => NotOpened::Gone(e),
    }
}

#[cfg(any(test, feature = "fixture"))]
pub(super) mod fixture;
#[cfg(test)]
mod tests;
