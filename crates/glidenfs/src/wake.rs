//! Waking a thread that waits in `poll(2)`. A leaf.
use rustix::event::{EventfdFlags, eventfd};
use rustix::io::Errno;
use std::{os::fd::OwnedFd, sync::OnceLock};

/// An eventfd made on first use. Without a spare descriptor there is none,
/// and the waiter looks again on a short timer instead.
#[derive(Default)]
pub(crate) struct Wake(OnceLock<Option<OwnedFd>>);

impl Wake {
    pub(crate) fn fd(&self) -> Option<&OwnedFd> {
        self.0
            .get_or_init(|| eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).ok())
            .as_ref()
    }

    pub(crate) fn notify(&self) {
        if let Some(fd) = self.fd() {
            // EAGAIN means the counter is already readable.
            while rustix::io::write(fd, &1u64.to_ne_bytes()) == Err(Errno::INTR) {}
        }
    }

    /// Consume the wakeups so far. The waiter checks its conditions after.
    pub(crate) fn drain(&self) -> std::io::Result<()> {
        let Some(fd) = self.fd() else {
            return Ok(());
        };
        match rustix::io::read(fd, &mut [0; 8]) {
            Ok(_) | Err(Errno::INTR | Errno::AGAIN) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// A wake with no descriptor, as under descriptor pressure.
    #[cfg(test)]
    pub(crate) fn without_descriptor() -> Self {
        Self(OnceLock::from(None))
    }
}
