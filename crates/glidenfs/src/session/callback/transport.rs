//! A single owner reads and writes each TCP stream, even when another
//! transport changes its callback parameters via BACKCHANNEL_CTL.
use super::*;
use crate::status::DELAY;
use rustix::event::{EventfdFlags, PollFd, PollFlags, Timespec, eventfd, poll};
use rustix::io::Errno;
use std::{net::TcpStream, os::fd::OwnedFd};

pub(super) struct Wake {
    fd: Option<OwnedFd>,
    dirty: AtomicBool,
}

impl Wake {
    // A retransmitted CREATE_SESSION must still return its original
    // grant when no spare eventfd is available. Poll only in that case.
    fn wait_without_fd(&self, stream: &TcpStream) -> io::Result<bool> {
        let deadline = Instant::now() + crate::rpc::BACK_WAIT;
        let mut fds = [PollFd::new(stream, PollFlags::IN)];
        while !self.dirty.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let slice = remaining.min(std::time::Duration::from_millis(100));
            // discard: TryFromIntError carries no information; the size is the caller's
            let timeout = Timespec::try_from(slice).map_err(|_| io::ErrorKind::InvalidInput)?;
            match poll(&mut fds, Some(&timeout)) {
                Ok(0) | Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
                Ok(_) => return Ok(true),
            }
        }
        Ok(false)
    }

    pub(super) fn notify(&self) {
        if !self.dirty.swap(true, Ordering::AcqRel)
            && let Some(fd) = &self.fd
        {
            // EAGAIN means the counter is already readable.
            while rustix::io::write(fd, &1u64.to_ne_bytes()) == Err(Errno::INTR) {}
        }
    }

    fn wait(&self, stream: &TcpStream) -> io::Result<bool> {
        if self.dirty.load(Ordering::Acquire) {
            return Ok(false);
        }
        let Some(fd) = &self.fd else {
            return self.wait_without_fd(stream);
        };
        let mut fds = [
            PollFd::new(stream, PollFlags::IN),
            PollFd::new(fd, PollFlags::IN),
        ];
        let timeout =
            // discard: TryFromIntError carries no information; the size is the caller's
            Timespec::try_from(crate::rpc::BACK_WAIT).map_err(|_| io::ErrorKind::InvalidInput)?;
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) => Err(io::ErrorKind::TimedOut.into()),
            Err(Errno::INTR) => Ok(false),
            Err(e) => Err(e.into()),
            Ok(_) => {
                let [_, event] = fds;
                if event.revents().is_empty() {
                    return Ok(true);
                }
                // Drain even when a buffered RPC has already processed the update.
                match rustix::io::read(fd, &mut [0; 8]) {
                    Ok(_) | Err(Errno::INTR | Errno::AGAIN) => Ok(false),
                    Err(e) => Err(e.into()),
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Links {
    wake: Option<Arc<Wake>>,
    peers: Vec<Link>,
    xid: u32,
}

struct Link {
    // A callback must never acquire a session reference during replacement.
    // That would race the registry's check for outstanding replay charges.
    channel: Weak<Backchannel>,
    wake: Weak<Wake>,
    epoch: Option<u64>,
    state: Probe,
    recall: Option<recall::Outstanding>,
}

#[cfg_attr(test, derive(PartialEq))]
enum Probe {
    Down,
    Pending(u32, Reply),
    Up,
}

impl Drop for Link {
    fn drop(&mut self) {
        let Some(channel) = self.channel.upgrade() else {
            return;
        };
        let Ok(mut routes) = crate::session::lock(&channel.routes) else {
            return;
        };
        if routes.retired {
            return;
        }
        routes.peers.retain(|peer| !peer.ptr_eq(&self.wake));
        if self.recall.is_some() {
            routes.disconnected();
        }
        if routes.peers.is_empty() {
            channel.lost.store(true, Ordering::Release);
        }
        if matches!(self.state, Probe::Up) && self.epoch == Some(routes.epoch) {
            routes.confirmed -= 1;
            channel.paths.fetch_sub(1, Ordering::AcqRel);
        }
        channel.update_loss(&routes);
    }
}

impl Links {
    pub(crate) fn wait(&self, stream: &TcpStream) -> io::Result<bool> {
        self.wake
            .as_ref()
            .map_or(Ok(true), |wake| wake.wait(stream))
    }

    pub(in crate::session) fn contains(&self, session: &Arc<Session>) -> bool {
        self.peers
            .iter()
            .any(|link| link.channel.as_ptr() == Arc::as_ptr(&session.callback))
    }

    /// A transport whose wakeup descriptor could not be made, as under
    /// descriptor pressure.
    #[cfg(test)]
    pub(crate) fn without_eventfd() -> Self {
        Self {
            wake: Some(Arc::new(Wake {
                fd: None,
                dirty: AtomicBool::new(false),
            })),
            ..Self::default()
        }
    }

    /// The wakeup descriptor of this transport, if it has one.
    #[cfg(test)]
    pub(crate) fn wake_descriptor(&self) -> Option<&OwnedFd> {
        self.wake.as_ref()?.fd.as_ref()
    }

    /// How many sessions this transport carries callbacks for.
    #[cfg(test)]
    pub(crate) fn carried(&self) -> usize {
        self.peers.len()
    }

    pub(in crate::session) fn attach(&mut self, session: &Arc<Session>) -> Result<()> {
        if self.contains(session) {
            return Ok(());
        }
        let wake = self.wake.get_or_insert_with(|| {
            Arc::new(Wake {
                fd: eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).ok(),
                dirty: AtomicBool::new(false),
            })
        });
        self.peers.retain(|link| link.channel.strong_count() != 0);
        let mut routes = lock(&session.callback.routes)?;
        routes.peers.push(Arc::downgrade(wake));
        session.callback.update_loss(&routes);
        self.peers.push(Link {
            channel: Arc::downgrade(&session.callback),
            wake: Arc::downgrade(wake),
            epoch: None,
            state: Probe::Down,
            recall: None,
        });
        wake.dirty.store(true, Ordering::Release);
        Ok(())
    }

    pub(crate) fn flush(
        &mut self,
        out: &mut Output,
        socket: &mut impl io::Write,
    ) -> io::Result<()> {
        if !self
            .wake
            .as_ref()
            .is_some_and(|wake| wake.dirty.swap(false, Ordering::AcqRel))
        {
            return Ok(());
        }
        for link in &mut self.peers {
            if link
                .prepare(out, &mut self.xid)
                .map_err(|status| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("callback prepare refused: {status:?}"),
                    )
                })?
            {
                // No session reference or lock survives across socket I/O.
                crate::rpc::send(out, socket)?;
            }
        }
        Ok(())
    }

    pub(crate) fn reply(
        &mut self,
        xid: u32,
        payload: &[u8],
        export: &crate::server::Export,
    ) -> Result<()> {
        if let Some(link) = self
            .peers
            .iter_mut()
            .find(|l| l.recall.as_ref().is_some_and(|r| r.xid == xid))
        {
            let Some(channel) = link.channel.upgrade() else {
                link.recall = None;
                return Ok(());
            };
            let mut routes = lock(&channel.routes)?;
            if routes.retired {
                link.recall = None;
                return Ok(());
            }
            // Leave ownership intact on malformed input. The transport
            // closes, and Link::drop may then requeue the same call.
            let call = link.recall.as_ref().ok_or(BAD_XDR)?;
            let outcome = routes.receive_recall(&channel, call, payload)?;
            if outcome == recall::Outcome::Rejected
                && call.epoch == routes.epoch
                && matches!(link.state, Probe::Up)
            {
                link.state = Probe::Down;
                routes.confirmed -= 1;
                channel.paths.fetch_sub(1, Ordering::AcqRel);
            }
            link.recall = None;
            channel.update_loss(&routes);
            drop(routes);
            if outcome == recall::Outcome::Renew {
                export.sessions.renew_callback(&channel, &export.volume)?;
            }
            return Ok(());
        }
        let Some(link) = self
            .peers
            .iter_mut()
            .find(|l| matches!(l.state, Probe::Pending(x, _) if x == xid))
        else {
            return Ok(());
        };
        let Probe::Pending(_, check) = std::mem::replace(&mut link.state, Probe::Down) else {
            return Ok(());
        };
        if let Some(channel) = link.channel.upgrade() {
            let mut routes = lock(&channel.routes)?;
            if !routes.retired
                && link.epoch == Some(routes.epoch)
                && check.check_null(payload).is_ok()
            {
                routes.confirmed += 1;
                channel.paths.fetch_add(1, Ordering::AcqRel);
                link.state = Probe::Up;
                channel.update_loss(&routes);
                if routes.recall.stage == recall::Stage::Ready
                    && let Some(wake) = link.wake.upgrade()
                {
                    wake.dirty.store(true, Ordering::Release);
                }
            }
        }
        Ok(())
    }
}

impl Link {
    fn prepare(&mut self, out: &mut Output, xid: &mut u32) -> Result<bool> {
        let Some(channel) = self.channel.upgrade() else {
            return Ok(false);
        };
        let mut routes = lock(&channel.routes)?;
        if routes.retired {
            return Ok(false);
        }
        if self.epoch == Some(routes.epoch) {
            if matches!(self.state, Probe::Up) && self.recall.is_none() {
                self.recall = routes.send_recall(&channel, out, xid)?;
                return Ok(self.recall.is_some());
            }
            return Ok(false);
        }
        self.epoch = Some(routes.epoch);
        self.state = Probe::Down;
        if !routes.config.usable() {
            return Ok(false);
        }
        // Never recycle a callback XID on this transport.
        *xid = xid.checked_add(1).ok_or(DELAY)?;
        let reply = routes.config.encode_header(out, *xid, 0)?;
        let body = out.0.len();
        Callback::seal(out, body, &reply)?;
        if out.0.len() - 4 > channel.back.request as usize {
            return Ok(false);
        }
        self.state = Probe::Pending(*xid, reply);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, net::TcpListener};

    #[test]
    fn descriptor_pressure_preserves_wakeups_and_socket_progress() -> io::Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let mut peer = TcpStream::connect(listener.local_addr()?)?;
        let (stream, _) = listener.accept()?;
        let wake = Wake {
            fd: None,
            dirty: AtomicBool::new(false),
        };
        peer.write_all(&[1])?;
        wake.notify();
        assert!(!wake.wait(&stream)?);
        assert!(wake.dirty.swap(false, Ordering::AcqRel));
        assert!(wake.wait(&stream)?);
        Ok(())
    }
}
