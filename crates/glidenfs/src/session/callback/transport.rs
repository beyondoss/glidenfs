//! The callback state of one connection. Only its reader builds callbacks and
//! matches their replies, even when another transport changes its callback
//! parameters via BACKCHANNEL_CTL; other threads only mark it and wake it.
use super::*;
use crate::{sync::lock, wake::Wake};
use glidenfs_state::SessionId;
use std::{
    io,
    sync::{
        Weak,
        atomic::{AtomicBool, Ordering},
    },
};

/// What a session's callback state holds of a connection that carries it: a
/// mark that there is something to send, and the connection's wakeup.
pub(super) struct Signal {
    wake: Arc<Wake>,
    dirty: AtomicBool,
}

impl Signal {
    pub(super) fn notify(&self) {
        if !self.dirty.swap(true, Ordering::AcqRel) {
            self.wake.notify();
        }
    }
}

#[derive(Default)]
pub(crate) struct Links {
    /// The reader's wakeup, shared with the connection's reply stream.
    wake: Arc<Wake>,
    signal: Option<Arc<Signal>>,
    peers: Vec<Link>,
    xid: u32,
}

struct Link {
    session: SessionId,
    // Weak: the session's end drops the channel, whatever still sends on it.
    channel: Weak<Backchannel>,
    signal: Weak<Signal>,
    epoch: Option<u64>,
    state: Probe,
    recall: Option<recall::Outstanding>,
}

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
        let Ok(mut routes) = lock(&channel.routes) else {
            return;
        };
        if routes.retired {
            return;
        }
        routes.peers.retain(|peer| !peer.ptr_eq(&self.signal));
        if self.recall.is_some() {
            routes.disconnected();
        }
        let mut unanswered = None;
        if routes.peers.is_empty() {
            channel.lost.store(true, Ordering::Release);
            unanswered = routes.probe.take();
        }
        if matches!(self.state, Probe::Up) && self.epoch == Some(routes.epoch) {
            routes.confirmed -= 1;
            channel.paths.fetch_sub(1, Ordering::AcqRel);
        }
        channel.update_loss(&routes);
        drop(routes);
        if let Some(probe) = unanswered {
            probe.answer(false);
        }
    }
}

impl Links {
    /// Wake `wake`'s waiter for callbacks. Before the first session attaches.
    pub(crate) fn share_wake(&mut self, wake: Arc<Wake>) {
        self.wake = wake;
    }

    /// Whether a callback waits to be sent.
    pub(crate) fn pending(&self) -> bool {
        self.signal
            .as_ref()
            .is_some_and(|signal| signal.dirty.load(Ordering::Acquire))
    }

    /// Whether another thread can give this connection a callback to send.
    pub(crate) fn carries(&self) -> bool {
        !self.peers.is_empty()
    }

    pub(crate) fn contains(&self, session: SessionId) -> bool {
        self.peers
            .iter()
            .any(|link| link.session == session && link.channel.strong_count() != 0)
    }

    /// The wakeup descriptor of this transport, if it has one.
    #[cfg(test)]
    pub(crate) fn wake_descriptor(&self) -> Option<&std::os::fd::OwnedFd> {
        self.wake.fd()
    }

    /// How many sessions this transport carries callbacks for.
    #[cfg(test)]
    pub(crate) fn carried(&self) -> usize {
        self.peers.len()
    }

    /// Carry `session`'s callbacks on this connection. A session that ended
    /// since it was bound has none.
    pub(crate) fn attach(&mut self, table: &Backchannels, session: SessionId) -> Result<()> {
        if self.contains(session) {
            return Ok(());
        }
        let Some(channel) = table.get(session) else {
            return Ok(());
        };
        let signal = self.signal.get_or_insert_with(|| {
            Arc::new(Signal {
                wake: Arc::clone(&self.wake),
                dirty: AtomicBool::new(false),
            })
        });
        self.peers.retain(|link| link.channel.strong_count() != 0);
        let mut routes = lock(&channel.routes)?;
        routes.peers.push(Arc::downgrade(signal));
        channel.update_loss(&routes);
        self.peers.push(Link {
            session,
            channel: Arc::downgrade(&channel),
            signal: Arc::downgrade(signal),
            epoch: None,
            state: Probe::Down,
            recall: None,
        });
        signal.dirty.store(true, Ordering::Release);
        Ok(())
    }

    pub(crate) fn flush(
        &mut self,
        out: &mut Output,
        socket: &mut impl io::Write,
    ) -> io::Result<()> {
        if !self
            .signal
            .as_ref()
            .is_some_and(|signal| signal.dirty.swap(false, Ordering::AcqRel))
        {
            return Ok(());
        }
        for link in &mut self.peers {
            if link.prepare(out, &mut self.xid).map_err(|status| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("callback prepare refused: {status:?}"),
                )
            })? {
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
                export.core.renew(channel.id);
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
            if routes.retired || link.epoch != Some(routes.epoch) {
                return Ok(());
            }
            let up = check.check_null(payload).is_ok();
            if up {
                routes.confirmed += 1;
                channel.paths.fetch_add(1, Ordering::AcqRel);
                link.state = Probe::Up;
                channel.update_loss(&routes);
                if routes.recall.stage == recall::Stage::Ready
                    && let Some(signal) = link.signal.upgrade()
                {
                    signal.dirty.store(true, Ordering::Release);
                }
            }
            let probe = routes.probe.take();
            drop(routes);
            if let Some(probe) = probe {
                probe.answer(up);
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
