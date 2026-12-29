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

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
enum Probe {
    Down,
    Pending(u32, Reply),
    Up,
}

/// One connection's part of the callback paths, as the next instance takes it
/// up: an outstanding call keeps its XID, so its reply is still matched.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct CarriedLinks {
    xid: u32,
    links: Vec<CarriedLink>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CarriedLink {
    session: SessionId,
    epoch: Option<u64>,
    state: Probe,
    recall: Option<recall::Outstanding>,
}

impl Links {
    pub(crate) fn carry(&self) -> CarriedLinks {
        let live = self.peers.iter().filter(|l| l.channel.strong_count() != 0);
        CarriedLinks {
            xid: self.xid,
            links: live
                .map(|l| CarriedLink {
                    session: l.session,
                    epoch: l.epoch,
                    state: l.state,
                    recall: l.recall,
                })
                .collect(),
        }
    }

    /// Take `carried` up over the channels already made, without probing a
    /// path that was up.
    pub(crate) fn restore(
        &mut self,
        carried: CarriedLinks,
        table: &Backchannels,
    ) -> io::Result<()> {
        self.xid = carried.xid;
        for carried in carried.links {
            let Some(channel) = table.get(carried.session) else {
                continue;
            };
            let signal = self.signal.get_or_insert_with(|| {
                Arc::new(Signal {
                    wake: Arc::clone(&self.wake),
                    // Its first turn sends what waits.
                    dirty: AtomicBool::new(true),
                })
            });
            let mut routes =
                lock(&channel.routes).map_err(|_| io::Error::other("a callback path is broken"))?;
            routes.peers.push(Arc::downgrade(signal));
            if matches!(carried.state, Probe::Up) && carried.epoch == Some(routes.epoch) {
                routes.confirmed = routes.confirmed.saturating_add(1);
                channel.paths.fetch_add(1, Ordering::AcqRel);
            }
            self.peers.push(Link {
                session: carried.session,
                channel: Arc::downgrade(&channel),
                signal: Arc::downgrade(signal),
                epoch: carried.epoch,
                state: carried.state,
                recall: carried.recall,
            });
        }
        Ok(())
    }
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
        if routes.peers.is_empty() {
            channel.lost.store(true, Ordering::Release);
        }
        if matches!(self.state, Probe::Up) && self.epoch == Some(routes.epoch) {
            routes.confirmed = routes.confirmed.saturating_sub(1);
            channel.paths.fetch_sub(1, Ordering::AcqRel);
        }
        channel.update_loss(&routes);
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

    pub(crate) fn contains(&self, session: SessionId) -> bool {
        self.peers
            .iter()
            .any(|link| link.session == session && link.channel.strong_count() != 0)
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
        export: &crate::export::Export,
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
                routes.confirmed = routes.confirmed.saturating_sub(1);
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
            if check.check_null(payload).is_ok() {
                routes.confirmed = routes.confirmed.saturating_add(1);
                channel.paths.fetch_add(1, Ordering::AcqRel);
                link.state = Probe::Up;
                channel.update_loss(&routes);
                if routes.recall.stage == recall::Stage::Ready
                    && let Some(signal) = link.signal.upgrade()
                {
                    signal.dirty.store(true, Ordering::Release);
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
        if out.0.len() > (channel.back.request as usize).saturating_add(4) {
            return Ok(false);
        }
        self.state = Probe::Pending(*xid, reply);
        Ok(true)
    }
}
