//! The callback state of every session: how to reach its client, what was
//! recalled, and the slot window that recall lowers. State says when a session
//! begins, changes its callback or ends; nothing here is protocol state it
//! keeps.
//!
//! [`Backchannels::close`] runs under State's lock. No lock here is held over
//! a call into `Core`; the order is in ARCHITECTURE.md, "Lock order".
use super::{
    recall::{self, Recall},
    *,
};
use crate::sync::{Rank, Ranked, RankedRw};
use crate::sync::{lock, poisoned};
use glidenfs_state::{Channel, ClientId, SessionId};
use std::{
    collections::HashMap,
    sync::{
        Weak,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
};

pub(crate) struct Backchannels {
    table: RankedRw<Table>,
    refused: crate::report::Counter,
}

impl Default for Backchannels {
    fn default() -> Self {
        Self {
            table: RankedRw::new(Rank::Backchannels, Table::default()),
            refused: crate::report::Counter::default(),
        }
    }
}

#[derive(Default)]
struct Table {
    open: HashMap<SessionId, Arc<Backchannel>>,
    /// Confirmed connections of each client, over all its sessions
    /// (SEQ4_STATUS_CB_PATH_DOWN).
    paths: HashMap<ClientId, Arc<AtomicUsize>>,
}

impl Backchannels {
    pub(crate) fn measure(&self, now: &crate::metrics::Now) {
        now.refused(crate::metrics::Refused::Callbacks, &self.refused);
    }

    /// A CREATE_SESSION State refused for want of room: count it, and ask a
    /// session to use fewer slots.
    pub(crate) fn space_refused(&self) {
        self.refused
            .bump("session_space_refused", &"NFS4ERR_NOSPC to CREATE_SESSION");
        self.request_slots();
    }

    /// Creations refused for want of room, as counted.
    #[cfg(test)]
    pub(crate) fn refusals(&self) -> u64 {
        self.refused.get()
    }
}

impl Backchannels {
    pub(crate) fn get(&self, session: SessionId) -> Option<Arc<Backchannel>> {
        let table = self.table.read().map_err(|e| poisoned(&e)).ok()?;
        table.open.get(&session).cloned()
    }

    /// A session began. A replayed CREATE_SESSION finds it already here.
    /// `highest_slot` is the fore channel's.
    pub(crate) fn open(
        &self,
        session: SessionId,
        client: ClientId,
        config: Arc<Callback>,
        back: Channel,
        highest_slot: u32,
    ) {
        let Ok(mut table) = self.table.write().map_err(|e| poisoned(&e)) else {
            return;
        };
        if table.open.contains_key(&session) {
            return;
        }
        let paths = Arc::clone(table.paths.entry(client).or_default());
        let channel = Backchannel::new(config, paths, (session, client), back, highest_slot);
        table.open.insert(session, Arc::new(channel));
    }

    /// BACKCHANNEL_CTL replaced the parameters: every connection probes again.
    pub(crate) fn reconfigure(&self, session: SessionId, config: Arc<Callback>) {
        let Some(channel) = self.get(session) else {
            return;
        };
        let Ok(mut routes) = lock(&channel.routes) else {
            return;
        };
        // One per BACKCHANNEL_CTL: a u64 does not run out.
        routes.epoch = routes.epoch.wrapping_add(1);
        routes.config = config;
        channel
            .paths
            .fetch_sub(std::mem::take(&mut routes.confirmed), Ordering::AcqRel);
        channel.update_loss(&routes);
        routes.notify();
    }

    /// The session ended. It runs under State's lock.
    pub(crate) fn close(&self, session: SessionId) {
        let Ok(mut table) = self.table.write().map_err(|e| poisoned(&e)) else {
            return;
        };
        let Some(channel) = table.open.remove(&session) else {
            return;
        };
        if !table.open.values().any(|c| c.client == channel.client) {
            table.paths.remove(&channel.client);
        }
        channel.retire();
    }

    /// Ask the session that would give back the most slots to use fewer (CB_RECALL_SLOT, RFC 8881 §20.8).
    /// Equal ones go to the lowest session ID, so that the choice never
    /// depends on the order of the map.
    pub(crate) fn request_slots(&self) {
        let Ok(table) = self.table.read().map_err(|e| poisoned(&e)) else {
            return;
        };
        let best = table
            .open
            .values()
            .filter(|c| lock(&c.routes).is_ok_and(|routes| c.eligible(&routes)))
            .max_by_key(|c| {
                let highest = c.window().highest;
                (highest.div_ceil(2), std::cmp::Reverse(c.id))
            });
        if let Some(channel) = best {
            channel.request();
        }
    }
}

/// One session's callback state, as the next instance takes it up. Which
/// connections carry it comes with the connections.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct CarriedBackchannel {
    session: SessionId,
    client: ClientId,
    back: Channel,
    epoch: u64,
    recall: Recall,
    config: Callback,
    window: u32,
    fault: bool,
    lost: bool,
    advancing: bool,
    granted: Vec<u32>,
}

impl Backchannels {
    pub(crate) fn carry(&self) -> Option<Vec<CarriedBackchannel>> {
        let table = self.table.read().ok()?;
        table
            .open
            .iter()
            .map(|(&session, channel)| {
                let routes = lock(&channel.routes).ok()?;
                Some(CarriedBackchannel {
                    session,
                    client: channel.client,
                    back: channel.back,
                    epoch: routes.epoch,
                    recall: routes.recall,
                    config: (*routes.config).clone(),
                    window: channel.window.load(Ordering::Acquire),
                    fault: channel.fault.load(Ordering::Acquire),
                    lost: channel.lost.load(Ordering::Acquire),
                    advancing: channel.advancing.load(Ordering::Acquire),
                    granted: channel
                        .granted
                        .iter()
                        .map(|g| g.load(Ordering::Acquire))
                        .collect(),
                })
            })
            .collect()
    }

    pub(crate) fn restore(&self, carried: Vec<CarriedBackchannel>) -> Option<()> {
        for c in carried {
            let highest = u32::try_from(c.granted.len().checked_sub(1)?).ok()?;
            self.open(c.session, c.client, Arc::new(c.config), c.back, highest);
            let channel = self.get(c.session)?;
            let mut routes = lock(&channel.routes).ok()?;
            routes.epoch = c.epoch;
            routes.recall = c.recall;
            channel.window.store(c.window, Ordering::Release);
            channel.fault.store(c.fault, Ordering::Release);
            channel.lost.store(c.lost, Ordering::Release);
            channel.advancing.store(c.advancing, Ordering::Release);
            for (to, from) in channel.granted.iter().zip(c.granted) {
                to.store(from, Ordering::Release);
            }
        }
        Some(())
    }
}

#[cfg(test)]
impl Backchannels {
    /// Test control for the rows that need the server to have lowered the
    /// fore channel's enforced highest slot ID (RFC 8881 §2.10.6.1): set the
    /// enforced and target highest slot IDs of `id` to `highest` at once.
    /// Production lowers them only through the recall, after a backchannel
    /// round trip; a test cannot wait for that without a client.
    pub(crate) fn lower_enforced_highest_for_test(
        &self,
        id: SessionId,
        highest: u32,
    ) -> Result<()> {
        let channel = self.get(id).ok_or(crate::status::BAD_SESSION)?;
        let _routes = lock(&channel.routes)?;
        channel
            .window
            .store(recall::Window::initial(highest), Ordering::Release);
        Ok(())
    }
}

// Connections own their probes. The session retains only notification
// handles, and the client shares one count across all its sessions.
pub(crate) struct Backchannel {
    pub(super) routes: Ranked<Routes>,
    pub(super) paths: Arc<AtomicUsize>,
    pub(super) lost: AtomicBool,
    pub(super) id: SessionId,
    client: ClientId,
    pub(super) back: Channel,
    pub(super) window: AtomicU32,
    pub(super) fault: AtomicBool,
    pub(super) advancing: AtomicBool,
    /// What the last reply on each fore slot granted; `u32::MAX` before one.
    pub(super) granted: Box<[AtomicU32]>,
}

#[derive(Default)]
pub(super) struct Routes {
    pub(super) epoch: u64,
    pub(super) recall: Recall,
    pub(super) config: Arc<Callback>,
    pub(super) confirmed: usize,
    pub(super) retired: bool,
    pub(super) peers: Vec<Weak<transport::Signal>>,
}

impl Routes {
    pub(super) fn notify(&self) {
        for peer in self.peers.iter().filter_map(Weak::upgrade) {
            peer.notify();
        }
    }
}

impl Backchannel {
    pub(super) fn new(
        config: Arc<Callback>,
        paths: Arc<AtomicUsize>,
        (id, client): (SessionId, ClientId),
        back: Channel,
        highest: u32,
    ) -> Self {
        Self {
            routes: Ranked::new(
                Rank::Routes,
                Routes {
                    config,
                    ..Routes::default()
                },
            ),
            paths,
            id,
            client,
            back,
            window: AtomicU32::new(recall::Window::initial(highest)),
            fault: AtomicBool::new(false),
            advancing: AtomicBool::new(false),
            lost: AtomicBool::new(false),
            granted: (0..=highest).map(|_| AtomicU32::new(u32::MAX)).collect(),
        }
    }

    /// The callback bits of `sr_status_flags`.
    pub(crate) fn status(&self) -> u32 {
        let client = if self.paths.load(Ordering::Acquire) == 0 {
            CB_PATH_DOWN
        } else {
            0
        };
        let session = if self.lost.load(Ordering::Acquire) {
            CB_PATH_DOWN_SESSION
        } else {
            0
        };
        let fault = if self.fault.load(Ordering::Acquire) {
            BACKCHANNEL_FAULT
        } else {
            0
        };
        client | session | fault
    }

    /// A connection can still be finishing an RPC after the session ended.
    fn retire(&self) {
        let Ok(mut routes) = lock(&self.routes) else {
            return;
        };
        routes.retired = true;
        self.paths
            .fetch_sub(std::mem::take(&mut routes.confirmed), Ordering::AcqRel);
    }
}
