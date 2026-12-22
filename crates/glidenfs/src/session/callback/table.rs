//! The callback state of every session: how to reach its client, what was
//! recalled, and the slot window that recall lowers. State says when a session
//! begins, changes its callback or ends; nothing here is protocol state it
//! keeps.
//!
//! The table's lock is above each channel's `routes`. Both are leaves to
//! State's lock: [`Backchannels::close`] runs under it. No lock here is held
//! over a call into `Core`.
use super::{
    recall::{self, Recall},
    *,
};
use crate::{
    core::Core,
    sync::{lock, poisoned},
};
use glidenfs_state::{Channel, ClientId, Conn, SessionId, Ticket};
use std::{
    collections::HashMap,
    sync::{
        Mutex, RwLock, Weak,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
};

/// A `Work::Probe` State waits for the answer to.
pub(super) struct Pending {
    ticket: Ticket,
    core: Weak<Core>,
}

impl Pending {
    pub(super) fn answer(self, up: bool) {
        if let Some(core) = self.core.upgrade() {
            core.probed(self.ticket, up);
        }
    }
}

#[derive(Default)]
pub(crate) struct Backchannels {
    table: RwLock<Table>,
    refused: crate::report::Counter,
}

#[derive(Default)]
struct Table {
    open: HashMap<SessionId, Arc<Backchannel>>,
    /// Probes of sessions State made and `open` has not seen yet.
    early: HashMap<SessionId, Pending>,
    /// Confirmed connections of each client, over all its sessions
    /// (SEQ4_STATUS_CB_PATH_DOWN).
    paths: HashMap<ClientId, Arc<AtomicUsize>>,
}

impl Backchannels {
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
        let probe = table.early.remove(&session);
        let channel = Backchannel::new(config, paths, (session, client), back, highest_slot);
        if let Ok(mut routes) = lock(&channel.routes) {
            routes.probe = probe;
        }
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
        table.early.remove(&session);
        let Some(channel) = table.open.remove(&session) else {
            return;
        };
        if !table.open.values().any(|c| c.client == channel.client) {
            table.paths.remove(&channel.client);
        }
        channel.retire();
    }

    /// State asks whether `session`'s backchannel answers. The connections
    /// send CB_NULL themselves, so this is answered from what they know, or
    /// when the next of those calls ends.
    pub(crate) fn probe(
        &self,
        core: &Arc<Core>,
        session: SessionId,
        _conn: Conn,
        callback: Arc<Callback>,
        ticket: Ticket,
    ) {
        let probe = Pending {
            ticket,
            core: Arc::downgrade(core),
        };
        if !callback.usable() {
            return probe.answer(false);
        }
        let up = {
            let Ok(mut table) = self.table.write().map_err(|e| poisoned(&e)) else {
                return;
            };
            match table.open.get(&session) {
                Some(channel) => channel.hold(&callback, probe),
                None => {
                    table.early.insert(session, probe);
                    None
                }
            }
        };
        if let Some(probe) = up {
            probe.answer(true);
        }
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
                (highest - highest / 2, std::cmp::Reverse(c.id))
            });
        if let Some(channel) = best {
            channel.request();
        }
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
    pub(super) routes: Mutex<Routes>,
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
    pub(super) probe: Option<Pending>,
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
            routes: Mutex::new(Routes {
                config,
                ..Routes::default()
            }),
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

    /// The probe, if it can be answered "up" at once; else it is kept.
    fn hold(&self, callback: &Arc<Callback>, probe: Pending) -> Option<Pending> {
        let mut routes = lock(&self.routes).ok()?;
        if routes.confirmed != 0 && Arc::ptr_eq(&routes.config, callback) {
            return Some(probe);
        }
        routes.probe = Some(probe);
        None
    }

    /// A connection can still be finishing an RPC after the session ended.
    fn retire(&self) {
        let Ok(mut routes) = lock(&self.routes) else {
            return;
        };
        routes.retired = true;
        routes.probe = None;
        self.paths
            .fetch_sub(std::mem::take(&mut routes.confirmed), Ordering::AcqRel);
    }
}
