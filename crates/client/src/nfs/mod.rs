//! A small NFSv4.1 client (RFC 8881) for the GlideNFS server, for the files
//! the sandbox does not own.
//!
//! It starts no thread and caches nothing but the reads it was asked to do
//! ahead. What must survive the process is kept in the caller's [`Store`].
//! A call that cannot run is told to the caller: a lock held elsewhere is
//! [`Error::Status`] of NFS4ERR_DENIED, never a wait.
//!
//! All calls share one connection, matched by xid.
//!
//! A connection that fails is opened again and the request resent under its
//! slot and sequence, so the server runs it once. When the server restarted, a
//! request that may have run and is not repeatable is
//! [`Error::Indeterminate`]; everything else is sent again after the opens and
//! locks were reclaimed.
mod attr;
mod compound;
mod conn;
mod establish;
mod files;
mod io;
mod local;
mod locks;
mod open;
mod request;
mod revoked;
mod rpc;
mod session;
mod store;
mod waiter;

pub use attr::Usage;
use establish::Whole;
pub use files::{Entry, Listing, Node, Special};
pub use glidenfs_kernels::client_call::Class;
pub use glidenfs_kernels::{opcode::OpCode, range::Range};
pub use glidenfs_wire::{
    attr::Time,
    owner::{SetAttr, SetTime},
};
pub(crate) use local::Books;
pub(crate) use local::Of;
pub use local::{HolderLocks, Local, Made};
pub(crate) use locks::ALL;
pub use open::{Access, How};
pub use request::Request;
pub(crate) use rpc::dial;
pub use rpc::{Cred, Route};
pub use store::{
    ClientId, Kept, KeptRef, LockOwner, LockState, Locks, OpenId, OpenState, Opened, Reclaim,
    Session, SessionId, Stateid, Store, Unique, Unkept,
};
pub use waiter::Waiter;

use crate::{log, sync::lock};
use glidenfs_kernels::ownership::holder::connect_reclaims;
use glidenfs_wire::xdr::{Malformed, Status};
use std::{
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

/// Why a call did not do what was asked.
#[derive(Debug)]
pub enum Error {
    /// The server said so, of this operation.
    Status {
        /// The operation it answered.
        op: OpCode,
        /// What it said.
        status: Status,
    },
    /// The server restarted while the request was out: it may or may not have
    /// run.
    Indeterminate,
    /// No answer within the client's patience, and the last thing that went
    /// wrong with a connection, if one did.
    Unreachable(Option<std::io::Error>),
    /// The server says not now: make the call again after a pause. Nothing
    /// waited, and no thread is held.
    Later,
    /// The server put off a call that must not run twice: it did not run. Make
    /// the whole request again, after a pause and holding nothing: what the
    /// server waits for may be a folder lent to this very program.
    NotRun,
    /// The program was signalled while the server was putting its call off:
    /// the call did not run.
    Interrupted,
    /// The open or its lock could not be reclaimed after a restart.
    Lost,
    /// No open the server has goes by this id.
    NotOpen,
    /// It could not be written down, so it was not done, or was undone.
    Unkept(Unkept),
    /// A reply that does not decode, or a value too long to send.
    Malformed(Malformed),
    /// A reply that decodes and makes no sense.
    Protocol(&'static str),
}

impl From<Unkept> for Error {
    fn from(error: Unkept) -> Self {
        Self::Unkept(error)
    }
}

impl From<Malformed> for Error {
    fn from(error: Malformed) -> Self {
        Self::Malformed(error)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status { op, status } => write!(f, "{op:?}: nfsstat4 {}", status.0),
            Self::Indeterminate => f.write_str("the server restarted: the outcome is unknown"),
            Self::Unreachable(None) => f.write_str("the server did not answer"),
            Self::Unreachable(Some(e)) => write!(f, "the server did not answer: {e}"),
            Self::Later | Self::NotRun => f.write_str("the server says not now"),
            Self::Interrupted => f.write_str("the program gave up while the server said to wait"),
            Self::Lost => f.write_str("the file was open when its state was lost"),
            Self::NotOpen => f.write_str("not an open file"),
            Self::Unkept(Unkept::Opens) => f.write_str("too many open files"),
            Self::Unkept(Unkept::Locks) => f.write_str("too many locks"),
            Self::Unkept(Unkept::Write(e)) => write!(f, "a record could not be kept: {e}"),
            Self::Malformed(_) => f.write_str("XDR that does not decode or fit"),
            Self::Protocol(what) => write!(f, "bad reply: {what}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreachable(Some(e)) | Self::Unkept(Unkept::Write(e)) => Some(e),
            _ => None,
        }
    }
}

/// The client's result.
pub type Result<T> = std::result::Result<T, Error>;

/// What a client is made of.
#[derive(Clone, Debug)]
pub struct Config {
    /// The server.
    pub route: Route,
    /// co_ownerid: names this client at the server.
    pub owner: Vec<u8>,
    /// co_verifier: the same for every process of one mount, new at the next,
    /// which ends the earlier mount's sessions, opens and locks.
    pub verifier: u64,
    /// Slots asked for, and so the most requests out at once.
    pub slots: u32,
    /// How long a call waits for the server before it says so.
    pub patience: Duration,
    /// The program's requests an earlier process took and did not answer.
    /// Each is made again, under the same [`Unique`].
    pub unanswered: Vec<Unique>,
}

/// What the server told of itself at the start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The lease: state is kept this long after the last renewal.
    pub lease: Duration,
    /// The most bytes of one READ.
    pub read: u32,
    /// The most bytes of one WRITE.
    pub write: u32,
}

/// What went wrong and was recovered from. Each is read in the log: the line
/// that tells of one carries its total, `<name>_total=N`.
#[derive(Debug, Default)]
pub struct Counts {
    /// Connections that failed.
    pub connection_errors: AtomicU64,
    /// Renewals of an idle mount's lease that failed.
    pub renewal_errors: AtomicU64,
    /// Sessions established again.
    pub recoveries: AtomicU64,
    /// Opens or locks the server revoked or would not give back.
    pub lost: AtomicU64,
    /// Opens with no lock that the server would not give back, opened again.
    pub reopened: AtomicU64,
    /// Times this machine went on as a copy of another, under a name of its
    /// own.
    pub copies: AtomicU64,
    /// Opens of an earlier process that nobody waited for, and were closed.
    pub orphans: AtomicU64,
    /// Calls the server put off long enough to be said.
    pub put_off_long: AtomicU64,
    /// Calls out when the machine was copied that may not be made twice: each
    /// failed to its caller.
    pub abandoned: AtomicU64,
    /// Unmounts that ended before the server had heard everything.
    pub left_unfinished: AtomicU64,
    /// Said waits of a lent folder to be given back for writes still out.
    pub recall_waits: AtomicU64,
    /// Locks given whose record at another open of the file could not be cut.
    pub uncut: AtomicU64,
}

impl Client {
    /// For an operator: the line to the server.
    pub(crate) fn measure(&self, now: &crate::metrics::Now) {
        if let Some(connected) = now.connected.of(crate::metrics::Line::Server) {
            connected.set(u64::from(!self.gone.load(Ordering::Relaxed)));
        }
        let counts = &self.counts;
        now.connection_errors
            .set(counts.connection_errors.load(Ordering::Relaxed));
        now.recoveries
            .set(counts.recoveries.load(Ordering::Relaxed));
    }
}

/// One more of `count`: its new total, for the line that says so.
pub(crate) fn counted(count: &AtomicU64) -> u64 {
    count.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

/// A folder's handle and a name in it, of the file `handle` names.
pub type Names = dyn Fn(&[u8]) -> Option<(Vec<u8>, Vec<u8>)> + Send + Sync;

/// A client of one export.
pub struct Client {
    channel: conn::Channel,
    /// What an operator graphs of the mount.
    pub(crate) stats: crate::metrics::Stats,
    owner: Mutex<Vec<u8>>,
    /// Says calls wait: the platform resumed this machine, and nobody has
    /// said yet whether it is a copy.
    unworded: OnceLock<Box<dyn Fn() -> bool + Send + Sync>>,
    /// A folder and a name of the file a handle names, where the mount knows
    /// one.
    names: OnceLock<Box<Names>>,
    verifier: u64,
    /// Sessions of the machine this one is a copy of: nothing is sent on them.
    disowned: Mutex<Vec<SessionId>>,
    /// Whoever makes a session is to stop: [`Client::copied`] waits for it.
    stopping: AtomicBool,
    /// A write of the kernel's pages ran out of patience and the server has
    /// not answered since: the next fail at once ([`Client::write_back`]).
    gone: AtomicBool,
    patience: Duration,
    store: Arc<dyn Store>,
    slots: Arc<session::Slots>,
    /// Held while the session is established again.
    session: Mutex<Option<Session>>,
    /// What the server has of it, for the link: read without the session lock,
    /// which is held while the server may be waiting for the link's HELLO.
    made: Mutex<Option<Made>>,
    /// What an earlier process left for its successor.
    resumed: Mutex<request::Resumed>,
    /// SEQUENCE said some state is revoked, and it has not been looked at.
    revoked: AtomicBool,
    /// The open-owners.
    owners: Mutex<open::Owners>,
    /// The holder's count of losses, once there is a holder.
    losses: OnceLock<Arc<AtomicU64>>,
    /// What went wrong.
    pub counts: Counts,
}

impl Client {
    /// Connect, resuming the session `store` holds or establishing one.
    pub fn connect(config: Config, store: Arc<dyn Store>) -> Result<Self> {
        Self::connect_while(config, store, false)
    }

    /// [`Client::connect`], or with `unworded` the same while the platform's
    /// word is out: then nothing is sent on the session held.
    pub fn connect_while(config: Config, store: Arc<dyn Store>, unworded: bool) -> Result<Self> {
        let held = store.session();
        let client = Self {
            channel: conn::Channel::new(config.route, config.patience),
            owner: Mutex::new(config.owner),
            unworded: OnceLock::new(),
            names: OnceLock::new(),
            disowned: Mutex::default(),
            stopping: AtomicBool::new(false),
            gone: AtomicBool::new(false),
            stats: Default::default(),
            verifier: config.verifier,
            patience: config.patience,
            store: Arc::clone(&store),
            slots: Arc::new(session::Slots::new(held.map_or(config.slots, |s| s.slots))),
            session: Mutex::new(held),
            made: Mutex::new(held.and_then(Whole::of).map(Made::whole)),
            resumed: Mutex::default(),
            revoked: AtomicBool::new(false),
            owners: Mutex::new(open::Owners::of(&store.opens())),
            losses: OnceLock::new(),
            counts: Counts::default(),
        };
        // Before anything takes a slot.
        client.set_aside(&config.unanswered)?;
        if connect_reclaims(held.is_some()) {
            let mut session = lock(&client.session);
            client.establish(&mut session)?;
        }
        // One an earlier process left half reclaimed waits for the link, or
        // the first call: a reclaim may need the link to say HELLO first.
        let whole = held.is_none_or(|s| Whole::of(s).is_some());
        // An orphan left open is reclaimed or dropped with the next session.
        if !unworded && whole {
            if client.session()?.limits.is_none() {
                client.patiently(|| client.read_limits())?;
            }
            client.close_orphans(&config.unanswered)?;
        }
        Ok(client)
    }

    /// The server's lease and transfer sizes.
    pub fn limits(&self) -> Result<Limits> {
        let unread = Limits {
            lease: Duration::ZERO,
            read: 1 << 16,
            write: 1 << 16,
        };
        Ok(self.session()?.limits.unwrap_or(unread))
    }

    /// Count and log a connection that failed, once for all its calls.
    fn failed(&self, lost: &conn::Lost) {
        if !lost.first {
            return;
        }
        let total = counted(&self.counts.connection_errors);
        let server = self.channel.server();
        log(format_args!(
            "connection_errors_total={total}: connection to {server}: {}",
            lost.error
        ));
    }
}
