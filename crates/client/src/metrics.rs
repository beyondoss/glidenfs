//! What an operator graphs of the client, and `glidenfs-client metrics`, which
//! prints it.
//!
//! [`Stats`] is one mount's: its [`crate::nfs::Client`] holds it, so its series
//! go with the mount. A call records where it is answered; nothing else reads
//! it. [`Now`] is read from its owners when asked, without waiting for them.
use crate::fuse::{On, opcode};
use glidenfs_wire::metrics::{Age, By, Count, Gauge, Histogram, Label, Text};
use rustix::io::Errno;

/// A call, by the kernel's number for it.
#[derive(Clone, Copy)]
pub(crate) struct Op(pub(crate) u32);

macro_rules! names {
    ($of:ident: $($name:ident)*) => { [$(($of::$name, stringify!($name))),*] };
}

const OPS: &[(u32, &str)] = &names!(opcode:
    LOOKUP GETATTR SETATTR READLINK SYMLINK MKNOD MKDIR UNLINK RMDIR RENAME
    LINK OPEN READ WRITE STATFS RELEASE FSYNC SETXATTR GETXATTR LISTXATTR
    REMOVEXATTR FLUSH OPENDIR READDIR RELEASEDIR FSYNCDIR GETLK SETLK SETLKW
    CREATE FALLOCATE READDIRPLUS RENAME2 LSEEK COPY_FILE_RANGE
);

const ERRNOS: &[(Errno, &str)] = &names!(Errno:
    PERM NOENT INTR IO NXIO BADF AGAIN NOMEM ACCESS BUSY EXIST XDEV NODEV
    NOTDIR ISDIR INVAL NFILE MFILE FBIG NOSPC ROFS MLINK NAMETOOLONG NOLCK
    NOSYS NOTEMPTY NODATA RANGE OPNOTSUPP STALE DQUOT DEADLK
);

/// An operation's name, as the metrics and the log say it.
pub(crate) fn op_name(opcode: u32) -> String {
    named(OPS, Op(opcode).at())
}

/// The label of `at` in `table`, or `other` past it.
fn named<T>(table: &[(T, &str)], at: usize) -> String {
    let name = table.get(at).map_or("other", |(_, name)| name);
    name.to_ascii_lowercase()
}

impl Label for Op {
    const KEY: &'static str = "op";
    const SLOTS: usize = OPS.len() + 1;

    fn at(self) -> usize {
        let at = OPS.iter().position(|(op, _)| *op == self.0);
        at.unwrap_or(OPS.len())
    }

    fn value(at: usize) -> Option<String> {
        Some(named(OPS, at))
    }
}

/// The error a program was given.
#[derive(Clone, Copy)]
pub(crate) struct Given(pub(crate) Errno);

impl Label for Given {
    const KEY: &'static str = "errno";
    const SLOTS: usize = ERRNOS.len() + 1;

    fn at(self) -> usize {
        let at = ERRNOS.iter().position(|(errno, _)| *errno == self.0);
        at.unwrap_or(ERRNOS.len())
    }

    fn value(at: usize) -> Option<String> {
        Some(named(ERRNOS, at))
    }
}

glidenfs_wire::labels! {
    /// Which side decided an error.
    pub(crate) enum Side: "from" {
        Client = "client",
        Server = "server",
    }
}

glidenfs_wire::labels! {
    /// Who answered a call.
    pub(crate) enum At: "at" {
        Here = "here",
        Server = "server",
    }
}

impl Label for On {
    const KEY: &'static str = "on";
    const SLOTS: usize = On::ALL.len();

    fn at(self) -> usize {
        self as usize
    }

    fn value(at: usize) -> Option<String> {
        On::NAMES.get(at).map(|&on| on.to_owned())
    }
}

glidenfs_wire::labels! {
    /// A connection to the server.
    pub(crate) enum Line: "line" {
        Server = "server",
    }
}

glidenfs_wire::labels! {
    /// Why a lent folder was given back.
    pub(crate) enum Cause: "cause" {
        OpensRoom = "opens_room",
        OtherRoom = "other_room",
        OwnCall = "own_outside_call",
        Recall = "server_recall",
    }
}

glidenfs_wire::labels! {
    /// A bounded part of a mount.
    pub(crate) enum What: "what" {
        Entries = "unsent_entries",
        Bytes = "unsent_bytes",
    }
}

glidenfs_wire::labels! {
    /// A part of a mount that was busy when asked.
    pub(crate) enum Part: "what" {
        Mounts = "mounts",
        Calls = "calls",
        Lending = "lending",
    }
}

glidenfs_wire::labels! {
    /// The build.
    pub(crate) enum Build: "version" {
        This = env!("CARGO_PKG_VERSION"),
    }
}

glidenfs_wire::metrics! {
    /// What is counted as a mount serves.
    pub(crate) struct Stats {
        pub(crate) errors: By<Op, By<Given, By<Side>>> =
            "glidenfs_client_errors_total",
            "Calls a program had answered with an error. from says who decided it: client, here, or server, passed on. noent from lookup is normal; stale, io or nospc are faults.";
        pub(crate) unknown: By<Op> =
            "glidenfs_client_unknown_outcome_total",
            "Calls answered EIO though nobody knows whether they happened. Healthy is flat; each is in the log with its file.";
        pub(crate) calls: By<Op, By<At, Histogram>> =
            "glidenfs_client_call_seconds",
            "From a program's call being read to its answer. at=here never asked the server.";
        pub(crate) waits: By<On, Histogram> =
            "glidenfs_client_wait_seconds",
            "Each time a call was set aside to wait, by what for.";
        pub(crate) rpc: Histogram =
            "glidenfs_client_rpc_seconds",
            "From sending a request to its reply. Much more than the server's glidenfs_request_seconds: the network is slow.";
    }
}

glidenfs_wire::metrics! {
    /// What is read from its owners when asked: a mount's, or the process's.
    pub(crate) struct Now {
        pub(crate) connected: By<Line, Gauge> =
            "glidenfs_client_connected",
            "0: the server is not answering; calls that need it wait.";
        pub(crate) connection_errors: Count =
            "glidenfs_client_connection_errors_total",
            "Connections that failed. Healthy is flat.";
        pub(crate) recoveries: Count =
            "glidenfs_client_recoveries_total",
            "Sessions established again, as after a server restart.";
        pub(crate) in_flight: By<On, Gauge> =
            "glidenfs_client_calls_in_flight",
            "Program calls not yet answered, by what each waits on. running: with a thread here, or at the server.";
        pub(crate) oldest_call: By<On, Age> =
            "glidenfs_client_oldest_call_seconds",
            "Age of the oldest of those, since it was read. Growing: a hang, and on says where.";
        pub(crate) grants: Gauge =
            "glidenfs_client_grants", "Folders lent to this mount now.";
        pub(crate) asked: Gauge =
            "glidenfs_client_grants_asked_back",
            "Of those, asked back by the server and still here. Healthy returns to 0; staying up, with unsent_entries not falling, means they cannot be sent.";
        pub(crate) given_back: By<Cause, Count> =
            "glidenfs_client_givebacks_total", "Lent folders begun to be given back, by cause.";
        pub(crate) unsent_entries: Gauge =
            "glidenfs_client_unsent_entries",
            "Changes made here that the server does not yet hold durably. They are lost if this machine dies.";
        pub(crate) unsent_bytes: Gauge =
            "glidenfs_client_unsent_bytes", "The bytes of those.";
        pub(crate) oldest_unsent: Age =
            "glidenfs_client_oldest_unsent_seconds",
            "Age of the oldest of those. Healthy is seconds; growing: nothing is reaching the server's disk.";
        pub(crate) lost: Count =
            "glidenfs_client_lost_total",
            "Times the server refused changes made here: programs were told EIO and the changes are gone.";
        pub(crate) limit: By<What, Gauge> =
            "glidenfs_client_limit",
            "The most of glidenfs_client_unsent_entries and glidenfs_client_unsent_bytes, by what. At it, writers wait.";
        pub(crate) unread: By<Part, Gauge> =
            "glidenfs_client_unread",
            "1: this part was busy and its numbers are missing, not 0. Still there when asked again: it is stuck.";
        pub(crate) build: By<Build, Gauge> =
            "glidenfs_client_build_info", "Always 1: the version serving.";
        pub(crate) started: Gauge =
            "glidenfs_client_start_time_seconds",
            "When this process started, in Unix seconds. A change is a restart or hand-over.";
    }
}

impl Now {
    /// Say that `part` could not be read.
    pub(crate) fn unread(&self, part: Part) {
        if let Some(unread) = self.unread.of(part) {
            unread.set(1_u64);
        }
    }
}

/// The text of each mount's, under the labels that name it, and of the
/// process's.
pub(crate) fn text(mounts: &[(String, Option<&Stats>, Now)], process: &Now) -> Text {
    let mut text = Text::default();
    let stats: Vec<_> = mounts
        .iter()
        .filter_map(|(labels, stats, _)| Some((labels.as_str(), (*stats)?)))
        .collect();
    Stats::print(&stats, &mut text);
    let mut now: Vec<_> = mounts
        .iter()
        .map(|(labels, _, now)| (labels.as_str(), now))
        .collect();
    now.push(("", process));
    Now::print(&now, &mut text);
    text
}
