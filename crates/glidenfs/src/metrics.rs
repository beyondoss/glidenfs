//! What an operator graphs of the server, and `glidenfs metrics`, which prints
//! it.
//!
//! [`Stats`] is one volume's. Its [`crate::account::Account`] holds it from
//! `ADD` to the volume's end, so its series go with the volume. A request
//! records where its operations end; nothing else reads it.
use crate::handover;
use crate::{status, xdr::Status};
use glidenfs_kernels::opcode::OpCode;
use glidenfs_wire::metrics::{Age, By, Count, Gauge, Histogram, Label, Text};
use rustix::net::{SocketAddrUnix, SocketFlags, sockopt};
use std::{ffi::OsString, io, os::fd::AsFd, path::Path, time::Duration};

/// How long `glidenfs metrics` waits for the server.
const ANSWER: Duration = Duration::from_secs(10);

/// An operation as a label: NFS numbers each below [`Op::APPEND`] but ours.
#[derive(Clone, Copy)]
pub(crate) struct Op(pub(crate) OpCode);

impl Op {
    const APPEND: usize = OpCode::ReclaimComplete as usize + 1;
    const ILLEGAL: usize = 0;
}

impl Label for Op {
    const KEY: &'static str = "op";
    const SLOTS: usize = Self::APPEND + 1;

    fn at(self) -> usize {
        match self.0 {
            OpCode::Append => Self::APPEND,
            OpCode::Illegal => Self::ILLEGAL,
            code => usize::try_from(code.wire()).unwrap_or(Self::ILLEGAL),
        }
    }

    fn value(at: usize) -> Option<String> {
        let code = match at {
            Self::ILLEGAL => OpCode::Illegal,
            Self::APPEND => OpCode::Append,
            _ => OpCode::from_wire(u32::try_from(at).ok()?)?,
        };
        Some(format!("{code:?}").to_ascii_lowercase())
    }
}

impl Stats {
    /// `op` was answered with `status`.
    pub(crate) fn error(&self, op: OpCode, status: Status) {
        if let Some(of) = self.errors.of(Op(op)) {
            of.add(Said(status), 1);
        }
    }
}

/// A status a server answers, by its name.
#[derive(Clone, Copy)]
pub(crate) struct Said(pub(crate) Status);

/// Every status by name; another is `other`.
macro_rules! statuses {
    ($($status:ident)*) => { [$((status::$status, stringify!($status))),*] };
}
const STATUSES: &[(Status, &str)] = &statuses!(
    PERM NOENT IO NXIO ACCESS EXIST XDEV NOTDIR ISDIR INVAL FBIG NO_SPACE ROFS
    MLINK NAMETOOLONG NOTEMPTY DQUOT STALE BADHANDLE BAD_COOKIE NOTSUPP
    TOOSMALL SERVERFAULT BADTYPE DELAY SAME DENIED EXPIRED LOCKED GRACE
    SHARE_DENIED WRONGSEC CLID_INUSE NO_FH MINOR_VERS_MISMATCH STALE_CLIENT
    OLD_STATEID BAD_STATE NOT_SAME LOCK_RANGE SYMLINK ATTRNOTSUPP NO_GRACE
    RECLAIM_BAD RECLAIM_CONFLICT BAD_XDR LOCKS_HELD OPENMODE BADOWNER BADNAME
    OP_ILLEGAL BAD_SESSION BADSLOT COMPLETE_ALREADY CONN_NOT_BOUND_TO_SESSION
    MISORDERED SEQUENCE_POS BAD_HIGH_SLOT DEAD_SESSION FILE_OPEN REQ_TOO_BIG
    TOO_MANY_OPS REP_TOO_BIG REP_TOO_BIG_TO_CACHE RETRY_UNCACHED_REP
    OP_NOT_IN_SESSION CLIENTID_BUSY FALSE_RETRY NOT_ONLY_OP WRONG_CRED
    WRONG_TYPE DIRDELEG_UNAVAIL
);

impl Label for Said {
    const KEY: &'static str = "status";
    const SLOTS: usize = STATUSES.len() + 1;

    fn at(self) -> usize {
        let named = STATUSES.iter().position(|(status, _)| status.0 == self.0.0);
        named.unwrap_or(STATUSES.len())
    }

    fn value(at: usize) -> Option<String> {
        let name = STATUSES.get(at).map_or("other", |(_, name)| name);
        Some(name.to_ascii_lowercase())
    }
}

glidenfs_wire::labels! {
    /// What a timed request does.
    pub(crate) enum Kind: "kind" {
        Read = "read",
        Write = "write",
        Namespace = "namespace",
    }
}

glidenfs_wire::labels! {
    /// Where a request in flight is.
    pub(crate) enum Flight: "state" {
        Running = "running",
        Parked = "parked",
    }
}

glidenfs_wire::labels! {
    /// A bounded table or budget. Those named `process_` are shared by all
    /// volumes.
    pub(crate) enum What: "what" {
        DataDescriptors = "data_descriptors",
        Handles = "handles",
        Memory = "memory_bytes",
        Buffers = "buffer_bytes",
        Clients = "clients",
        Sessions = "sessions",
        States = "opens_and_locks",
        Ranges = "locked_ranges",
        Objects = "files_resident",
        ProcessMemory = "process_memory_bytes",
        ProcessDescriptors = "process_descriptors",
        ProcessBuffers = "process_buffer_bytes",
    }
}

glidenfs_wire::labels! {
    /// What was refused for want of room.
    pub(crate) enum Refused: "what" {
        ProcessMemory = "process_memory",
        ProcessDescriptors = "process_descriptors",
        ProcessBuffers = "process_buffers",
        Opens = "opens",
        Places = "files_resident",
        Locks = "locks",
        Ranges = "locked_ranges",
        Callbacks = "callback_sessions",
        Index = "folder_index",
    }
}

glidenfs_wire::labels! {
    /// A part of a volume that was busy or broken when asked.
    pub(crate) enum Part: "what" {
        Requests = "requests",
        Lending = "lending",
        Tables = "tables",
        Process = "process",
    }
}

impl NotAdded {
    /// In the order of the server's refusals.
    pub(crate) const ALL: [Self; 5] = [
        Self::Exists,
        Self::Stopping,
        Self::Full,
        Self::Invalid,
        Self::Listen,
    ];
}

glidenfs_wire::labels! {
    /// Why an `ADD` started nothing.
    pub(crate) enum NotAdded: "reason" {
        Exists = "exists",
        Stopping = "stopping",
        Full = "full",
        Invalid = "invalid",
        Listen = "listen",
    }
}

glidenfs_wire::labels! {
    /// The build.
    pub(crate) enum Build: "version" {
        This = env!("CARGO_PKG_VERSION"),
    }
}

/// Why a folder was not lent.
#[derive(Clone, Copy)]
pub(crate) struct Why(pub(crate) usize);

impl Label for Why {
    const KEY: &'static str = "reason";
    const SLOTS: usize = crate::owner::REFUSALS.len();

    fn at(self) -> usize {
        self.0
    }

    fn value(at: usize) -> Option<String> {
        crate::owner::REFUSALS.get(at).map(|&word| word.to_owned())
    }
}

glidenfs_wire::metrics! {
    /// What is counted as a volume serves.
    pub(crate) struct Stats {
        pub(crate) operations: By<Op> =
            "glidenfs_operations_total",
            "NFS operations answered. Flat while a program waits: its calls are not arriving.";
        pub(crate) errors: By<Op, By<Said>> =
            "glidenfs_errors_total",
            "Operations answered with an error, which this server decided. delay and grace are asked again by the client; noent from lookups is normal; stale, io, serverfault, no_space or bad_session reach programs or their mounts.";
        pub(crate) latency: By<Kind, Histogram> =
            "glidenfs_request_seconds",
            "From a request taking its slot to its operations being done. Healthy is milliseconds; slow here with fast fsync is not the disk's syncs.";
        pub(crate) fsync: Histogram =
            "glidenfs_fsync_seconds",
            "Each sync of the disk under the volume. Seconds here mean the disk is slow or hung, not GlideNFS.";
        pub(crate) give_back: Histogram =
            "glidenfs_give_back_seconds",
            "From asking for a lent folder back to it being here. Others wait that long; healthy is under a second.";
    }
}

glidenfs_wire::metrics! {
    /// What is read from its owners when asked: a volume's, or the process's.
    pub(crate) struct Now {
        pub(crate) serving: Gauge =
            "glidenfs_volume_serving", "1: the volume serves. 0: it was added and is not serving.";
        pub(crate) instance: Gauge =
            "glidenfs_volume_instance",
            "Which instance of the volume serves. A change means it was opened again.";
        pub(crate) in_flight: By<Flight, Gauge> =
            "glidenfs_requests_in_flight",
            "Requests being run, and parked ones waiting for a lock or a lent folder. Healthy moves and returns to 0.";
        pub(crate) oldest_request: Age =
            "glidenfs_oldest_request_seconds",
            "Age of the oldest running request, parked ones aside. Growing: a call is hung here, most often on the disk.";
        pub(crate) grants: Gauge =
            "glidenfs_grants", "Folders lent to clients now.";
        pub(crate) asked: Gauge =
            "glidenfs_grants_asked_back",
            "Lent folders asked for and not yet returned. Healthy returns to 0.";
        pub(crate) oldest_ask: Age =
            "glidenfs_oldest_ask_back_seconds",
            "How long the longest of those has been asked for. Growing past seconds: a mount is not giving a folder back, and who needs it waits.";
        pub(crate) not_lent: By<Why, Count> =
            "glidenfs_grants_refused_total",
            "Folders a client asked to borrow and was not lent: it works, at network speed.";
        pub(crate) used: By<What, Gauge> =
            "glidenfs_used", "Of each bounded table or budget, how much is held.";
        pub(crate) limit: By<What, Gauge> =
            "glidenfs_limit", "Its most. used near limit: refused_total rises next.";
        pub(crate) refused: By<Refused, Count> =
            "glidenfs_refused_total",
            "Refused for want of room. Healthy is flat.";
        pub(crate) unread: By<Part, Gauge> =
            "glidenfs_unread",
            "1: this part was busy or broken and its numbers are missing, not 0. Still there when asked again: it is stuck.";
        pub(crate) fenced: Count =
            "glidenfs_volume_fenced_total",
            "Volumes ended by a panic. Any is a bug: keep the log.";
        pub(crate) not_added: By<NotAdded, Count> =
            "glidenfs_volumes_refused_total", "ADDs that started no volume; the log says why.";
        pub(crate) build: By<Build, Gauge> =
            "glidenfs_build_info", "Always 1: the version serving.";
        pub(crate) started: Gauge =
            "glidenfs_start_time_seconds",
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

    pub(crate) fn refused(&self, what: Refused, count: &crate::report::Counter) {
        if let Some(refused) = self.refused.of(what) {
            refused.set(count.get());
        }
    }
}

/// The text of each volume's, under the labels that name it, and of the
/// process's.
pub(crate) fn text(volumes: &[(&str, &Stats, &Now)], process: &Now) -> Text {
    let mut text = Text::default();
    let stats: Vec<_> = volumes
        .iter()
        .map(|&(labels, stats, _)| (labels, stats))
        .collect();
    Stats::print(&stats, &mut text);
    let mut now: Vec<_> = volumes
        .iter()
        .map(|&(labels, _, now)| (labels, now))
        .collect();
    now.push(("", process));
    Now::print(&now, &mut text);
    text
}

/// `glidenfs metrics --control SOCKET`.
pub(crate) fn run(args: &[OsString]) -> io::Result<()> {
    let usage = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected metrics --control SOCKET",
        )
    };
    let [control, socket] = args else {
        return Err(usage());
    };
    if control != "--control" {
        return Err(usage());
    }
    let server = handover::socket(SocketFlags::empty())?;
    sockopt::set_socket_timeout(&server, sockopt::Timeout::Recv, Some(ANSWER))?;
    sockopt::set_socket_timeout(&server, sockopt::Timeout::Send, Some(ANSWER))?;
    rustix::net::connect(&server, &SocketAddrUnix::new(Path::new(socket))?)?;
    let page = handover::page()?;
    handover::send(&server, b"METRICS", &[page.as_fd()])?;
    let mut buffer = [0; 512];
    loop {
        let len = handover::message(&server, &mut buffer, handover::Empty::Wait)?.len;
        // A client that connects is told of the volumes too.
        match buffer.get(..len).unwrap_or_default() {
            b"" => return Err(io::Error::other("the server closed the control socket")),
            b"METRICS" => break,
            // An older server takes it for no command.
            said if said.starts_with(b"REFUSED ME") => {
                let said = String::from_utf8_lossy(said);
                return Err(io::Error::other(format!("the server said {said}")));
            }
            _ => {}
        }
    }
    handover::print(page, &mut io::stdout().lock())
}
