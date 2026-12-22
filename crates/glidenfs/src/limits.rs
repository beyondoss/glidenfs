//! Every bound on a connection's and an export's memory and threads, in one
//! place (ARCHITECTURE.md, "What one tenant can make the server hold"). A leaf.

/// The largest request or reply a session negotiates (`ca_maxrequestsize`,
/// `ca_maxresponsesize`, RFC 8881 §18.36.3). Every buffer is sized from it.
pub(crate) const MAX_REQUEST: u32 = 69_632;

/// The largest RPC record the server reads. A record above `MAX_REQUEST` is
/// still read, within this margin, so SEQUENCE can answer REQ_TOO_BIG; one
/// above it is refused from its record mark, before its body.
pub(crate) const MAX_RECORD: usize = MAX_REQUEST as usize + 4096;

/// A buffer's capacity: the largest record and its record mark.
pub(crate) const BUFFER: usize = MAX_RECORD + 4;

/// Requests one connection may have running or waiting to be sent. At the
/// limit its reader stops reading. The largest slot grant of one session.
pub(crate) const CONNECTION_REPLIES: usize = 32;

/// Bytes of buffers one export lends before its readers stop reading. A
/// connection with nothing outstanding always gets one request, so no
/// connection can be starved by its neighbours.
pub(crate) const EXPORT_BUFFER_BYTES: usize = 64 << 20;

/// Worker threads of one export, at most.
pub(crate) const EXPORT_WORKERS: usize = 64;

/// A worker with no request for this long leaves.
pub(crate) const WORKER_QUIET: std::time::Duration = std::time::Duration::from_secs(1);

/// Worker threads of one server process, shared equally by its exports.
pub(crate) const PROCESS_WORKERS: usize = 1024;
