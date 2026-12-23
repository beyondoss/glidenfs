//! Every bound on a connection's and an export's memory and threads, in one
//! place (ARCHITECTURE.md, "What one tenant can make the server hold"). A leaf.

/// The most payload one READ or WRITE carries, and the `maxread`/`maxwrite`
/// every export advertises (RFC 8881 §§5.8.2.19, 5.8.2.20).
pub(crate) const MAX_TRANSFER: usize = TRANSFER as usize;
/// [`MAX_TRANSFER`] as a channel attribute counts it.
const TRANSFER: u32 = 1 << 20;

/// The largest fore channel request or reply a session is granted
/// (`ca_maxrequestsize`, `ca_maxresponsesize`, RFC 8881 §18.36.3): one
/// transfer and 4 KiB for the headers around it.
pub(crate) const MAX_REQUEST: u32 = TRANSFER + 4096;

/// The fore channel size an RPCSEC_GSS export grants at most. A context's
/// cryptography takes one core, one message at a time, so one transfer in one
/// request leaves client and server idle in turns; a quarter lets them
/// overlap. Measured with a Linux client (krb5i, one 1 MiB job): 268 MB/s at
/// 1 MiB, 398 at this size, 380 at 68 KiB; sixteen jobs: 576, 573, 456.
pub(crate) const PROTECTED_REQUEST: u32 = 256 * 1024 + 4096;

/// The largest request or reply that fits a small buffer: what a back channel
/// is granted at most.
pub(crate) const SMALL_REQUEST: u32 = 69_632;

/// The largest RPC record the server reads. A record above `MAX_REQUEST` is
/// still read, within this margin, so SEQUENCE can answer REQ_TOO_BIG; one
/// above it is refused from its record mark, before its body.
pub(crate) const MAX_RECORD: usize = MAX_REQUEST as usize + 4096;

/// The largest record a small buffer takes. A connection that has not
/// authenticated may send nothing larger.
pub(crate) const SMALL_RECORD: usize = SMALL_REQUEST as usize + 4096;

/// A small buffer's capacity: a small record and its record mark.
pub(crate) const BUFFER: usize = SMALL_RECORD + 4;

/// A large buffer's capacity: the largest record and its record mark.
pub(crate) const LARGE_BUFFER: usize = MAX_RECORD + 4;

/// A large record must have arrived this long after its mark, and a reply in a
/// large buffer have left this long after it was queued (each plus at most one
/// idle timeout), or the connection ends: it holds one of few large buffers.
pub(crate) const LARGE_RECORD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// Requests one connection may have running or waiting to be sent. At the
/// limit its reader stops reading. The largest slot grant of one session.
pub(crate) const CONNECTION_REPLIES: usize = 32;

/// Bytes of buffers one export lends before its readers stop reading. A
/// connection with nothing outstanding always gets one request, so no
/// connection can be starved by its neighbours.
pub(crate) const EXPORT_BUFFER_BYTES: usize = 64 << 20;

/// The part of [`EXPORT_BUFFER_BYTES`] large buffers may take. Small requests
/// keep the rest, however many large transfers are in flight.
pub(crate) const EXPORT_LARGE_BYTES: usize = 32 << 20;

/// Large buffers every connection is sure of while any are free, and how many
/// stay free when a connection takes more: a lone connection has all but
/// these, and one that stops reading cannot keep them from a second. Eight
/// MiB in flight fills a 10 Gbit/s link; a client reading ahead asks for more.
pub(crate) const CONNECTION_LARGE_BUFFERS: usize = 8;

/// Worker threads of one export, at most.
pub(crate) const EXPORT_WORKERS: usize = 64;

/// A worker with no request for this long leaves.
pub(crate) const WORKER_QUIET: std::time::Duration = std::time::Duration::from_secs(1);

/// Worker threads of one server process, shared equally by its exports.
pub(crate) const PROCESS_WORKERS: usize = 1024;
