//! Every bound on a connection's and an export's memory and threads, in one
//! place (ARCHITECTURE.md, "What one tenant can make the server hold"). A leaf.

/// The most payload one READ or WRITE carries, and the `maxread`/`maxwrite`
/// an export advertises (RFC 8881 §§5.8.2.20, 5.8.2.21).
pub(crate) const MAX_TRANSFER: usize = TRANSFER as usize;
/// [`MAX_TRANSFER`] as a channel attribute counts it.
pub(crate) use glidenfs_wire::codec::TRANSFER;

/// The largest fore channel request or reply a session is granted
/// (`ca_maxrequestsize`, `ca_maxresponsesize`, RFC 8881 §18.36.3): one
/// transfer and 4 KiB for the headers around it.
pub(crate) const MAX_REQUEST: u32 = TRANSFER + 4096;

/// RFC 5531 §8.2: an `opaque_auth` body is at most 400 bytes.
pub(crate) const AUTH_BODY_MAX: usize = AUTH_BODY as usize;
const AUTH_BODY: u32 = 400;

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

/// All of a record must have arrived this long after its first byte, however
/// its bytes trickle, or the connection ends: it holds buffers. The largest
/// record needs about 35 KiB/s. A reply in a large buffer must likewise have
/// left this long after it was queued (plus at most one idle timeout).
pub(crate) const RECORD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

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

/// A thread with nothing to do for this long leaves, if another waits.
pub(crate) const WORKER_QUIET: std::time::Duration = std::time::Duration::from_secs(1);

/// Threads of the event loop, at most: 64 volumes stuck with every request
/// they may have in flight.
pub(crate) const MAX_THREADS: usize = 4096;

/// Of those, the ones no NFS request takes: waiting, ownership calls, accepts
/// and lease ticks.
pub(crate) const RESERVED_THREADS: usize = 64;

/// What one id kept takes at most: a bucket of 40 bytes and its control byte,
/// in a table no emptier than 7 in 16.
pub(crate) const ID_BYTES: u64 = 96;

/// What one owner's log takes of the machine's memory: a window of ids.
#[allow(
    clippy::cast_possible_truncation,
    reason = "a constant of 24 KiB, evaluated by the compiler"
)]
pub(crate) const LOG_BYTES: usize =
    (glidenfs_kernels::ownership::window::WINDOW * ID_BYTES) as usize;
