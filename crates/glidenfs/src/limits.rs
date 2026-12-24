//! Every bound on a connection's and an export's memory and threads, in one
//! place (ARCHITECTURE.md, "What one tenant can make the server hold"). A leaf.

/// The most payload one READ or WRITE carries, and the `maxread`/`maxwrite`
/// an export without RPCSEC_GSS advertises (RFC 8881 §§5.8.2.20, 5.8.2.21).
pub(crate) const MAX_TRANSFER: usize = TRANSFER as usize;
/// [`MAX_TRANSFER`] as a channel attribute counts it.
pub(crate) use glidenfs_wire::codec::TRANSFER;

/// The largest fore channel request or reply a session is granted
/// (`ca_maxrequestsize`, `ca_maxresponsesize`, RFC 8881 §18.36.3): one
/// transfer and 4 KiB for the headers around it.
pub(crate) const MAX_REQUEST: u32 = TRANSFER + 4096;

/// The fore channel size an RPCSEC_GSS export grants at most. A context's
/// cryptography takes one core, one message at a time, so one transfer in one
/// request leaves client and server idle in turns; a quarter lets them
/// overlap. Measured with a Linux client (krb5i, one 1 MiB job): 268 MB/s at
/// 1 MiB, 398 at this size, 380 at 68 KiB; sixteen jobs: 576, 573, 456.
pub(crate) const PROTECTED_REQUEST: u32 = PROTECTED_TRANSFER + 4096;

/// The `maxread` and `maxwrite` an RPCSEC_GSS export advertises: what one
/// [`PROTECTED_REQUEST`] carries. A Linux 6.12 client sizes its WRITE by the
/// attribute alone, so advertising more than the channel takes fails every
/// large write with REQ_TOO_BIG.
pub(crate) const PROTECTED_TRANSFER: u32 = 256 * 1024;

/// RFC 5531 §8.2: an `opaque_auth` body is at most 400 bytes.
pub(crate) const AUTH_BODY_MAX: usize = AUTH_BODY as usize;
const AUTH_BODY: u32 = 400;

/// The most bytes of a WRITE request that are not its payload, under
/// `rpc_gss_svc_privacy`, the widest service: what `ca_maxrequestsize` counts
/// besides the data.
const AROUND_A_PAYLOAD: u32 = {
    // RFC 5531 §9: xid to procedure, then credential and verifier at their
    // 400 byte limit.
    let rpc = 6 * 4 + 2 * (8 + AUTH_BODY);
    // RFC 4121 §4.2.6.2 behind RFC 2203 §5.3.2.3: the body's length, two
    // token headers, the confounder, padding, the checksum and seq_num.
    let wrap = 4 + 2 * 16 + 16 + 16 + 24 + 4;
    // RFC 8881: tag (at most 64 here), minor version and count; SEQUENCE;
    // PUTFH with a 128 byte handle; WRITE's arguments before the data.
    let tag = 4 + 64 + 4 + 4;
    let operations = (4 + 16 + 4 * 4) + (4 + 4 + 128) + (4 + 16 + 8 + 4 + 4);
    rpc + wrap + tag + operations
};
const _: () = assert!(PROTECTED_TRANSFER + AROUND_A_PAYLOAD <= PROTECTED_REQUEST);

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

/// Worker threads of one export, at most.
pub(crate) const EXPORT_WORKERS: usize = 64;

/// A worker with no request for this long leaves.
pub(crate) const WORKER_QUIET: std::time::Duration = std::time::Duration::from_secs(1);

/// Worker threads of one server process, shared equally by its exports.
pub(crate) const PROCESS_WORKERS: usize = glidenfs_kernels::handle::PROCESS_WORKERS;
