//! What GlideNFS's server and in-sandbox client put on the wire: one XDR codec
//! and one set of status codes, used by both ends, and the messages of the
//! ownership program.
pub mod attr;
pub mod codec;
pub mod errno;
pub mod owner;
pub mod status;
pub mod xdr;

/// The offset of a WRITE that goes at the end of the file, as it is when the
/// server writes: NFS has no word for `O_APPEND`, and no file reaches this
/// far (Linux ends at `i64::MAX`). A GlideNFS server's extension, which only
/// its own client sends.
pub const APPEND: u64 = u64::MAX;
