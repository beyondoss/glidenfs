//! What GlideNFS's server and in-sandbox client put on the wire: one XDR codec
//! and one set of status codes, used by both ends, and the messages of the
//! ownership program.
pub mod attr;
pub mod codec;
pub mod errno;
pub mod owner;
pub mod status;
pub mod xdr;

/// The server's private names start with this: an object is made under one
/// before it is published. Clients can never see, name or create one, and
/// startup removes what a crash left. The server refuses a client's name that
/// starts with it, and a holder refuses it before it logs the change.
pub const STAGED_PREFIX: &[u8] = b".glidenfs-new-";
