//! What GlideNFS's server and in-sandbox client put on the wire: one XDR codec
//! and one set of status codes, used by both ends, and the messages of the
//! ownership program.
pub mod attr;
pub mod codec;
pub mod errno;
pub mod owner;
pub mod status;
pub mod xdr;
