//! What GlideNFS's server and in-sandbox client put on the wire: one XDR codec
//! and one set of status codes, used by both ends.
pub mod errno;
pub mod status;
pub mod xdr;
