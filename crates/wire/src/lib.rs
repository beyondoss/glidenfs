//! What GlideNFS's server and in-sandbox client put on the wire: one XDR codec
//! and one set of status codes, used by both ends, and the messages of the
//! ownership program.
// One process serves every volume, so a panic in shipped code ends all of
// their requests: arithmetic says what it does at its bounds, and nothing
// asserts.
#![cfg_attr(
    not(test),
    deny(clippy::arithmetic_side_effects, clippy::disallowed_macros)
)]
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod attr;
pub mod codec;
pub mod errno;
pub mod metrics;
pub mod owner;
pub mod status;
pub mod unix;
pub mod xdr;
