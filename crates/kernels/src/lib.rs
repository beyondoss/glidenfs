//! Production NFS decisions. Callers hold the corresponding state lock
//! across observation, decision and publication.
#![no_std]
#![doc(test(attr(forbid(unsafe_code), deny(unused_must_use))))]

extern crate alloc;

/// The server's private names start with this: an object that one call cannot
/// make whole is made under one and renamed. Clients can never see, name or
/// create one, and a start removes what an earlier run recorded and left.
pub const STAGED_PREFIX: &[u8] = b".glidenfs-new-";

pub mod admission;
pub mod budget;
pub mod callback_security;
pub mod change;
pub mod claim;
pub mod client_call;
pub mod client_pool;
pub mod commit;
pub mod courtesy;
pub mod descriptors;
pub mod dirty;
pub mod grace;
pub mod handle;
pub mod handover;
pub mod identity;
pub mod inflight;
pub mod io_check;
pub mod opcode;
pub mod ownership;
pub mod principal;
pub mod range;
pub mod reopen;
pub mod reply;
pub mod resume;
pub mod session_replay;
pub mod shares;
pub mod sleep;
pub mod stateid;
pub mod status;
pub mod switch;
pub mod tenancy;
