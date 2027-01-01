//! The nfsstat4 numbers the kernels decide on (RFC 8881 §15.1), once: the
//! Verus specs and `glidenfs::status` name these.
use vstd::prelude::*;

verus! {

/// NFS4_OK.
pub const OK: u32 = 0;
/// NFS4ERR_PERM.
pub const PERM: u32 = 1;
/// NFS4ERR_IO.
pub const IO: u32 = 5;
/// NFS4ERR_ACCESS.
pub const ACCESS: u32 = 13;
/// NFS4ERR_ISDIR.
pub const ISDIR: u32 = 21;
/// NFS4ERR_STALE.
pub const STALE: u32 = 70;
/// NFS4ERR_SERVERFAULT.
pub const SERVERFAULT: u32 = 10006;
/// NFS4ERR_DELAY.
pub const DELAY: u32 = 10008;
/// NFS4ERR_DENIED.
pub const DENIED: u32 = 10010;
/// NFS4ERR_GRACE.
pub const GRACE: u32 = 10013;
/// NFS4ERR_STALE_CLIENTID.
pub const STALE_CLIENTID: u32 = 10022;
/// NFS4ERR_NO_GRACE.
pub const NO_GRACE: u32 = 10033;
/// NFS4ERR_RECLAIM_BAD.
pub const RECLAIM_BAD: u32 = 10034;
/// NFS4ERR_RECLAIM_CONFLICT.
pub const RECLAIM_CONFLICT: u32 = 10035;
/// NFS4ERR_SYMLINK.
pub const SYMLINK: u32 = 10029;
/// NFS4ERR_BADSESSION.
pub const BADSESSION: u32 = 10052;
/// NFS4ERR_REQ_TOO_BIG.
pub const REQ_TOO_BIG: u32 = 10065;
/// NFS4ERR_REP_TOO_BIG.
pub const REP_TOO_BIG: u32 = 10066;
/// NFS4ERR_REP_TOO_BIG_TO_CACHE.
pub const REP_TOO_BIG_TO_CACHE: u32 = 10067;
/// NFS4ERR_BADSESSION.
pub const BAD_SESSION: u32 = 10052;
/// NFS4ERR_CONN_NOT_BOUND_TO_SESSION.
pub const CONN_NOT_BOUND_TO_SESSION: u32 = 10055;
/// NFS4ERR_SEQ_MISORDERED.
pub const MISORDERED: u32 = 10063;
/// NFS4ERR_RETRY_UNCACHED_REP.
pub const RETRY_UNCACHED_REP: u32 = 10068;
/// NFS4ERR_SEQ_FALSE_RETRY.
pub const FALSE_RETRY: u32 = 10076;
/// NFS4ERR_TOO_MANY_OPS.
pub const TOO_MANY_OPS: u32 = 10070;
/// NFS4ERR_DEADSESSION.
pub const DEADSESSION: u32 = 10078;
/// NFS4ERR_WRONG_TYPE.
pub const WRONG_TYPE: u32 = 10083;

} // verus!
