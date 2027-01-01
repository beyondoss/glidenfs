//! NFS and errno status codes, once. RFC 8881 §15 (and POSIX errno where
//! RFC 8881 §15.1 reuses it). Name a code here; never write `Status(n)`.
// Each constant is the NFS4ERR_ or NFS4_ code of its name, RFC 8881 §15.1.
#![allow(missing_docs, reason = "each name is the RFC's, described above")]

use crate::xdr::Status;
use glidenfs_kernels::status as nfsstat;

pub const OK: Status = Status(nfsstat::OK);
pub const PERM: Status = Status(nfsstat::PERM);
pub const NOENT: Status = Status(2);
pub const IO: Status = Status(nfsstat::IO);
pub const NXIO: Status = Status(6);
pub const ACCESS: Status = Status(nfsstat::ACCESS);
pub const EXIST: Status = Status(17);
pub const XDEV: Status = Status(18);
pub const NOTDIR: Status = Status(20);
pub const ISDIR: Status = Status(nfsstat::ISDIR);
pub const INVAL: Status = Status(22);
pub const FBIG: Status = Status(27);
pub const NO_SPACE: Status = Status(28);
pub const ROFS: Status = Status(30);
pub const MLINK: Status = Status(31);
pub const NAMETOOLONG: Status = Status(63);
pub const NOTEMPTY: Status = Status(66);
pub const DQUOT: Status = Status(69);
pub const STALE: Status = Status(nfsstat::STALE);
pub const BADHANDLE: Status = Status(10001);
pub const BAD_COOKIE: Status = Status(10003);
pub const NOTSUPP: Status = Status(10004);
pub const TOOSMALL: Status = Status(10005);
pub const SERVERFAULT: Status = Status(nfsstat::SERVERFAULT);
pub const BADTYPE: Status = Status(10007);
pub const DELAY: Status = Status(nfsstat::DELAY);
pub const SAME: Status = Status(10009);
pub const DENIED: Status = Status(nfsstat::DENIED);
pub const EXPIRED: Status = Status(10011);
pub const LOCKED: Status = Status(10012);
pub const GRACE: Status = Status(10013);
pub const SHARE_DENIED: Status = Status(10015);
pub const WRONGSEC: Status = Status(10016);
pub const CLID_INUSE: Status = Status(10017);
pub const NO_FH: Status = Status(10020);
pub const MINOR_VERS_MISMATCH: Status = Status(10021);
pub const STALE_CLIENT: Status = Status(10022);
pub const OLD_STATEID: Status = Status(10024);
pub const BAD_STATE: Status = Status(10025);
pub const NOT_SAME: Status = Status(10027);
pub const LOCK_RANGE: Status = Status(10028);
pub const SYMLINK: Status = Status(nfsstat::SYMLINK);
pub const ATTRNOTSUPP: Status = Status(10032);
pub const NO_GRACE: Status = Status(10033);
pub const RECLAIM_BAD: Status = Status(10034);
pub const RECLAIM_CONFLICT: Status = Status(10035);
pub const BAD_XDR: Status = Status(10036);
pub const LOCKS_HELD: Status = Status(10037);
pub const OPENMODE: Status = Status(10038);
pub const BADOWNER: Status = Status(10039);
pub const BADNAME: Status = Status(10041);
pub const OP_ILLEGAL: Status = Status(10044);
pub const BAD_SESSION: Status = Status(nfsstat::BAD_SESSION);
pub const BADSLOT: Status = Status(10053);
pub const COMPLETE_ALREADY: Status = Status(10054);
pub const CONN_NOT_BOUND_TO_SESSION: Status = Status(nfsstat::CONN_NOT_BOUND_TO_SESSION);
pub const MISORDERED: Status = Status(nfsstat::MISORDERED);
pub const SEQUENCE_POS: Status = Status(10064);
pub const BAD_HIGH_SLOT: Status = Status(10077);
pub const DEAD_SESSION: Status = Status(10078);
pub const FILE_OPEN: Status = Status(10046);
pub const REQ_TOO_BIG: Status = Status(nfsstat::REQ_TOO_BIG);
pub const TOO_MANY_OPS: Status = Status(nfsstat::TOO_MANY_OPS);
pub const REP_TOO_BIG: Status = Status(nfsstat::REP_TOO_BIG);
pub const REP_TOO_BIG_TO_CACHE: Status = Status(nfsstat::REP_TOO_BIG_TO_CACHE);
pub const RETRY_UNCACHED_REP: Status = Status(nfsstat::RETRY_UNCACHED_REP);
pub const OP_NOT_IN_SESSION: Status = Status(10071);
pub const CLIENTID_BUSY: Status = Status(10074);
pub const FALSE_RETRY: Status = Status(nfsstat::FALSE_RETRY);
pub const NOT_ONLY_OP: Status = Status(10081);
/// NFS4ERR_WRONG_CRED, RFC 8881 15.1.6.4.
const WRONG_CRED_CODE: u32 = 10082;
pub const WRONG_CRED: Status = Status(WRONG_CRED_CODE);
pub const WRONG_TYPE: Status = Status(nfsstat::WRONG_TYPE);
/// NFS4ERR_DIRDELEG_UNAVAIL, RFC 8881 15.1.14.2.
const DIRDELEG_UNAVAIL_CODE: u32 = 10084;
pub const DIRDELEG_UNAVAIL: Status = Status(DIRDELEG_UNAVAIL_CODE);
