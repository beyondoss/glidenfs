//! NFS and errno status codes, once. RFC 8881 §15 (and POSIX errno where
//! RFC 8881 §15.1 reuses it). Name a code here; never write `Status(n)`.

use crate::xdr::Status;
use glidenfs_kernels::status as nfsstat;

pub(crate) const OK: Status = Status(nfsstat::OK);
pub(crate) const PERM: Status = Status(nfsstat::PERM);
pub(crate) const NOENT: Status = Status(2);
pub(crate) const IO: Status = Status(nfsstat::IO);
pub(crate) const NXIO: Status = Status(6);
pub(crate) const ACCESS: Status = Status(nfsstat::ACCESS);
pub(crate) const EXIST: Status = Status(17);
pub(crate) const XDEV: Status = Status(18);
pub(crate) const NOTDIR: Status = Status(20);
pub(crate) const ISDIR: Status = Status(nfsstat::ISDIR);
pub(crate) const INVAL: Status = Status(22);
pub(crate) const FBIG: Status = Status(27);
pub(crate) const NO_SPACE: Status = Status(28);
pub(crate) const ROFS: Status = Status(30);
pub(crate) const MLINK: Status = Status(31);
pub(crate) const NAMETOOLONG: Status = Status(63);
pub(crate) const NOTEMPTY: Status = Status(66);
pub(crate) const DQUOT: Status = Status(69);
pub(crate) const STALE: Status = Status(nfsstat::STALE);
pub(crate) const BADHANDLE: Status = Status(10001);
pub(crate) const BAD_COOKIE: Status = Status(10003);
pub(crate) const NOTSUPP: Status = Status(10004);
pub(crate) const TOOSMALL: Status = Status(10005);
pub(crate) const SERVERFAULT: Status = Status(nfsstat::SERVERFAULT);
pub(crate) const BADTYPE: Status = Status(10007);
pub(crate) const DELAY: Status = Status(nfsstat::DELAY);
pub(crate) const SAME: Status = Status(10009);
pub(crate) const DENIED: Status = Status(nfsstat::DENIED);
pub(crate) const EXPIRED: Status = Status(10011);
pub(crate) const LOCKED: Status = Status(10012);
pub(crate) const GRACE: Status = Status(10013);
pub(crate) const SHARE_DENIED: Status = Status(10015);
pub(crate) const WRONGSEC: Status = Status(10016);
pub(crate) const CLID_INUSE: Status = Status(10017);
pub(crate) const NO_FH: Status = Status(10020);
pub(crate) const MINOR_VERS_MISMATCH: Status = Status(10021);
pub(crate) const STALE_CLIENT: Status = Status(10022);
pub(crate) const OLD_STATEID: Status = Status(10024);
pub(crate) const BAD_STATE: Status = Status(10025);
pub(crate) const NOT_SAME: Status = Status(10027);
pub(crate) const LOCK_RANGE: Status = Status(10028);
pub(crate) const SYMLINK: Status = Status(nfsstat::SYMLINK);
pub(crate) const ATTRNOTSUPP: Status = Status(10032);
pub(crate) const NO_GRACE: Status = Status(10033);
pub(crate) const RECLAIM_BAD: Status = Status(10034);
pub(crate) const RECLAIM_CONFLICT: Status = Status(10035);
pub(crate) const BAD_XDR: Status = Status(10036);
pub(crate) const LOCKS_HELD: Status = Status(10037);
pub(crate) const OPENMODE: Status = Status(10038);
pub(crate) const BADOWNER: Status = Status(10039);
pub(crate) const BADNAME: Status = Status(10041);
pub(crate) const OP_ILLEGAL: Status = Status(10044);
pub(crate) const BAD_SESSION: Status = Status(10052);
pub(crate) const BADSLOT: Status = Status(10053);
pub(crate) const COMPLETE_ALREADY: Status = Status(10054);
pub(crate) const CONN_NOT_BOUND_TO_SESSION: Status = Status(10055);
pub(crate) const MISORDERED: Status = Status(10063);
pub(crate) const SEQUENCE_POS: Status = Status(10064);
pub(crate) const FILE_OPEN: Status = Status(10046);
pub(crate) const REQ_TOO_BIG: Status = Status(nfsstat::REQ_TOO_BIG);
pub(crate) const TOO_MANY_OPS: Status = Status(nfsstat::TOO_MANY_OPS);
pub(crate) const REP_TOO_BIG: Status = Status(nfsstat::REP_TOO_BIG);
pub(crate) const REP_TOO_BIG_TO_CACHE: Status = Status(nfsstat::REP_TOO_BIG_TO_CACHE);
pub(crate) const RETRY_UNCACHED_REP: Status = Status(10068);
pub(crate) const OP_NOT_IN_SESSION: Status = Status(10071);
pub(crate) const CLIENTID_BUSY: Status = Status(10074);
pub(crate) const FALSE_RETRY: Status = Status(10076);
pub(crate) const NOT_ONLY_OP: Status = Status(10081);
/// NFS4ERR_WRONG_CRED, RFC 8881 15.1.6.4.
const WRONG_CRED_CODE: u32 = 10082;
pub(crate) const WRONG_CRED: Status = Status(WRONG_CRED_CODE);
pub(crate) const WRONG_TYPE: Status = Status(nfsstat::WRONG_TYPE);
/// NFS4ERR_DIRDELEG_UNAVAIL, RFC 8881 15.1.14.2.
#[cfg(test)]
const DIRDELEG_UNAVAIL_CODE: u32 = 10084;
#[cfg(test)]
pub(crate) const DIRDELEG_UNAVAIL: Status = Status(DIRDELEG_UNAVAIL_CODE);
