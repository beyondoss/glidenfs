//! Errno to nfsstat4, and the server's own record of the errnos no rule
//! expects. A client is told only NFS4ERR_IO (RFC 8881 §15.1.1.4) or, when the
//! server ran out of descriptors or memory, NFS4ERR_DELAY (§15.1.1.3); the
//! errno behind either is counted and reported here, by operation.
use super::*;
use crate::server::Counter;
use crate::status::{
    ACCESS, DELAY, DQUOT, EXIST, FBIG, INVAL, IO, ISDIR, MLINK, NAMETOOLONG, NO_SPACE, NOENT,
    NOTDIR, NOTEMPTY, NXIO, PERM, ROFS, STALE, SYMLINK, XDEV,
};
use rustix::io::Errno;
use std::cell::Cell;

thread_local! {
    /// The errno of the last unexpected storage error converted on this
    /// thread: 0 for an I/O error that carries none.
    static UNEXPECTED: Cell<Option<i32>> = const { Cell::new(None) };
}

fn note(raw: i32) {
    UNEXPECTED.set(Some(raw));
}

impl From<io::Error> for Status {
    fn from(error: io::Error) -> Self {
        Errno::from_io_error(&error).map_or_else(
            || {
                note(0);
                IO
            },
            Self::from,
        )
    }
}

impl From<Errno> for Status {
    fn from(errno: Errno) -> Self {
        // RFC 5662 nfsstat4 numbers are independent of the host errno ABI.
        match errno {
            Errno::PERM => PERM,
            Errno::NOENT => NOENT,
            Errno::NXIO => NXIO,
            Errno::ACCESS => ACCESS,
            Errno::EXIST => EXIST,
            Errno::XDEV => XDEV,
            Errno::NOTDIR => NOTDIR,
            Errno::ISDIR => ISDIR,
            Errno::INVAL => INVAL,
            Errno::FBIG => FBIG,
            Errno::NOSPC => NO_SPACE,
            Errno::ROFS => ROFS,
            Errno::MLINK => MLINK,
            Errno::NAMETOOLONG => NAMETOOLONG,
            Errno::NOTEMPTY => NOTEMPTY,
            Errno::DQUOT => DQUOT,
            Errno::STALE => STALE,
            Errno::LOOP => SYMLINK,
            Errno::MFILE | Errno::NFILE | Errno::NOMEM => {
                note(errno.raw_os_error());
                DELAY
            }
            _ => {
                note(errno.raw_os_error());
                IO
            }
        }
    }
}

/// One export's unexpected storage errors. A shortage and a failing store are
/// counted apart, so a flood of one cannot hide the first of the other.
#[derive(Default)]
pub(crate) struct Unexpected {
    storage: Counter,
    resource: Counter,
}

impl Unexpected {
    /// Run `operation` (its RFC 8881 §16.2.1 number) and report the errno if
    /// it met an unexpected one. The counter keeps the log small.
    pub(crate) fn during(&self, operation: u32, run: impl FnOnce() -> Result<()>) -> Result<()> {
        UNEXPECTED.set(None);
        let result = run();
        if let Some(raw) = UNEXPECTED.take() {
            let shortage = [Errno::MFILE, Errno::NFILE, Errno::NOMEM]
                .iter()
                .any(|e| e.raw_os_error() == raw);
            let (counter, name) = if shortage {
                (&self.resource, "resource_errors")
            } else {
                (&self.storage, "storage_errors")
            };
            counter.bump(
                name,
                &format_args!(
                    "operation {operation}: {}, errno {raw}",
                    io::Error::from_raw_os_error(raw)
                ),
            );
        }
        result
    }
}
