//! The server's own record of the errnos no rule of
//! [`glidenfs_wire::errno`] expects. A client is told only NFS4ERR_IO (RFC 8881 §15.1.1.4) or, when the
//! server ran out of descriptors or memory, NFS4ERR_DELAY (§15.1.1.3); the
//! errno behind either is counted and reported here, by operation.
use super::*;
use crate::report::Counter;
use glidenfs_wire::errno::take_unexpected;
use rustix::io::Errno;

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
        take_unexpected();
        let result = run();
        if let Some(raw) = take_unexpected() {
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
