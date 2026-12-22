//! The controller's lines. The supervisor reads them from its launcher and
//! passes each on to the export's own process, which reads them the same way.
use super::usage;
use std::io;

/// The longest `REVOKE <port>` line: seven bytes of verb, five of port.
const COMMAND_MAX: usize = 12;

/// A line under construction.
#[derive(Default)]
pub(crate) struct Commands(Vec<u8>);

impl Commands {
    /// Take what was read, calling `revoke` for each complete line. A line
    /// that is not a revocation is a broken controller.
    pub(crate) fn feed(
        &mut self,
        bytes: &[u8],
        mut revoke: impl FnMut(u16) -> io::Result<()>,
    ) -> io::Result<()> {
        for &byte in bytes {
            if byte != b'\n' {
                if self.0.len() >= COMMAND_MAX {
                    return Err(usage());
                }
                self.0.push(byte);
                continue;
            }
            let port = self
                .0
                .strip_prefix(b"REVOKE ")
                .and_then(|s| std::str::from_utf8(s).ok())
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(usage)?;
            revoke(port)?;
            self.0.clear();
        }
        Ok(())
    }
}
