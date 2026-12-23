//! The controller's lines. The supervisor reads them from its launcher and
//! passes each on to the export's own process, which reads them the same way.
use super::usage;
use std::io;

/// The longest `REVOKE <port>` line: seven bytes of verb, five of port.
const REVOKE_MAX: usize = 12;

/// A line under construction, of at most `max` bytes.
pub(crate) struct Commands {
    line: Vec<u8>,
    max: usize,
}

impl Default for Commands {
    fn default() -> Self {
        Self::longest(REVOKE_MAX)
    }
}

impl Commands {
    pub(crate) fn longest(max: usize) -> Self {
        Self {
            line: Vec::new(),
            max,
        }
    }

    /// Take what was read, calling `each` for every complete line. A line
    /// longer than any command is a broken controller.
    pub(crate) fn feed(
        &mut self,
        bytes: &[u8],
        mut each: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        for &byte in bytes {
            if byte != b'\n' {
                if self.line.len() >= self.max {
                    return Err(usage());
                }
                self.line.push(byte);
                continue;
            }
            each(&self.line)?;
            self.line.clear();
        }
        Ok(())
    }
}

/// The port of a `REVOKE <port>` line. Any other line is a broken controller.
pub(crate) fn revoked_port(line: &[u8]) -> io::Result<u16> {
    line.strip_prefix(b"REVOKE ")
        .filter(|_| line.len() <= REVOKE_MAX)
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(|s| s.parse().ok())
        .ok_or_else(usage)
}
