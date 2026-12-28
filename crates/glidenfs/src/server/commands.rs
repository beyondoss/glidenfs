//! The controller's lines. The supervisor reads them from its launcher and
//! passes each on to the export's own process, which reads them the same way.
use super::usage;
use std::io;

/// A line under construction, of at most `max` bytes.
pub(crate) struct Commands {
    line: Vec<u8>,
    max: usize,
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
