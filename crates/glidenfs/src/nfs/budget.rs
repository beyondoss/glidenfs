//! RFC 8881 §2.10.6.4. Before committing any change, fit its success
//! result and at least the next operation's failure into the same reply.
use crate::xdr::{Input, Result, Status};
use glidenfs_kernels::reply;

fn next_opcode(x: &Input<'_>) -> u32 {
    // A truncated opcode takes the status-only error path.
    Input(x.0).word().unwrap_or(0)
}

pub(crate) fn error_size(x: &Input<'_>) -> usize {
    // SETATTR always returns an attrsset bitmap, even when nothing was set.
    reply::error_size(next_opcode(x))
}

#[derive(Clone, Copy)]
pub(crate) struct Budget {
    // Bytes remaining after the current operation's opcode and status.
    room: usize,
    following: u32,
    overflow: u32,
}

impl Budget {
    // A standalone session-management operation has no negotiated channel.
    pub(crate) const UNLIMITED: Self = Self {
        room: usize::MAX,
        following: 0,
        overflow: 10066,
    };

    pub(super) fn new(room: usize, following: u32, overflow: u32) -> Self {
        Self {
            room,
            following,
            overflow,
        }
    }

    pub(crate) fn available(self, next: &Input<'_>) -> usize {
        if self.following == 0 {
            self.room
        } else {
            self.room.saturating_sub(error_size(next))
        }
    }

    pub(crate) fn check_end(self, x: &Input<'_>) -> Result<()> {
        if self.following == 0 {
            x.end()?;
        }
        Ok(())
    }

    pub(crate) fn check(self, next: &Input<'_>, bytes: usize) -> Result<()> {
        if reply::fits(self.room, bytes, self.following, next_opcode(next)) {
            Ok(())
        } else {
            //= rfc8881.txt#section-2.10.6.4
            //# A replier MAY return NFS4ERR_REP_TOO_BIG as the status for the first
            //# operation (SEQUENCE or CB_SEQUENCE) in the request, or it MAY opt to
            //# return it on a subsequent operation (in the same COMPOUND or CB_COMPOUND
            //# reply).
            Err(Status(self.overflow))
        }
    }

    fn with_handle(self, next: &Input<'_>, bytes: usize) -> Result<()> {
        let mut rest = Input(next.0);
        if self.following != 0 && rest.word() == Ok(10) {
            // OPEN and CREATE always return a pinned child with a 16-byte FH.
            // GETFH needs opcode, status, length and that handle.
            return Self {
                following: self.following - 1,
                ..self
            }
            .check(&rest, bytes + 28);
        }
        self.check(next, bytes)
    }

    pub(crate) fn open(self, next: &Input<'_>, bits: u128, requested: u32) -> Result<()> {
        let delegation = if requested & 0x3ff00 == 0 { 4 } else { 8 };
        self.with_handle(next, 16 + 20 + 4 + bitmap_size(bits) + delegation)
    }
    pub(crate) fn create(self, next: &Input<'_>, bits: u128) -> Result<()> {
        self.with_handle(next, 20 + bitmap_size(bits))
    }
    pub(crate) fn setattr(self, next: &Input<'_>, bits: u128) -> Result<()> {
        self.check(next, bitmap_size(bits))
    }
}

// Match volume::attrs::bitmap, including its one-word empty encoding.
fn bitmap_size(bits: u128) -> usize {
    4 + 4 * (128 - bits.leading_zeros()).div_ceil(32).max(1) as usize
}
