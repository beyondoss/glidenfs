//! RFC 8881 §2.10.6.4. Before committing any change, fit its success
//! result and at least the next operation's failure into the same reply.
use crate::xdr::{Input, Result, Status};
use glidenfs_kernels::reply;

/// The bytes a failure of the operation that follows `x` takes in the reply.
pub(crate) fn error_size(x: &Input<'_>) -> usize {
    // A truncated opcode takes the status-only error path.
    reply::error_size(Input(x.0).word().unwrap_or(0))
}

/// GETFH's opcode, which OPEN and CREATE reserve room for (RFC 8881 §18.8).
const GETFH: u32 = 10;

#[derive(Clone, Copy)]
pub(crate) struct Budget {
    // Bytes remaining after the current operation's opcode and status.
    room: usize,
    following: u32,
    overflow: u32,
    // The opcodes of the next two operations of the COMPOUND, 0 where there
    // is none: the reserve for the next failure depends on them.
    next: u32,
    then: u32,
}

impl Budget {
    // A standalone session-management operation has no negotiated channel.
    pub(crate) const UNLIMITED: Self = Self {
        room: usize::MAX,
        following: 0,
        overflow: 10066,
        next: 0,
        then: 0,
    };

    pub(super) fn new(room: usize, following: u32, overflow: u32) -> Self {
        Self {
            room,
            following,
            overflow,
            next: 0,
            then: 0,
        }
    }

    /// The opcodes of the operations after this one.
    pub(super) fn before(self, next: u32, then: u32) -> Self {
        Self { next, then, ..self }
    }

    /// The reserve for the operation that follows reads its opcode from the
    /// bytes after the one under test (unit tests hand operations over alone).
    #[cfg(test)]
    pub(crate) fn peeking(self, rest: &Input<'_>) -> Self {
        let mut x = Input(rest.0);
        let next = x.word().unwrap_or(0);
        let then = x.word().unwrap_or(0);
        self.before(next, then)
    }

    pub(crate) fn available(self) -> usize {
        if self.following == 0 {
            self.room
        } else {
            self.room.saturating_sub(reply::error_size(self.next))
        }
    }

    pub(crate) fn check(self, bytes: usize) -> Result<()> {
        if reply::fits(self.room, bytes, self.following, self.next) {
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

    fn with_handle(self, bytes: usize) -> Result<()> {
        if self.following != 0 && self.next == GETFH {
            // OPEN and CREATE always return a pinned child with a 16-byte FH.
            // GETFH needs opcode, status, length and that handle.
            return Self {
                following: self.following - 1,
                next: self.then,
                ..self
            }
            .check(bytes + 28);
        }
        self.check(bytes)
    }

    pub(crate) fn open(self, bits: u128, requested: u32) -> Result<()> {
        let delegation = if requested & 0x3ff00 == 0 { 4 } else { 8 };
        self.with_handle(16 + 20 + 4 + bitmap_size(bits) + delegation)
    }
    pub(crate) fn create(self, bits: u128) -> Result<()> {
        self.with_handle(20 + bitmap_size(bits))
    }
    pub(crate) fn setattr(self, bits: u128) -> Result<()> {
        self.check(bitmap_size(bits))
    }
}

// Match volume::attrs::bitmap, including its one-word empty encoding.
fn bitmap_size(bits: u128) -> usize {
    4 + 4 * (128 - bits.leading_zeros()).div_ceil(32).max(1) as usize
}
