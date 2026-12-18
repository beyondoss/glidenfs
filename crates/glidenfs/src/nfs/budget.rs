//! RFC 8881 §2.10.6.4. Before committing any change, fit its success
//! result and at least the next operation's failure into the same reply.
use crate::xdr::{Input, Result, Status};

pub(crate) fn error_size(x: &Input<'_>) -> usize {
    // SETATTR always returns an attrsset bitmap, even when nothing was set.
    if Input(x.0).word() == Ok(34) { 12 } else { 8 }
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

    fn require(self, bytes: usize) -> Result<()> {
        if bytes > self.room {
            Err(Status(self.overflow))
        } else {
            Ok(())
        }
    }

    pub(crate) fn check(self, next: &Input<'_>, bytes: usize) -> Result<()> {
        if self.following == 0 || self.room >= bytes + 12 {
            return self.require(bytes);
        }
        self.require(bytes + error_size(next))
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
