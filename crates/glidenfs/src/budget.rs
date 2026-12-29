//! RFC 8881 §2.10.6.4. Before committing any change, fit its success
//! result and at least the next operation's failure into the same reply. A leaf.
use crate::status::REP_TOO_BIG;
use crate::xdr::{Input, Result, Status};
use glidenfs_kernels::{opcode::OpCode, reply};

/// The bytes a failure of the operation that follows `x` takes in the reply.
pub(crate) fn error_size(x: &Input<'_>) -> usize {
    // A truncated opcode takes the status-only error path.
    reply::error_size(peek(&mut Input(x.0)))
}

fn peek(x: &mut Input<'_>) -> Option<OpCode> {
    x.word().ok().and_then(OpCode::from_wire)
}

#[derive(Clone, Copy)]
pub(crate) struct Budget {
    // Bytes remaining after the current operation's opcode and status.
    room: usize,
    following: u32,
    overflow: u32,
    // The opcodes of the next two operations of the COMPOUND, where there are
    // any: the reserve for the next failure depends on them.
    next: Option<OpCode>,
    then: Option<OpCode>,
}

impl Budget {
    // A standalone session-management operation has no negotiated channel.
    pub(crate) const UNLIMITED: Self = Self {
        room: usize::MAX,
        following: 0,
        overflow: REP_TOO_BIG.0,
        next: None,
        then: None,
    };

    pub(crate) fn new(room: usize, following: u32, overflow: u32) -> Self {
        Self {
            room,
            following,
            overflow,
            next: None,
            then: None,
        }
    }

    /// The opcodes of the operations after this one.
    pub(crate) fn before(self, next: Option<OpCode>, then: Option<OpCode>) -> Self {
        Self { next, then, ..self }
    }

    /// The reserve for the operation that follows reads its opcode from the
    /// bytes after the one under test (unit tests hand operations over alone).
    #[cfg(test)]
    pub(crate) fn peeking(self, rest: &Input<'_>) -> Self {
        let mut x = Input(rest.0);
        let next = peek(&mut x);
        let then = peek(&mut x);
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
        // OPEN and CREATE reserve room for the GETFH after them (RFC 8881 §18.8).
        if self.following != 0 && self.next == Some(OpCode::Getfh) {
            // OPEN and CREATE always return a pinned child with a 16-byte FH.
            // GETFH needs opcode, status, length and that handle.
            return Self {
                following: self.following.saturating_sub(1),
                next: self.then,
                ..self
            }
            .check(bytes.saturating_add(28));
        }
        self.check(bytes)
    }

    pub(crate) fn open(self, bits: u128, requested: u32) -> Result<()> {
        let delegation = if requested & 0x3ff00 == 0 { 4 } else { 8 };
        // The fixed parts of the result, a bitmap and the delegation.
        self.with_handle(
            bitmap_size(bits)
                .saturating_add(delegation)
                .saturating_add(16 + 20 + 4),
        )
    }
    pub(crate) fn create(self, bits: u128) -> Result<()> {
        self.with_handle(bitmap_size(bits).saturating_add(20))
    }
    pub(crate) fn setattr(self, bits: u128) -> Result<()> {
        self.check(bitmap_size(bits))
    }
}

// Match volume::attrs::bitmap, including its one-word empty encoding.
fn bitmap_size(bits: u128) -> usize {
    let words = 128u32
        .saturating_sub(bits.leading_zeros())
        .div_ceil(32)
        .max(1) as usize;
    words.saturating_mul(4).saturating_add(4)
}
