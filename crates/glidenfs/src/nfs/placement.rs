//! What running an admitted request may wait for, which decides whether it
//! runs while its connection is still unarmed (`rpc::dispatch`):
//!
//! * what never touches the disk does;
//! * a READ, a lookup and a put of a filehandle do, on a connection with
//!   nothing else going on, unless they would block (`RWF_NOWAIT` and
//!   `RESOLVE_CACHED` ask the kernel, State says whether another request is
//!   in the way);
//! * everything else runs once another thread can read the next request.
use super::Op;
use glidenfs_kernels::opcode::{OpCode, RunsOn};

/// What running an operation may wait for; a COMPOUND takes the greatest of
/// its operations'.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Needs {
    /// Nothing is read from or written to the disk.
    Memory,
    /// Names, which may or may not be cached. Every other operation of the
    /// COMPOUND only reads, so it can be run again if this one would block.
    Names,
    /// As [`Needs::Names`], with file data too: a READ, which may also find
    /// another request in its way.
    Data,
    /// It may flush, or read the disk with no way to ask first.
    Disk,
    /// Only the connection's reader has what it needs.
    Connection,
}

impl Needs {
    /// Whether running it may wait for the disk.
    pub(crate) fn blocks(self) -> bool {
        matches!(self, Self::Names | Self::Data | Self::Disk)
    }

    /// What `op` may wait for. The operations are placed by
    /// [`OpCode::runs_on`], whose match names every one; a READ's data and a
    /// name walk are what the kernel can be asked about first.
    pub(crate) fn of(op: &Op<'_>) -> Self {
        if let Op::Refused { .. } | Op::Misplaced(_) = op {
            return Self::Memory;
        }
        match op.code() {
            OpCode::Read => Self::Data,
            OpCode::Lookup
            | OpCode::Lookupp
            | OpCode::Putfh
            | OpCode::Secinfo
            | OpCode::SecinfoNoName => Self::Names,
            code => match code.runs_on() {
                RunsOn::Either => Self::Memory,
                RunsOn::Worker => Self::Disk,
                RunsOn::Reader => Self::Connection,
            },
        }
    }
}
