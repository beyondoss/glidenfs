//! Which thread runs an admitted request. This is the one place that decides.
//!
//! A hand-off to a worker costs a wakeup. Running on the reader saves it, and
//! makes whatever arrives meanwhile wait. So the answer turns on whether this
//! request will block:
//!
//! * what never touches the disk stays on the reader;
//! * a READ, a lookup and a put of a filehandle stay unless they would block
//!   (`RWF_NOWAIT` and `RESOLVE_CACHED` ask the kernel, State says whether
//!   another request is in the way) or many requests are already waiting
//!   behind them;
//! * a lookup or put of a filehandle that would read the disk stays too on a
//!   connection that has lately had one request at a time;
//! * what may flush stays only on a connection that has lately had one request
//!   at a time.
use super::Op;
use glidenfs_kernels::opcode::{OpCode, RunsOn};

/// Requests in a row with no overlap before one that may flush stays on the
/// reader.
pub(crate) const CALM_REQUESTS: u32 = 8;

/// Bytes waiting behind a READ or lookup above which it goes to a worker even if it is
/// cached. Measured with one session (at most 32 requests, about 6 KiB),
/// handing cached READs over bought nothing at 1 to 64 jobs and cost 4% at 16,
/// so this sits above what one session can have waiting: only a connection
/// that pipelines several sessions deeply hands cached READs over.
pub(crate) const READ_BACKLOG: usize = 8192;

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
    /// Whether running it may wait for the disk: what a follower runs only
    /// after the reading has moved on.
    pub(crate) fn blocks(self) -> bool {
        matches!(self, Self::Names | Self::Data | Self::Disk)
    }

    /// Whether an overlapped reader hands the reading to followers for it.
    /// Names and data are short and mostly cached, so the reader was their
    /// bottleneck; what may flush already runs beside it on a worker, and
    /// lending for it bought nothing (randwrite 24k against 26k).
    pub(crate) fn lends(self) -> bool {
        matches!(self, Self::Names | Self::Data)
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

/// Where a request is to run.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Thread {
    Reader,
    /// On the reader as long as nothing has to be read from the disk.
    ReaderIfCached,
    Worker,
}

/// What one connection has lately shown.
#[derive(Default)]
pub(crate) struct Placement {
    /// Requests since the last overlap.
    calm: u32,
}

impl Placement {
    /// `backlog`: bytes of the stream that have already arrived behind this
    /// request. `running`: a request of this connection is on a worker.
    /// `protects`: its reply's results are signed or encrypted after it runs.
    pub(crate) fn place(
        &mut self,
        needs: Needs,
        backlog: usize,
        running: bool,
        protects: bool,
    ) -> Thread {
        let calm = self.calm;
        if backlog != 0 || running {
            self.overlapped();
        } else {
            self.calm = calm.saturating_add(1);
        }
        match needs {
            Needs::Memory | Needs::Connection => Thread::Reader,
            // A walk the reader waits for costs no hand-off, and delays nothing
            // while requests come one at a time. A READ may wait for another
            // connection's WRITE, so it never does.
            Needs::Names | Needs::Disk if backlog == 0 && !running && calm >= CALM_REQUESTS => {
                Thread::Reader
            }
            // Signing or encrypting file data costs more than the hand-off,
            // and would delay whatever waits behind it.
            Needs::Data if protects && (backlog != 0 || running) => Thread::Worker,
            Needs::Names | Needs::Data if backlog <= READ_BACKLOG => Thread::ReaderIfCached,
            Needs::Names | Needs::Data | Needs::Disk => Thread::Worker,
        }
    }

    /// Requests have been coming one at a time.
    pub(crate) fn calm(&self) -> bool {
        self.calm >= CALM_REQUESTS
    }

    /// The client sent more before it had the reply: requests overlap. The
    /// reader reports what arrived while it ran a request itself.
    pub(crate) fn overlapped(&mut self) {
        self.calm = 0;
    }
}
