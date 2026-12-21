//! A session slot and its replay record (RFC 8881 §2.10.6.1).
use super::*;

pub(super) struct Reply {
    pub(super) status: u32,
    pub(super) count: u32,
}
pub(super) enum Slot {
    New,
    Retired,
    Running(u32),
    Done {
        serial: u32,
        // Exact request identity followed by the cached response suffix.
        bytes: Vec<u8>,
        request_len: usize,
        /// Who sent the request that recorded it (§2.10.6.1.3.1).
        caller: Caller,
        granted: u32,
        reply: Option<Reply>,
    },
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Run,
    Replay,
    Uncached,
}
impl Slot {
    // Reserve before admitting a new operation. On failure the previous
    // sequence and both parts of its replay record are still intact.
    pub(super) fn prepare(&mut self, required: usize) -> Result<Vec<u8>> {
        let mut fresh = Vec::new();
        let bytes = match self {
            Self::New => &mut fresh,
            Self::Retired => return Err(BADSLOT),
            Self::Done { bytes, .. } => bytes,
            Self::Running(_) => return Err(MISORDERED),
        };
        if required > bytes.capacity() {
            bytes
                .try_reserve_exact(required - bytes.len())
                .map_err(|e| {
                    // Capacity overflow or allocation failure: DELAY alone hides which.
                    crate::report::report(format_args!(
                        "reply cache reservation of {required} bytes: {e}"
                    ));
                    DELAY
                })?;
        }
        Ok(std::mem::take(bytes))
    }

    pub(super) fn phase(&self) -> Phase {
        match self {
            Self::New => Phase::New,
            Self::Retired => Phase::Retired,
            Self::Running(serial) => Phase::Running { serial: *serial },
            Self::Done { serial, reply, .. } => Phase::Done {
                serial: *serial,
                replayable: reply.is_some(),
            },
        }
    }

    // RFC 8881 §2.10.6.1. The kernel decides; this compares the request bytes
    // only when it matters and maps its verdict to the wire error.
    //= rfc8881.txt#section-2.10.6.1.2
    //# Any time SEQUENCE or CB_SEQUENCE returns an error, the sequence ID of
    //# the slot MUST NOT change.
    pub(super) fn decide(&self, serial: u32, request: &[u8], caller: &Caller) -> Result<Decision> {
        let phase = self.phase();
        let same = match self {
            Self::Done {
                bytes,
                request_len,
                caller: original,
                ..
            } if replay::needs_identity(phase, serial) => Retry {
                request: bytes.get(..*request_len) == Some(request),
                caller: original.same(caller),
            },
            _ => Retry {
                request: false,
                caller: false,
            },
        };
        //= rfc8881.txt#section-2.10.6.1.2
        //# The replier MUST NOT modify the reply
        //# cache entry for the slot whenever an error is returned from SEQUENCE
        //# or CB_SEQUENCE.
        match replay::decide(phase, serial, same) {
            Verdict::Run => Ok(Decision::Run),
            Verdict::Replay => Ok(Decision::Replay),
            Verdict::RetryUncached => Ok(Decision::Uncached),
            Verdict::Delay => Err(DELAY),
            Verdict::Misordered => Err(MISORDERED),
            Verdict::FalseRetry => Err(FALSE_RETRY),
            Verdict::Retired => Err(BADSLOT),
        }
    }
}
pub(crate) struct Reservation<'a> {
    pub(super) slot: &'a Mutex<Slot>,
    pub(super) seq: &'a Sequence,
    pub(super) request: &'a [u8],
    pub(super) buffer: Vec<u8>,
    pub(super) granted: u32,
    pub(super) finished: bool,
    pub limit: usize,
    pub too_big: Status,
}
/// A [`Reservation`] without its borrows, so the request can finish on
/// another thread than the one that took the slot. The slot stays
/// [`Slot::Running`] for as long as this exists; [`Reservation::detach`] makes
/// it and [`Detached::arm`] turns it back, once the owner of the session,
/// the sequence and the request bytes has them in place.
pub(crate) struct Detached {
    index: usize,
    buffer: Vec<u8>,
    granted: u32,
    limit: usize,
    too_big: Status,
}
impl Detached {
    /// The reservation, over the slot of `session` that `seq` names.
    pub(crate) fn arm<'a>(
        self,
        session: &'a Session,
        seq: &'a Sequence,
        request: &'a [u8],
    ) -> Result<Reservation<'a>> {
        let slot = session.slots.get(self.index).ok_or(BADSLOT)?;
        Ok(Reservation {
            slot,
            seq,
            request,
            buffer: self.buffer,
            granted: self.granted,
            finished: false,
            limit: self.limit,
            too_big: self.too_big,
        })
    }
}
impl<'a> Reservation<'a> {
    /// Give up the borrows. The slot stays Running: the caller must arm the
    /// result, or the slot is never released.
    pub(crate) fn detach(mut self) -> Detached {
        // The slot is not finished and not aborted: ownership moves, so the
        // drop of this value must not record an abort.
        self.finished = true;
        let index = self.seq.slot as usize;
        Detached {
            index,
            buffer: std::mem::take(&mut self.buffer),
            granted: self.granted,
            limit: self.limit,
            too_big: self.too_big,
        }
    }
}
impl Reservation<'_> {
    pub(crate) fn finish(mut self, status: u32, count: u32, tail: &[u8]) -> Result<()> {
        let request_len = self.request.len();
        debug_assert!(!self.seq.cache || tail.len() <= self.buffer.capacity() - request_len);
        let mut bytes = std::mem::take(&mut self.buffer);
        let replayable =
            replay::record_reply(&mut bytes, self.request, tail, self.seq.cache, count);
        *lock(self.slot)? = Slot::Done {
            serial: self.seq.serial,
            bytes,
            request_len,
            caller: self.seq.caller.clone(),
            granted: self.granted,
            //= rfc8881.txt#section-2.10.6.4
            //# Even if NFS4ERR_REP_TOO_BIG_TO_CACHE (or any other error for that
            //# matter) is returned on an operation other than the first operation
            //# (SEQUENCE or CB_SEQUENCE), then the reply MUST be cached if sa_cachethis
            //# or csa_cachethis is TRUE.
            reply: replayable.then_some(Reply { status, count }),
        };
        self.finished = true;
        Ok(())
    }
}
// An execution that ends without `finish` (an encoding error, a failed
// slot lock, an unwinding panic) still ran, so its sequence ID is spent.
// Record it as finished with no cached reply: a retry gets
// RETRY_UNCACHED_REP and the next ID runs, never DELAY or MISORDERED forever.
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut bytes = std::mem::take(&mut self.buffer);
        let stored = replay::record_reply(&mut bytes, self.request, &[], false, ABORTED_OPS);
        debug_assert!(!stored);
        let Ok(mut slot) = lock(self.slot) else {
            return;
        };
        *slot = Slot::Done {
            serial: self.seq.serial,
            bytes,
            request_len: self.request.len(),
            caller: self.seq.caller.clone(),
            granted: self.granted,
            reply: None,
        };
        debug_assert_eq!(slot.phase(), replay::aborted(self.seq.serial));
    }
}
