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
/// A slot held Running for one admitted request, until [`Reservation::finish`]
/// records its reply. It owns all it needs, so it can end on any thread.
/// Dropped unfinished (an encoding error, a failed slot lock, a panic, a
/// request nothing ran), the request still spent its sequence ID: it is
/// recorded as finished with no cached reply, so a retry gets
/// RETRY_UNCACHED_REP and the next ID runs, never DELAY or MISORDERED forever.
pub(crate) struct Reservation {
    session: Arc<Session>,
    #[cfg(test)]
    id: SessionId,
    index: usize,
    serial: u32,
    cache: bool,
    caller: Caller,
    /// The request identity a retry is compared to; the reply follows it.
    bytes: Vec<u8>,
    request_len: usize,
    granted: u32,
    finished: bool,
    limit: usize,
    too_big: Status,
}

impl Reservation {
    /// `buffer` is the slot's replay buffer, already large enough.
    pub(super) fn new(
        session: &Arc<Session>,
        seq: &Sequence,
        request: &[u8],
        mut buffer: Vec<u8>,
        granted: u32,
        (limit, too_big): (usize, Status),
    ) -> Self {
        buffer.clear();
        buffer.extend_from_slice(request);
        Self {
            session: Arc::clone(session),
            #[cfg(test)]
            id: seq.id,
            index: seq.slot as usize,
            serial: seq.serial,
            cache: seq.cache,
            caller: seq.caller.clone(),
            bytes: buffer,
            request_len: request.len(),
            granted,
            finished: false,
            limit,
            too_big,
        }
    }

    pub(crate) fn session(&self) -> &Session {
        &self.session
    }

    /// The largest reply this request may build, and the status that says it
    /// would not fit (RFC 8881 §2.10.6.4).
    pub(crate) fn reply_limit(&self) -> (usize, Status) {
        (self.limit, self.too_big)
    }

    #[cfg(test)]
    pub(super) fn buffer_for_test(&self) -> &[u8] {
        &self.bytes
    }

    /// The session, slot and serial a test seam selects a request by.
    #[cfg(test)]
    pub(crate) fn key(&self) -> (SessionId, u32, u32) {
        // discard: a test seam; a slot index always fits its own wire word
        let slot = u32::try_from(self.index).unwrap_or(u32::MAX);
        (self.id, slot, self.serial)
    }

    /// Record the reply and release the slot. The session reference goes with
    /// `self`, before the reply is sent: a DESTROY_SESSION that follows the
    /// reply is not told DELAY.
    pub(crate) fn finish(mut self, status: u32, count: u32, tail: &[u8]) -> Result<()> {
        debug_assert!(!self.cache || tail.len() <= self.bytes.capacity() - self.request_len);
        let replayable = replay::record_reply(&mut self.bytes, tail, self.cache, count);
        //= rfc8881.txt#section-2.10.6.4
        //# Even if NFS4ERR_REP_TOO_BIG_TO_CACHE (or any other error for that
        //# matter) is returned on an operation other than the first operation
        //# (SEQUENCE or CB_SEQUENCE), then the reply MUST be cached if sa_cachethis
        //# or csa_cachethis is TRUE.
        self.record(replayable.then_some(Reply { status, count }))?;
        self.finished = true;
        Ok(())
    }

    fn record(&mut self, reply: Option<Reply>) -> Result<()> {
        let slot = self.session.slots.get(self.index).ok_or(BADSLOT)?;
        let mut slot = lock(slot)?;
        *slot = Slot::Done {
            serial: self.serial,
            bytes: std::mem::take(&mut self.bytes),
            request_len: self.request_len,
            caller: std::mem::take(&mut self.caller),
            granted: self.granted,
            reply,
        };
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let stored = replay::record_reply(&mut self.bytes, &[], false, ABORTED_OPS);
        debug_assert!(!stored);
        // `lock` has reported a poisoned slot, which refuses every later request.
        self.record(None).unwrap_or_default();
    }
}
