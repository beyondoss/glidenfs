//! SEQUENCE: admit a request to its slot, or answer it from the replay cache
//! (RFC 8881 §2.10.6, §18.46).
use super::*;

/// SEQ4_STATUS_RESTART_RECLAIM_NEEDED (RFC 8881 18.46.3), decided by
/// `Volume::reclaim_needed` through the grace kernel.
pub(super) const RESTART_RECLAIM_NEEDED: u32 = 0x100;
/// SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED (RFC 8881 18.46.3): set until the
/// client frees every stateid it lost.
pub(super) const EXPIRED_SOME_STATE_REVOKED: u32 = 0x10;
pub(crate) enum Action<'a> {
    Execute(Reservation<'a>),
    Cached { status: u32, count: u32 },
    Uncached,
}
impl Session {
    pub(crate) fn begin<'a>(
        &'a self,
        seq: &'a Sequence,
        request: &'a [u8],
        count: u32,
        len: usize,
        trailer: usize,
        out: &mut Output,
    ) -> Result<Action<'a>> {
        //= rfc8881.txt#section-18.36.3
        //# If a requester sends a
        //# request that exceeds ca_maxrequestsize, the error
        //# NFS4ERR_REQ_TOO_BIG will be returned per the description in
        //# Section 2.10.6.4.
        let admission =
            replay::admit_request(count, len, request.len(), self.fore.ops, self.fore.request);
        // Use the explicit SEQUENCE alternative. We already have the
        // complete length and can reject before a REMOVE or WRITE takes effect.
        //= rfc8881.txt#section-2.10.6.4
        //# The replier SHOULD set NFS4ERR_REQ_TOO_BIG on
        //# the operation that exceeds ca_maxrequestsize.
        admission.map_err(Status)?;
        let slot = self.slots.get(seq.slot as usize).ok_or(BADSLOT)?;
        let mut state = lock(slot)?;
        //= rfc8881.txt#section-2.10.6.1.3
        //# Whether or not the requester requests the reply to be cached has no effect
        //# on the slot processing.
        let decision = state.decide(seq.serial, request, &seq.caller)?;
        let mut window = self.callback.window();
        #[cfg(test)]
        crate::nfs::seam::after_window_snapshot();
        if seq.slot > window.highest && decision == Decision::Run {
            // A new serial proves receipt of the old reply (§2.10.6.1).
            *state = Slot::Retired;
            return Err(BADSLOT);
        }
        self.encode_header(seq, window, out);
        let (limit, room, too_big) = self.reply_room(seq, count, trailer, out.0.len())?;
        match decision {
            Decision::Replay => Self::replay(&state, room, too_big, out),
            Decision::Uncached => Ok(Action::Uncached),
            Decision::Run => {
                let buffer = state.prepare(request.len() + self.cached_suffix(seq))?;
                if window.pending()
                    && seq.highest <= window.target
                    && (count == 1 || self.callback.can_advance())
                {
                    let previous = match &*state {
                        Slot::Done { granted, .. } => Some(*granted),
                        _ => None,
                    };
                    window = self.advance_window(seq, count, previous);
                    out.patch(out.0.len() - 12, window.highest)?;
                    out.patch(out.0.len() - 8, window.target)?;
                }
                *state = Slot::Running(seq.serial);
                debug_assert_eq!(state.phase(), replay::started(seq.serial));
                Ok(Action::Execute(Reservation {
                    buffer,
                    granted: window.highest,
                    finished: false,
                    slot,
                    seq,
                    request,
                    limit,
                    too_big,
                }))
            }
        }
    }

    /// The SEQUENCE result up to the status flags (RFC 8881 §18.46.1). The
    /// callback health is recomputed even on a replay (§2.10.6.1.1).
    fn encode_header(&self, seq: &Sequence, window: callback::Window, out: &mut Output) {
        out.0.extend_from_slice(&seq.id);
        let reclaim = if seq.reclaim_needed {
            RESTART_RECLAIM_NEEDED
        } else {
            0
        };
        let revoked = if seq.revoked {
            EXPIRED_SOME_STATE_REVOKED
        } else {
            0
        };
        out.words(&[
            seq.serial,
            seq.slot,
            window.highest,
            window.target,
            self.callback.status() | reclaim | revoked,
        ]);
    }

    /// The bytes this reply may take: the limit the operations run under,
    /// the room left for them, and the status that reports an overflow.
    fn reply_room(
        &self,
        seq: &Sequence,
        count: u32,
        trailer: usize,
        written: usize,
    ) -> Result<(usize, usize, Status)> {
        let (bound, overflow) =
            //= rfc8881.txt#section-18.36.3
            //# After the session is created, if a requester sends a request for which
            //# the size of the reply would exceed ca_maxresponsesize_cached, the
            //# replier will return NFS4ERR_REP_TOO_BIG_TO_CACHE, per the description in
            //# Section 2.10.6.4.
            glidenfs_kernels::reply::limit(self.fore.response, self.fore.cached, seq.cache);
        //= rfc8881.txt#section-18.36.3
        //# After the session is created, if a requester sends a request for which the
        //# size of the reply would exceed this value, the replier will return
        //# NFS4ERR_REP_TOO_BIG, per the description in Section 2.10.6.4.
        let too_big = Status(overflow);
        // Replay can arrive on a context with different RPC overhead.
        //= rfc8881.txt#section-18.36.3
        //# ca_maxresponsesize:
        //# The maximum size of a COMPOUND or CB_COMPOUND reply that the
        //# requester will accept from the replier including RPC headers
        //# (see the ca_maxrequestsize definition).
        let capacity = glidenfs_kernels::reply::capacity(bound, written, trailer);
        //= rfc8881.txt#section-2.10.6.4
        //# A replier MAY return
        //# NFS4ERR_REP_TOO_BIG in the reply to SEQUENCE or CB_SEQUENCE, even if
        //# the response would still exceed ca_maxresponsesize.
        let (limit, room) = capacity.ok_or(Status(overflow))?;
        if count > 1 && room < seq.next_error {
            return Err(too_big);
        }
        Ok((limit, room, too_big))
    }

    /// The cached reply of a retry: the stored operation results, if they
    /// fit this transport's room.
    fn replay(
        state: &Slot,
        room: usize,
        too_big: Status,
        out: &mut Output,
    ) -> Result<Action<'static>> {
        match state {
            Slot::Done {
                bytes,
                request_len,
                reply: Some(r),
                ..
            } => {
                let tail = bytes.get(*request_len..).ok_or(BAD_XDR)?;
                if tail.len() > room {
                    return Err(too_big);
                }
                out.0.extend_from_slice(tail);
                Ok(Action::Cached {
                    status: r.status,
                    count: r.count,
                })
            }
            _ => Err(MISORDERED),
        }
    }

    /// The cached-reply bytes a request that asks for caching may add.
    fn cached_suffix(&self, seq: &Sequence) -> usize {
        if seq.cache {
            self.fore.cached as usize
        } else {
            0
        }
    }
}
