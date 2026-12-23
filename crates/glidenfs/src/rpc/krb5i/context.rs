//! One RPCSEC_GSS context: its replay window, lifetime and the call and
//! reply protection that runs under it (RFC 2203 §5).
use super::*;
use libgssapi::util::Buf;
use std::{ops::Range, sync::MutexGuard};

#[derive(Default)]
pub(super) struct Window {
    high: u32,
    seen: u64,
}

impl Window {
    // The header MIC must have succeeded before moving the window.
    pub(super) fn record(&mut self, seq: u32) -> Result<()> {
        if seq >= 0x8000_0000 {
            return Err(Failure::Context);
        }
        if seq > self.high {
            self.seen = self.seen.checked_shl(seq - self.high).unwrap_or(0);
            self.high = seq;
        }
        let bit = 1_u64.checked_shl(self.high - seq).ok_or(Failure::Silent)?;
        if self.seen & bit != 0 {
            return Err(Failure::Silent);
        }
        self.seen |= bit;
        Ok(())
    }
}

pub(super) enum Phase {
    Negotiating,
    Active(Window),
    Closed,
}

/// One context. Its mechanism state and its own are locked apart, so that
/// nothing that reads or ends a context waits for a signature or a cipher.
/// Lock order: `state`, then `gss` (only a negotiation holds both).
pub(super) struct Context {
    pub(super) state: Mutex<State>,
    /// The mechanism's context, one call at a time: the library's is not
    /// thread safe. Held over that one call and nothing else.
    pub(super) gss: Mutex<ServerCtx>,
}

pub(super) struct State {
    /// The transport peer that began this negotiation.
    pub(super) source: Option<IpAddr>,
    /// Who completed the negotiation, issued by the admission kernel.
    pub(super) principal: Option<Arc<Principal>>,
    pub(super) phase: Phase,
    pub(super) until: Instant,
    pub(super) last_use: Instant,
    // RFC 8881 §18.36.3: callbacks use this context with their own sequence
    // numbers. One counter serves every back handle, so each handle's
    // numbers only increase.
    pub(super) back_seq: u32,
    // GSS_C_CONF_FLAG was established: privacy is possible.
    pub(super) conf: bool,
    /// The place this context holds in its principal's cap while established.
    /// Released when the context closes, however it closes.
    pub(super) established: Option<Slot<Vec<u8>>>,
}

impl State {
    pub(super) fn close(&mut self) {
        self.phase = Phase::Closed;
        self.established = None;
    }

    /// The context is active and neither idle nor expired; an idle or expired
    /// one closes.
    pub(super) fn check_usable(&mut self, now: Instant) -> Result<()> {
        if !matches!(self.phase, Phase::Active(_)) {
            return Err(Failure::Credential);
        }
        if now.saturating_duration_since(self.last_use) >= IDLE_CONTEXT {
            self.close();
            return Err(Failure::Credential);
        }
        if now >= self.until {
            self.close();
            return Err(Failure::Context);
        }
        Ok(())
    }

    /// Why a request made under the context can no longer be answered under
    /// it: it was destroyed or cleared, or its lifetime is over (RFC 2203
    /// §5.3.3.3). Idleness does not end a context with a request running.
    pub(super) fn ended(&mut self, now: Instant) -> Option<Failure> {
        if !matches!(self.phase, Phase::Active(_)) {
            return Some(Failure::Credential);
        }
        if now >= self.until {
            self.close();
            return Some(Failure::Context);
        }
        None
    }
}

/// The established context behind a callback. RFC 8881 §2.10.8.2: the
/// fore and back RPCSEC_GSS contexts share one GSS context. Every use
/// checks that the context is still active: revocation, DESTROY and
/// expiry end callbacks as they end the fore channel.
#[derive(Clone)]
pub(crate) struct Peer(pub(super) Arc<Context>);

// Nothing in a server build compares or prints a Peer: only the tests that
// assert on a session's callback security do, so the impls exist for them.
#[cfg(test)]
impl PartialEq for Peer {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
#[cfg(test)]
impl Eq for Peer {}
#[cfg(test)]
impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Peer")
    }
}

impl Peer {
    /// The context's state, while it is active.
    fn live(&self) -> Option<MutexGuard<'_, State>> {
        let state = crate::sync::lock(&self.0.state).ok()?;
        (matches!(state.phase, Phase::Active(_)) && Instant::now() < state.until).then_some(state)
    }

    pub(crate) fn is_live(&self) -> bool {
        self.live().is_some()
    }

    /// RFC 2203 §5: sequence numbers stop below 0x80000000.
    pub(crate) fn seq(&self) -> Option<u32> {
        let mut state = self.live()?;
        let seq = state.back_seq;
        if seq >= 0x8000_0000 {
            return None;
        }
        state.back_seq += 1;
        Some(seq)
    }

    pub(crate) fn mic(&self, message: &[u8]) -> Option<Vec<u8>> {
        drop(self.live()?);
        let mut gss = crate::sync::lock(&self.0.gss).ok()?;
        gss.get_mic(message).ok().map(|tag| tag.to_vec())
    }

    pub(crate) fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        if self.live().is_none() {
            return false;
        }
        crate::sync::lock(&self.0.gss).is_ok_and(|mut gss| gss.verify_mic(message, tag).is_ok())
    }
}

/// Where the decoded arguments of one call are.
pub(super) enum Arguments {
    /// Bytes of the record, sent in the clear.
    Within(Range<usize>),
    /// Privacy only: the plaintext, the arguments after its sequence number,
    /// and the bytes the reply token adds to the plain results.
    Unwrapped { plain: Buf, trailer: usize },
}

/// RFC 4121 §4.2.2: byte 2 of a wrap token carries the Sealed flag. A token
/// in any other format cannot be shown to be encrypted, so privacy refuses it.
pub(super) fn sealed(token: &[u8]) -> bool {
    matches!(token, [5, 4, flags, ..] if flags & 2 != 0)
}

/// One of a context's locks. A poisoned one is a context problem.
fn locked<T>(lock: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    // discard: the poisoned lock is reported by sync::lock; a context fault is counted by dispatch
    crate::sync::lock(lock).or(Err(Failure::Context))
}

impl Context {
    pub(super) fn state(&self) -> Result<MutexGuard<'_, State>> {
        locked(&self.state)
    }

    pub(super) fn gss(&self) -> Result<MutexGuard<'_, ServerCtx>> {
        locked(&self.gss)
    }

    /// RFC 2203 §5.3.3.1: the header MIC verifies, the sequence number is
    /// inside the window and unseen, and privacy only on a confidential
    /// context. Returns who is calling.
    pub(super) fn accept_call(
        &self,
        head: &CallHeader<'_>,
        seq: u32,
        service: u32,
    ) -> Result<Option<Arc<Principal>>> {
        self.state()?.check_usable(Instant::now())?;
        self.gss()?
            .verify_mic(head.signed, head.mic)
            // discard: a refused credential is counted by Acceptor::dispatch, which names the Failure
            .or(Err(Failure::Credential))?;
        let mut state = self.state()?;
        // It may have been destroyed while the MIC was verified.
        let Phase::Active(window) = &mut state.phase else {
            return Err(Failure::Credential);
        };
        window.record(seq)?;
        if service == PRIVACY && !state.conf {
            return Err(Failure::Weak);
        }
        state.last_use = Instant::now();
        Ok(state.principal.clone())
    }

    /// RFC 2203 §5.3.2: the arguments of the call whose credential carries
    /// `seq`, `body` bytes into `record`.
    pub(super) fn arguments(
        &self,
        record: &[u8],
        body: usize,
        seq: u32,
        service: u32,
    ) -> Result<Arguments> {
        let x = Input(record.get(body..).ok_or(Failure::BadCred)?);
        match service {
            // RFC 2203 §5.3.2.1: the arguments and results are not protected.
            NONE => Ok(Arguments::Within(body..record.len())),
            INTEGRITY => self.integrity_arguments(x, body, seq),
            _ => self.private_arguments(x, seq),
        }
    }

    /// RFC 2203 §5.3.2.2 and §5.3.2.3: sign or seal the results that start at
    /// `body` in `out`. A reply that cannot be protected is dropped.
    pub(super) fn protect_results(
        &self,
        service: u32,
        out: &mut Output,
        body: usize,
        trailer: usize,
    ) -> Result<()> {
        let bytes = out.0.get(body..).ok_or(Failure::Silent)?;
        if service == PRIVACY {
            // RFC 2203 §5.3.3.4.3: databody_priv is the wrapped seq_num and
            // results. Only a sealed token is privacy.
            let wrapped = self
                .gss()?
                .wrap(true, bytes)
                .map_err(fault("wrap", Failure::Silent))?;
            #[cfg(test)]
            let wrapped = seam::apply(seam::Token::Wrap, &wrapped);
            if !sealed(&wrapped) || wrapped.len().next_multiple_of(4) - bytes.len() != trailer {
                return Err(Failure::Silent);
            }
            out.0.truncate(body - 4);
            out.opaque(&wrapped)?;
            return Ok(());
        }
        let tag = self
            .gss()?
            .get_mic(bytes)
            .map_err(fault("get_mic", Failure::Silent))?;
        // MIT Kerberos uses a fixed MIC size for a given context.
        if tag.len().next_multiple_of(4) + 4 != trailer {
            return Err(Failure::Silent);
        }
        let length = u32::try_from(bytes.len()).map_err(fault("result length", Failure::Silent))?;
        out.patch(body - 4, length)?;
        out.opaque(&tag)?;
        Ok(())
    }

    /// The accepted reply's verifier, the MIC of `value` (RFC 2203 §5.3.3.2),
    /// up to where `accept_stat` follows. Returns the bytes a MIC takes.
    pub(super) fn verifier(&self, value: u32, out: &mut Output) -> Result<usize> {
        let tag = self
            .gss()?
            .get_mic(&value.to_be_bytes())
            .map_err(fault("verifier", Failure::Context))?;
        #[cfg(test)]
        let tag = seam::apply(seam::Token::Verifier, &tag);
        if tag.len() > AUTH_BODY_MAX {
            return Err(Failure::Context);
        }
        out.words(&[0, GSS]);
        out.opaque(&tag)?;
        Ok(4 + tag.len().next_multiple_of(4))
    }

    fn integrity_arguments(&self, mut x: Input<'_>, at: usize, seq: u32) -> Result<Arguments> {
        let body = x.opaque(crate::rpc::MAX_RECORD)?;
        let tag = x.opaque(MAX_TOKEN)?;
        x.end()?;
        self.gss()?
            .verify_mic(body, tag)
            // discard: a refused credential is counted by Acceptor::dispatch, which names the Failure
            .or(Err(Failure::Credential))?;
        if Input(body).word()? != seq {
            return Err(Failure::Credential);
        }
        // The databody follows its length word, and seq_num comes first.
        Ok(Arguments::Within(at + 8..at + 4 + body.len()))
    }

    /// RFC 2203 §5.3.2.3. The reply token adds what the call's own added,
    /// rounded to the XDR unit.
    fn private_arguments(&self, mut x: Input<'_>, seq: u32) -> Result<Arguments> {
        let wrapped = x.opaque(crate::rpc::MAX_RECORD)?;
        x.end()?;
        if !sealed(wrapped) {
            return Err(Failure::Credential);
        }
        // discard: a refused credential is counted by Acceptor::dispatch, which names the Failure
        let plain = self.gss()?.unwrap(wrapped).or(Err(Failure::Credential))?;
        let overhead = wrapped
            .len()
            .checked_sub(plain.len())
            .ok_or(Failure::Credential)?;
        if plain.get(..4) != Some(&seq.to_be_bytes()[..]) {
            return Err(Failure::Credential);
        }
        Ok(Arguments::Unwrapped {
            plain,
            trailer: overhead.next_multiple_of(4),
        })
    }
}
