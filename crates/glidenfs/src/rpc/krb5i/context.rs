//! One RPCSEC_GSS context: its replay window, lifetime and the call and
//! reply protection that runs under it (RFC 2203 §5).
use super::*;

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

pub(super) struct Context {
    /// The transport peer that began this negotiation.
    pub(super) source: Option<IpAddr>,
    /// Who completed the negotiation, issued by the admission kernel.
    pub(super) principal: Option<Arc<Principal>>,
    pub(super) gss: ServerCtx,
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

impl Context {
    pub(super) fn close(&mut self) {
        self.phase = Phase::Closed;
        self.established = None;
    }
}

/// The established context behind a callback. RFC 8881 §2.10.8.2: the
/// fore and back RPCSEC_GSS contexts share one GSS context. Every use
/// checks that the context is still active: revocation, DESTROY and
/// expiry end callbacks as they end the fore channel.
#[derive(Clone)]
pub(crate) struct Peer(pub(super) Arc<Mutex<Context>>);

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
    fn live<T>(&self, f: impl FnOnce(&mut Context) -> Option<T>) -> Option<T> {
        let mut ctx = crate::session::lock(&self.0).ok()?;
        if !matches!(ctx.phase, Phase::Active(_)) || Instant::now() >= ctx.until {
            return None;
        }
        f(&mut ctx)
    }

    pub(crate) fn is_live(&self) -> bool {
        self.live(|_| Some(())).is_some()
    }

    /// RFC 2203 §5: sequence numbers stop below 0x80000000.
    pub(crate) fn seq(&self) -> Option<u32> {
        self.live(|ctx| {
            let seq = ctx.back_seq;
            if seq >= 0x8000_0000 {
                return None;
            }
            ctx.back_seq += 1;
            Some(seq)
        })
    }

    pub(crate) fn mic(&self, message: &[u8]) -> Option<Vec<u8>> {
        self.live(|ctx| ctx.gss.get_mic(message).ok().map(|tag| tag.to_vec()))
    }

    pub(crate) fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        self.live(|ctx| ctx.gss.verify_mic(message, tag).ok())
            .is_some()
    }
}

/// The decoded arguments of one call.
pub(super) struct Arguments<'a> {
    pub(super) plain: Plain<'a>,
    /// Privacy only: the bytes the reply token adds to the plain results.
    pub(super) trailer: Option<usize>,
}

pub(super) enum Plain<'a> {
    Wire(&'a [u8]),
    Unwrapped(Vec<u8>),
}

impl Arguments<'_> {
    pub(super) fn input(&self) -> Input<'_> {
        match &self.plain {
            Plain::Wire(bytes) => Input(bytes),
            Plain::Unwrapped(bytes) => Input(bytes),
        }
    }
}

/// RFC 4121 §4.2.2: byte 2 of a wrap token carries the Sealed flag. A token
/// in any other format cannot be shown to be encrypted, so privacy refuses it.
pub(super) fn sealed(token: &[u8]) -> bool {
    matches!(token, [5, 4, flags, ..] if flags & 2 != 0)
}

impl Context {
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

    /// RFC 2203 §5.3.3.1: the header MIC verifies, the sequence number is
    /// inside the window and unseen, and privacy only on a confidential
    /// context.
    pub(super) fn accept_call(
        &mut self,
        head: &CallHeader<'_>,
        seq: u32,
        service: u32,
    ) -> Result<()> {
        self.gss
            .verify_mic(head.signed, head.mic)
            // discard: a refused credential is counted by Acceptor::dispatch, which names the Failure
            .or(Err(Failure::Credential))?;
        let Phase::Active(window) = &mut self.phase else {
            return Err(Failure::Credential);
        };
        window.record(seq)?;
        if service == PRIVACY && !self.conf {
            return Err(Failure::Weak);
        }
        Ok(())
    }

    pub(super) fn arguments<'a>(
        &mut self,
        x: Input<'a>,
        seq: u32,
        service: u32,
    ) -> Result<Arguments<'a>> {
        Ok(match service {
            // RFC 2203 §5.3.2.1: the arguments and results are not protected.
            NONE => Arguments {
                plain: Plain::Wire(x.0),
                trailer: None,
            },
            INTEGRITY => Arguments {
                plain: Plain::Wire(self.integrity_arguments(x, seq)?.0),
                trailer: None,
            },
            _ => {
                let (bytes, overhead) = self.private_arguments(x, seq)?;
                Arguments {
                    plain: Plain::Unwrapped(bytes),
                    trailer: Some(overhead),
                }
            }
        })
    }

    /// RFC 2203 §5.3.2.2 and §5.3.2.3: sign or seal the results that start at
    /// `body` in `out`. A reply that cannot be protected is dropped.
    pub(super) fn protect_results(
        &mut self,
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
                .gss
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
            .gss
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

    pub(super) fn verifier(&mut self, value: u32, out: &mut Output) -> Result<usize> {
        let tag = self
            .gss
            .get_mic(&value.to_be_bytes())
            .map_err(fault("verifier", Failure::Context))?;
        #[cfg(test)]
        let tag = seam::apply(seam::Token::Verifier, &tag);
        if tag.len() > 400 {
            return Err(Failure::Context);
        }
        out.words(&[0, GSS]);
        out.opaque(&tag)?;
        out.word(0);
        Ok(4 + tag.len().next_multiple_of(4))
    }

    fn integrity_arguments<'a>(&mut self, mut x: Input<'a>, seq: u32) -> Result<Input<'a>> {
        let body = x.opaque(crate::rpc::MAX_RECORD)?;
        let tag = x.opaque(MAX_TOKEN)?;
        x.end()?;
        self.gss
            .verify_mic(body, tag)
            // discard: a refused credential is counted by Acceptor::dispatch, which names the Failure
            .or(Err(Failure::Credential))?;
        let mut args = Input(body);
        if args.word()? != seq {
            return Err(Failure::Credential);
        }
        Ok(args)
    }

    /// RFC 2203 §5.3.2.3. Returns the arguments and the bytes the reply token
    /// adds to the plain results, rounded to the XDR unit.
    fn private_arguments(&mut self, mut x: Input<'_>, seq: u32) -> Result<(Vec<u8>, usize)> {
        let wrapped = x.opaque(crate::rpc::MAX_RECORD)?;
        x.end()?;
        if !sealed(wrapped) {
            return Err(Failure::Credential);
        }
        // discard: a refused credential is counted by Acceptor::dispatch, which names the Failure
        let plain = self.gss.unwrap(wrapped).or(Err(Failure::Credential))?;
        let overhead = wrapped
            .len()
            .checked_sub(plain.len())
            .ok_or(Failure::Credential)?;
        let (head, args) = plain.split_at_checked(4).ok_or(Failure::Credential)?;
        if head != seq.to_be_bytes() {
            return Err(Failure::Credential);
        }
        Ok((args.to_vec(), overhead.next_multiple_of(4)))
    }
}
