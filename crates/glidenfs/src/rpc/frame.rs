//! One reply, from its header to its send.
use crate::{
    buffers::{Buffer, Share},
    xdr::Output,
};
use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
    time::Instant,
};

/// RFC 5531 §9 `accept_stat` GARBAGE_ARGS.
const GARBAGE_ARGS: u32 = 4;
/// The record mark's last-fragment bit (RFC 5531 §11).
const LAST: u32 = 1 << 31;
/// Record mark, xid and message type: what every reply starts with.
const HEADER: usize = 12;

/// The reply to one call: the record being built, what turns it into
/// GARBAGE_ARGS, and the protection applied last.
pub(crate) struct ReplyFrame {
    out: Buffer,
    /// When this reply must have left, if it holds a large buffer.
    pub(super) send_by: Option<Instant>,
    /// Where `accept_stat` is, once the accepted header has been written.
    accept_at: Option<usize>,
    #[cfg(feature = "krb5i")]
    seal: Option<super::krb5i::Seal>,
    /// The revocation barrier holds until this reply has left or is dropped.
    #[cfg(feature = "krb5i")]
    permit: Option<crate::grant::Permit>,
}

impl ReplyFrame {
    pub(crate) fn new(out: Buffer) -> Self {
        Self {
            out,
            send_by: None,
            accept_at: None,
            #[cfg(feature = "krb5i")]
            seal: None,
            #[cfg(feature = "krb5i")]
            permit: None,
        }
    }

    /// The call this answers entered its listener's grant.
    #[cfg(feature = "krb5i")]
    pub(crate) fn hold(&mut self, permit: crate::grant::Permit) {
        self.permit = Some(permit);
    }

    /// Start the reply to `xid`, with room for the record mark.
    pub(crate) fn begin(&mut self, xid: u32) {
        self.out.0.clear();
        self.out.words(&[0, xid, 1]);
        self.accept_at = None;
        #[cfg(feature = "krb5i")]
        {
            self.permit = None;
            self.seal = None;
        }
    }

    /// MSG_ACCEPTED with an AUTH_NONE verifier; `accept_stat` follows.
    pub(crate) fn accept(&mut self) {
        self.out.words(&[0, 0, 0]);
        self.accept_at = Some(self.out.0.len());
    }

    /// The caller wrote the accepted header itself: `accept_stat` is at `at`.
    #[cfg(feature = "krb5i")]
    pub(crate) fn accepted_at(&mut self, at: usize) {
        self.accept_at = Some(at);
    }

    /// Replace whatever was encoded with an accepted GARBAGE_ARGS.
    pub(crate) fn garbage_args(&mut self) {
        #[cfg(feature = "krb5i")]
        {
            self.seal = None;
        }
        if let Some(at) = self.accept_at {
            self.out.0.truncate(at);
        } else {
            self.out.0.truncate(HEADER);
            self.accept();
        }
        self.out.word(GARBAGE_ARGS);
    }

    /// Room for a reply larger than a small buffer; `false` if no large
    /// buffer can be lent to the connection now.
    pub(crate) fn enlarge(&mut self, share: &Arc<Share>) -> bool {
        self.out.enlarge(share)
    }

    /// The results that follow are protected as `seal` says, last of all.
    #[cfg(feature = "krb5i")]
    pub(crate) fn seal_with(&mut self, mut seal: super::krb5i::Seal) {
        seal.begin(&mut self.out);
        self.seal = Some(seal);
    }

    /// Whether protecting this reply costs work over its results.
    pub(super) fn protects_results(&self) -> bool {
        #[cfg(feature = "krb5i")]
        if let Some(seal) = &self.seal {
            return seal.protects_results();
        }
        false
    }

    pub(super) fn is_large(&self) -> bool {
        self.out.is_large()
    }

    /// Fill in the record mark: one fragment, all of it.
    pub(super) fn mark(&mut self) {
        // A record is at most a buffer, far below the 31 bits of a mark.
        let length = u32::try_from(self.out.0.len().saturating_sub(4)).unwrap_or(LAST);
        if let Some(mark) = self.out.0.first_chunk_mut::<4>() {
            *mark = (LAST | length).to_be_bytes();
        }
    }

    /// Protect the results, the last step before the send, on the thread that
    /// posts the reply. `false`: the reply cannot be protected as negotiated
    /// and must not be sent.
    pub(crate) fn protect(&mut self) -> bool {
        #[cfg(feature = "krb5i")]
        if let Some(seal) = self.seal.take() {
            return seal.apply(&mut self.out);
        }
        true
    }
}

/// A frame outside any export's pool, for tests.
#[cfg(test)]
impl Default for ReplyFrame {
    fn default() -> Self {
        Self::new(std::sync::Arc::<crate::buffers::Buffers>::default().take())
    }
}

impl Deref for ReplyFrame {
    type Target = Output;
    fn deref(&self) -> &Output {
        &self.out
    }
}

impl DerefMut for ReplyFrame {
    fn deref_mut(&mut self) -> &mut Output {
        &mut self.out
    }
}
