//! One reply, from its header to its send.
use crate::{buffers::Buffer, session::Pin, xdr::Output};
use std::ops::{Deref, DerefMut};

/// RFC 5531 §9 `accept_stat` GARBAGE_ARGS.
const GARBAGE_ARGS: u32 = 4;
/// The record mark's last-fragment bit (RFC 5531 §11).
const LAST: u32 = 1 << 31;
/// Record mark, xid and message type: what every reply starts with.
const HEADER: usize = 12;

/// The reply to one call: the record being built, what turns it into
/// GARBAGE_ARGS, the lease it keeps alive until it has been sent, and the
/// protection applied last.
pub(crate) struct ReplyFrame {
    out: Buffer,
    /// Where `accept_stat` is, once the accepted header has been written.
    accept_at: Option<usize>,
    /// RFC 8881 §8.3: renewal is by completed requests, so the lease stays
    /// pinned until the whole reply is written and the frame drops.
    pin: Option<Pin>,
    #[cfg(feature = "krb5i")]
    seal: Option<super::krb5i::Seal>,
}

impl ReplyFrame {
    pub(crate) fn new(out: Buffer) -> Self {
        Self {
            out,
            accept_at: None,
            pin: None,
            #[cfg(feature = "krb5i")]
            seal: None,
        }
    }

    /// Start the reply to `xid`, with room for the record mark.
    pub(crate) fn begin(&mut self, xid: u32) {
        self.out.0.clear();
        self.out.words(&[0, xid, 1]);
        self.accept_at = None;
        self.pin = None;
        #[cfg(feature = "krb5i")]
        {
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
        if let Some(at) = self.accept_at {
            self.out.0.truncate(at);
        } else {
            self.out.0.truncate(HEADER);
            self.accept();
        }
        self.out.word(GARBAGE_ARGS);
    }

    pub(crate) fn hold(&mut self, pin: Option<Pin>) {
        self.pin = pin;
    }

    #[cfg(feature = "krb5i")]
    pub(crate) fn seal_with(&mut self, seal: super::krb5i::Seal) {
        self.seal = Some(seal);
    }

    /// Fill in the record mark: one fragment, all of it.
    pub(super) fn mark(&mut self) {
        // A record is at most a buffer, far below the 31 bits of a mark.
        let length = u32::try_from(self.out.0.len().saturating_sub(4)).unwrap_or(LAST);
        if let Some(mark) = self.out.0.first_chunk_mut::<4>() {
            *mark = (LAST | length).to_be_bytes();
        }
    }

    /// Protect the results, the last step before the send. `false`: the reply
    /// cannot be protected as negotiated and must not be sent.
    #[cfg(feature = "krb5i")]
    pub(crate) fn seal(&mut self) -> bool {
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
