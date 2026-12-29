//! Checked XDR primitives. Borrow counted fields directly from the RPC record.

/// An NFS status code; [`crate::status`] names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status(pub u32);
pub use crate::status::BAD_XDR;
/// What an operation yields: the value, or the status that says why not.
pub type Result<T> = std::result::Result<T, Status>;

/// The codec's own refusal: bytes that do not decode, or a value too long to
/// encode. A server answers it with NFS4ERR_BADXDR, which is what the
/// conversion says; a client must not take it for the server's word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl From<Malformed> for Status {
    fn from(_: Malformed) -> Self {
        BAD_XDR
    }
}

/// What the codec yields.
pub type Coded<T> = std::result::Result<T, Malformed>;

/// A reader's own refusal (any status but BADXDR) is the operation's answer,
/// not a malformed request: it is kept for the operation to report when it
/// runs, and only BADXDR fails the decode (RFC 8881 §16.2.3).
pub fn refusable<T>(read: Result<T>) -> Result<Result<T>> {
    match read {
        Err(BAD_XDR) => Err(BAD_XDR),
        other => Ok(other),
    }
}

/// The bytes not yet read.
pub struct Input<'a>(pub &'a [u8]);
impl<'a> Input<'a> {
    /// The next `n` bytes, unpadded.
    pub fn take(&mut self, n: usize) -> Coded<&'a [u8]> {
        let (first, tail) = self.0.split_at_checked(n).ok_or(Malformed)?;
        self.0 = tail;
        Ok(first)
    }
    /// A fixed-length opaque of `N` bytes (N a multiple of 4).
    pub fn fixed<const N: usize>(&mut self) -> Coded<[u8; N]> {
        // discard: a slice of the wrong length: the length is the whole cause
        self.take(N)?.try_into().map_err(|_| Malformed)
    }
    /// An unsigned hyper.
    pub fn quad(&mut self) -> Coded<u64> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }
    /// A boolean.
    pub fn boolean(&mut self) -> Coded<bool> {
        match self.word()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed),
        }
    }
    /// An unsigned int.
    pub fn word(&mut self) -> Coded<u32> {
        Ok(u32::from_be_bytes(
            // discard: a slice of the wrong length: the length is the whole cause
            self.take(4)?.try_into().map_err(|_| Malformed)?,
        ))
    }
    /// A counted opaque of at most `max` bytes, borrowed.
    pub fn opaque(&mut self, max: usize) -> Coded<&'a [u8]> {
        // discard: TryFromIntError carries no information; the size is the caller's
        let size = usize::try_from(self.word()?).map_err(|_| Malformed)?;
        if size > max {
            return Err(Malformed);
        }
        let bytes = self.take(size)?;
        if self.take(size.wrapping_neg() & 3)?.iter().any(|b| *b != 0) {
            return Err(Malformed);
        }
        Ok(bytes)
    }
    /// Nothing may follow.
    pub fn end(&self) -> Coded<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Malformed)
        }
    }
}
/// The bytes written.
#[derive(Default)]
pub struct Output(pub Vec<u8>);
impl Output {
    /// Append an unsigned hyper.
    pub fn quad(&mut self, x: u64) {
        self.0.extend_from_slice(&x.to_be_bytes());
    }
    /// Append an unsigned int.
    pub fn word(&mut self, x: u32) {
        self.0.extend_from_slice(&x.to_be_bytes());
    }
    /// Append unsigned ints.
    pub fn words(&mut self, xs: &[u32]) {
        for &x in xs {
            self.word(x);
        }
    }
    /// Append a counted opaque and its padding.
    pub fn opaque(&mut self, bytes: &[u8]) -> Coded<()> {
        // discard: TryFromIntError carries no information; the size is the caller's
        self.word(u32::try_from(bytes.len()).map_err(|_| Malformed)?);
        self.0.extend_from_slice(bytes);
        self.0
            .extend(std::iter::repeat_n(0, bytes.len().wrapping_neg() & 3));
        Ok(())
    }
    /// Overwrite the word at `offset`.
    pub fn patch(&mut self, offset: usize, x: u32) -> Coded<()> {
        let word = self.0.get_mut(offset..).and_then(|s| s.first_chunk_mut());
        *word.ok_or(Malformed)? = x.to_be_bytes();
        Ok(())
    }
}
/// `copy_from_slice` that refuses unequal lengths where that would panic.
#[allow(clippy::disallowed_methods, reason = "the lengths are compared here")]
pub fn copy(to: &mut [u8], from: &[u8]) -> Option<()> {
    (to.len() == from.len()).then(|| to.copy_from_slice(from))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counted_fields() {
        let mut out = Output::default();
        assert_eq!(out.opaque(b"hello"), Ok(()));
        assert_eq!(Input(&out.0).opaque(5), Ok(b"hello".as_slice()));
        assert_eq!(Input(&out.0).opaque(4), Err(Malformed));
        for end in 0..out.0.len() {
            assert_eq!(
                Input(out.0.get(..end).unwrap_or_default()).opaque(5),
                Err(Malformed)
            );
        }
    }
}
