//! Checked XDR primitives. Borrow counted fields directly from the RPC record.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Status(pub u32);
pub(crate) use crate::status::BAD_XDR;
pub(crate) type Result<T> = std::result::Result<T, Status>;

/// A reader's own refusal (any status but BADXDR) is the operation's answer,
/// not a malformed request: it is kept for the operation to report when it
/// runs, and only BADXDR fails the decode (RFC 8881 §16.2.3).
pub(crate) fn refusable<T>(read: Result<T>) -> Result<Result<T>> {
    match read {
        Err(BAD_XDR) => Err(BAD_XDR),
        other => Ok(other),
    }
}

pub(crate) struct Input<'a>(pub &'a [u8]);
impl<'a> Input<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (first, tail) = self.0.split_at_checked(n).ok_or(BAD_XDR)?;
        self.0 = tail;
        Ok(first)
    }
    pub(crate) fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        // discard: a slice of the wrong length: the length is the whole cause
        self.take(N)?.try_into().map_err(|_| BAD_XDR)
    }
    pub(crate) fn quad(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }
    pub(crate) fn boolean(&mut self) -> Result<bool> {
        match self.word()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(BAD_XDR),
        }
    }
    pub(crate) fn word(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            // discard: a slice of the wrong length: the length is the whole cause
            self.take(4)?.try_into().map_err(|_| BAD_XDR)?,
        ))
    }
    pub(crate) fn opaque(&mut self, max: usize) -> Result<&'a [u8]> {
        // discard: TryFromIntError carries no information; the size is the caller's
        let size = usize::try_from(self.word()?).map_err(|_| BAD_XDR)?;
        if size > max {
            return Err(BAD_XDR);
        }
        let bytes = self.take(size)?;
        if self.take(size.wrapping_neg() & 3)?.iter().any(|b| *b != 0) {
            return Err(BAD_XDR);
        }
        Ok(bytes)
    }
    pub(crate) fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(BAD_XDR)
        }
    }
}
#[derive(Default)]
pub(crate) struct Output(pub Vec<u8>);
impl Output {
    pub(crate) fn quad(&mut self, x: u64) {
        self.0.extend_from_slice(&x.to_be_bytes());
    }
    pub(crate) fn word(&mut self, x: u32) {
        self.0.extend_from_slice(&x.to_be_bytes());
    }
    pub(crate) fn words(&mut self, xs: &[u32]) {
        for &x in xs {
            self.word(x);
        }
    }
    pub(crate) fn opaque(&mut self, bytes: &[u8]) -> Result<()> {
        // discard: TryFromIntError carries no information; the size is the caller's
        self.word(u32::try_from(bytes.len()).map_err(|_| BAD_XDR)?);
        self.0.extend_from_slice(bytes);
        self.0
            .extend(std::iter::repeat_n(0, bytes.len().wrapping_neg() & 3));
        Ok(())
    }
    pub(crate) fn patch(&mut self, offset: usize, x: u32) -> Result<()> {
        self.0
            .get_mut(offset..)
            .and_then(|s| s.first_chunk_mut::<4>())
            .ok_or(BAD_XDR)?
            .copy_from_slice(&x.to_be_bytes());
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counted_fields() {
        let mut out = Output::default();
        assert_eq!(out.opaque(b"hello"), Ok(()));
        assert_eq!(Input(&out.0).opaque(5), Ok(b"hello".as_slice()));
        assert_eq!(Input(&out.0).opaque(4), Err(BAD_XDR));
        for end in 0..out.0.len() {
            assert_eq!(
                Input(out.0.get(..end).unwrap_or_default()).opaque(5),
                Err(BAD_XDR)
            );
        }
    }
}
