//! One trait for every value that crosses the wire, and the values they share.
use crate::{
    status::BAD_XDR,
    xdr::{Input, Output, Result},
};

/// NFS4_FHSIZE (RFC 8881 §2.2.5): the longest filehandle.
pub const FH_SIZE: usize = 128;
/// The most payload one READ or WRITE carries.
pub const TRANSFER: u32 = 1 << 20;
/// NAME_MAX: the longest name of one directory entry.
pub const NAME_SIZE: usize = 255;

/// A value with one XDR form.
pub trait Xdr<'a>: Sized {
    /// Append the value to `out`.
    fn encode(&self, out: &mut Output) -> Result<()>;
    /// Read the value, borrowing its counted fields from the record.
    fn decode(x: &mut Input<'a>) -> Result<Self>;
}

impl<'a> Xdr<'a> for u64 {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.quad(*self);
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        x.quad()
    }
}

impl<'a> Xdr<'a> for () {
    fn encode(&self, _: &mut Output) -> Result<()> {
        Ok(())
    }
    fn decode(_: &mut Input<'a>) -> Result<Self> {
        Ok(())
    }
}

/// XDR optional-data (RFC 4506 §4.19).
impl<'a, T: Xdr<'a>> Xdr<'a> for Option<T> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.word(u32::from(self.is_some()));
        self.as_ref().map_or(Ok(()), |value| value.encode(out))
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        x.boolean()?.then(|| T::decode(x)).transpose()
    }
}

/// An XDR variable-length array. Nothing is allocated for the count: each
/// element must be read from the record before it takes memory.
impl<'a, T: Xdr<'a>> Xdr<'a> for Vec<T> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        // discard: TryFromIntError carries no information; the size is the caller's
        out.word(u32::try_from(self.len()).map_err(|_| BAD_XDR)?);
        self.iter().try_for_each(|value| value.encode(out))
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        let count = x.word()?;
        let mut all = Self::new();
        for _ in 0..count {
            all.push(T::decode(x)?);
        }
        Ok(all)
    }
}
