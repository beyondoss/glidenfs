//! One trait for every value that crosses the wire, and the two macros that
//! declare a message once: its fields are written and read in the order given.
use crate::{
    status::BAD_XDR,
    xdr::{Input, Output, Result},
};

/// NFS4_FHSIZE (RFC 8881 §2.2.5): the longest filehandle.
pub const FH_SIZE: usize = 128;
/// The most payload one READ or WRITE carries.
pub const TRANSFER: u32 = 1 << 20;
/// [`TRANSFER`] as a length in memory.
pub const DATA_SIZE: usize = TRANSFER as usize;
/// NAME_MAX: the longest name of one directory entry.
pub const NAME_SIZE: usize = 255;
/// The longest linktext (the server's CREATE limit).
pub const TARGET_SIZE: usize = 4096;

/// A value with one XDR form.
pub trait Xdr<'a>: Sized {
    /// Append the value to `out`.
    fn encode(&self, out: &mut Output) -> Result<()>;
    /// Read the value, borrowing its counted fields from the record.
    fn decode(x: &mut Input<'a>) -> Result<Self>;
}

/// A counted opaque of at most `MAX` bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bytes<'a, const MAX: usize>(pub &'a [u8]);

/// An NFS filehandle.
pub type Handle<'a> = Bytes<'a, FH_SIZE>;
/// The name of one directory entry.
pub type Name<'a> = Bytes<'a, NAME_SIZE>;
/// A symbolic link's text.
pub type Target<'a> = Bytes<'a, TARGET_SIZE>;
/// Bytes of a file.
pub type Data<'a> = Bytes<'a, DATA_SIZE>;

impl<'a, const MAX: usize> Xdr<'a> for Bytes<'a, MAX> {
    fn encode(&self, out: &mut Output) -> Result<()> {
        if self.0.len() > MAX {
            return Err(BAD_XDR);
        }
        out.opaque(self.0)
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self(x.opaque(MAX)?))
    }
}

impl<'a> Xdr<'a> for u32 {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.word(*self);
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        x.word()
    }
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

impl<'a> Xdr<'a> for bool {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.word(u32::from(*self));
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        x.boolean()
    }
}

/// A fixed-length opaque of 16 bytes.
impl<'a> Xdr<'a> for [u8; 16] {
    fn encode(&self, out: &mut Output) -> Result<()> {
        out.0.extend_from_slice(self);
        Ok(())
    }
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        x.fixed()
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

/// A struct that is its fields, in order.
macro_rules! record {
    ($(#[$meta:meta])* $name:ident $(<$life:lifetime>)? {
        $($(#[$doc:meta])* $field:ident: $type:ty),* $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name $(<$life>)? {
            $($(#[$doc])* pub $field: $type),*
        }

        impl<'x $(, $life)?> $crate::codec::Xdr<'x> for $name $(<$life>)?
        $(where 'x: $life)?
        {
            fn encode(&self, out: &mut $crate::xdr::Output) -> $crate::xdr::Result<()> {
                $($crate::codec::Xdr::encode(&self.$field, out)?;)*
                Ok(())
            }
            fn decode(x: &mut $crate::xdr::Input<'x>) -> $crate::xdr::Result<Self> {
                Ok(Self { $($field: $crate::codec::Xdr::decode(x)?),* })
            }
        }
    };
}

/// A discriminated union: each variant is its number, then its fields.
macro_rules! union {
    ($(#[$meta:meta])* $name:ident $(<$life:lifetime>)? {
        $($(#[$doc:meta])* $number:literal = $variant:ident {
            $($(#[$field_doc:meta])* $field:ident: $type:ty),* $(,)?
        }),* $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name $(<$life>)? {
            $($(#[$doc])* $variant { $($(#[$field_doc])* $field: $type),* }),*
        }

        impl<'x $(, $life)?> $crate::codec::Xdr<'x> for $name $(<$life>)?
        $(where 'x: $life)?
        {
            fn encode(&self, out: &mut $crate::xdr::Output) -> $crate::xdr::Result<()> {
                match self {
                    $(Self::$variant { $($field),* } => {
                        out.word($number);
                        $($crate::codec::Xdr::encode($field, out)?;)*
                    })*
                }
                Ok(())
            }
            fn decode(x: &mut $crate::xdr::Input<'x>) -> $crate::xdr::Result<Self> {
                Ok(match x.word()? {
                    $($number => Self::$variant { $($field: $crate::codec::Xdr::decode(x)?),* },)*
                    _ => return Err($crate::status::BAD_XDR),
                })
            }
        }
    };
}

/// A newtype that travels as what it wraps.
macro_rules! id {
    ($(#[$meta:meta])* $name:ident($type:ty)) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub $type);

        impl<'x> $crate::codec::Xdr<'x> for $name {
            fn encode(&self, out: &mut $crate::xdr::Output) -> $crate::xdr::Result<()> {
                $crate::codec::Xdr::encode(&self.0, out)
            }
            fn decode(x: &mut $crate::xdr::Input<'x>) -> $crate::xdr::Result<Self> {
                $crate::codec::Xdr::decode(x).map(Self)
            }
        }
    };
}

pub(crate) use {id, record, union};
