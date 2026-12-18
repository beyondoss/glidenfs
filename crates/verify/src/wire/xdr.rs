//! Minimal, bounded XDR for the verifier's scripted RPCs.

use super::{Result, ensure};

#[derive(Default)]
pub(super) struct Call(pub(super) Vec<u8>);

impl Call {
    pub(super) fn words(&mut self, values: &[u32]) {
        for word in values {
            self.0.extend_from_slice(&word.to_be_bytes());
        }
    }

    pub(super) fn quad(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    pub(super) fn opaque(&mut self, data: &[u8]) -> Result<()> {
        self.words(&[u32::try_from(data.len()).map_err(|_| "oversize XDR field")?]);
        self.0.extend_from_slice(data);
        self.0.extend(std::iter::repeat_n(0, padding(data.len())));
        Ok(())
    }

    pub(super) fn putfh(&mut self, handle: &[u8]) -> Result<()> {
        self.words(&[22]);
        self.opaque(handle)
    }
}

fn padding(n: usize) -> usize {
    (4 - n % 4) % 4
}

pub(super) struct Xdr<'a>(pub(super) &'a [u8]);

impl<'a> Xdr<'a> {
    pub(super) fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (data, rest) = self.0.split_at_checked(len).ok_or("truncated XDR")?;
        self.0 = rest;
        Ok(data)
    }

    pub(super) fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| "truncated XDR array".to_owned())
    }

    pub(super) fn word(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }

    pub(super) fn quad(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }

    pub(super) fn boolean(&mut self) -> Result<bool> {
        match self.word()? {
            0 => Ok(false),
            1 => Ok(true),
            n => Err(format!("invalid XDR bool {n}")),
        }
    }

    pub(super) fn opaque(&mut self, limit: usize) -> Result<&'a [u8]> {
        let len = usize::try_from(self.word()?).map_err(|_| "invalid XDR length")?;
        ensure(len <= limit, "XDR field exceeds limit")?;
        let bytes = self.take(len)?;
        ensure(
            self.take(padding(len))?.iter().all(|b| *b == 0),
            "nonzero XDR padding",
        )?;
        Ok(bytes)
    }

    pub(super) fn expect(&mut self, field: &str, value: u32) -> Result<()> {
        let got = self.word()?;
        if got != value {
            return Err(format!("{field}: expected {value}, got {got}"));
        }
        Ok(())
    }

    pub(super) fn op(&mut self, opcode: u32) -> Result<()> {
        self.expect("opcode", opcode)?;
        self.expect(&format!("operation {opcode} status"), 0)
    }

    pub(super) fn end(self) -> Result<()> {
        ensure(self.0.is_empty(), "trailing XDR bytes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_round_trip_and_padding() -> Result<()> {
        let mut call = Call::default();
        call.opaque(b"hello")?;
        let mut input = Xdr(&call.0);
        assert_eq!(input.opaque(5)?, b"hello");
        input.end()?;
        assert!(Xdr(&call.0).opaque(4).is_err());
        assert!(Xdr(&[0, 0, 0, 1, b'x', 0, 0, 9]).opaque(1).is_err());
        assert!(Xdr(&[0, 0, 0, 1, b'x']).opaque(1).is_err());
        assert!(Xdr(&[0, 0, 0, 2]).boolean().is_err());
        Ok(())
    }
}
