//! The operations of one COMPOUND after SEQUENCE, and the reading of their
//! results.
use super::{Error, Result};
use glidenfs_kernels::opcode::OpCode;
use glidenfs_wire::{
    status::OK,
    xdr::{Input, Output, Status},
};

/// The operations to send.
#[derive(Default)]
pub(super) struct Ops {
    pub(super) bytes: Output,
    pub(super) count: u32,
}

impl Ops {
    pub(super) fn op(&mut self, code: OpCode) -> &mut Output {
        self.count += 1;
        self.bytes.word(code.wire());
        &mut self.bytes
    }

    pub(super) fn put_handle(&mut self, handle: &[u8]) -> Result<()> {
        Ok(self.op(OpCode::Putfh).opaque(handle)?)
    }

    /// PUTFH and the operation that acts on it.
    pub(super) fn on(handle: &[u8], code: OpCode) -> Result<Self> {
        let mut ops = Self::default();
        ops.put_handle(handle)?;
        ops.op(code);
        Ok(ops)
    }
}

/// The results, read in the order the operations were sent.
pub(super) struct Results<'a> {
    pub(super) x: Input<'a>,
}

impl<'a> Results<'a> {
    /// The next result's status, which must be of `code`. A COMPOUND stops at
    /// its first failure, so there is always a result for each call.
    pub(super) fn status(&mut self, code: OpCode) -> Result<Status> {
        if self.x.word()? != code.wire() {
            return Err(Error::Protocol("the reply answers another operation"));
        }
        Ok(Status(self.x.word()?))
    }

    /// The next result, which must have succeeded; its value follows.
    pub(super) fn ok(&mut self, code: OpCode) -> Result<&mut Input<'a>> {
        match self.status(code)? {
            OK => Ok(&mut self.x),
            status => Err(Error::Status { op: code, status }),
        }
    }

    /// PUTFH's result, then `code`'s.
    pub(super) fn on(&mut self, code: OpCode) -> Result<&mut Input<'a>> {
        self.ok(OpCode::Putfh)?;
        self.ok(code)
    }
}
