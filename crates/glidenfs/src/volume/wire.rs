//! Unit tests hand one operation's arguments over as XDR bytes. These run it
//! the way a COMPOUND does: decode once, then execute the decoded operation.
use super::*;
use crate::nfs::{Op, decode_operation};
use glidenfs_kernels::opcode::OpCode;

impl Files<'_> {
    pub(crate) fn operation(
        &mut self,
        code: u32,
        x: &mut Input<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let mut slot = None;
        decode_operation(
            OpCode::from_wire(code).unwrap_or(OpCode::Illegal),
            x,
            &mut slot,
        )?;
        let budget = budget.peeking(x);
        match slot.ok_or(BAD_XDR)? {
            Op::File(op) => self.execute(&op, out, budget),
            Op::Refused { status, .. } => Err(status),
            _ => Err(crate::status::SERVERFAULT),
        }
    }

    pub(crate) fn open(
        &mut self,
        x: &mut Input<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        self.operation(OpCode::Open.wire(), x, out, budget)
    }

    pub(super) fn fd_wire(&self, x: &mut Input<'_>, access: u32) -> Result<IoFile<'_>> {
        self.fd(StateId::decode(x)?, access)
    }
}
