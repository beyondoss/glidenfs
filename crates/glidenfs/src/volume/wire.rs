//! Unit tests hand one operation's arguments over as XDR bytes. These run it
//! the way a COMPOUND does: decode once, then execute the decoded operation.
use super::*;
use crate::nfs::decode_operation;

impl Files<'_> {
    pub(crate) fn operation(
        &mut self,
        code: u32,
        x: &mut Input<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let mut slot = None;
        decode_operation(code, x, &mut slot)?;
        let op = slot.ok_or(BAD_XDR)?;
        let budget = budget.peeking(x);
        match &op {
            Op::Open(request) => self.open_request(request, out, budget),
            _ => self.execute(&op, out, budget),
        }
    }

    pub(crate) fn open(
        &mut self,
        x: &mut Input<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        self.operation(18, x, out, budget)
    }

    pub(super) fn fd_wire(&self, x: &mut Input<'_>, access: u32) -> Result<IoFile<'_>> {
        self.fd(StateId::decode(x)?, access)
    }
}
