//! A COMPOUND as it is built and sent: SEQUENCE and the operations after it,
//! and the reading of their results.
use super::{
    Class, Error, Result,
    store::SessionId,
};
use glidenfs_kernels::opcode::OpCode;
use glidenfs_wire::{
    status::OK,
    xdr::{Input, Output, Status},
};

/// Where sa_sequenceid starts: after the tag, the minor version, the count,
/// the opcode and the session ID.
const SEQUENCE_AT: usize = 4 * 4 + 16;
/// Where the operations after SEQUENCE start: sa_sequenceid, sa_slotid,
/// sa_highest_slotid and sa_cachethis follow [`SEQUENCE_AT`].
const OPS_AT: usize = SEQUENCE_AT + 4 * 4;

/// The operations to send, built behind the room SEQUENCE will take, so that
/// their bytes are not copied again.
pub(super) struct Ops {
    pub(super) bytes: Output,
    count: u32,
}

impl Default for Ops {
    fn default() -> Self {
        Self {
            bytes: Output(vec![0; OPS_AT]),
            count: 0,
        }
    }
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

    fn body(&self) -> &[u8] {
        self.bytes.0.get(OPS_AT..).unwrap_or_default()
    }
}

/// Where one transmission stands.
#[derive(Clone, Copy)]
pub(super) struct Ticket {
    pub(super) session: SessionId,
    pub(super) slot: u32,
    pub(super) sequence: u32,
}

/// COMPOUND4args: SEQUENCE, then the operations.
pub(super) struct Compound(Vec<u8>);

impl Compound {
    /// Nothing here can fail, so a slot's sequence moves only together with
    /// the bytes that carry it.
    pub(super) fn new(ticket: Ticket, highest: u32, class: Class, ops: Ops) -> Self {
        let mut head = Output::default();
        // An empty tag, minor version 1.
        head.words(&[0, 1, ops.count + 1, OpCode::Sequence.wire()]);
        head.0.extend_from_slice(&ticket.session.0);
        let cache = u32::from(class == Class::Once);
        head.words(&[ticket.sequence, ticket.slot, highest, cache]);
        let mut bytes = ops.bytes.0;
        for (to, from) in bytes.iter_mut().zip(head.0) {
            *to = from;
        }
        Self(bytes)
    }

    /// A request kept by an earlier process, and what it was sent under.
    pub(super) fn kept(bytes: Vec<u8>) -> Result<(Self, Ticket)> {
        let mut x = Input(&bytes);
        // The tag, the minor version, the count and the opcode.
        x.take(4 * 4)?;
        let ticket = Ticket {
            session: SessionId(x.fixed()?),
            sequence: x.word()?,
            slot: x.word()?,
        };
        Ok((Self(bytes), ticket))
    }

    pub(super) fn set_sequence(&mut self, sequence: u32) -> Result<()> {
        let at = self.0.get_mut(SEQUENCE_AT..);
        let at = at.and_then(|rest| rest.first_chunk_mut::<4>());
        *at.ok_or(Error::Protocol("a request too short"))? = sequence.to_be_bytes();
        Ok(())
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether the operations are exactly `ops`.
    pub(super) fn asks(&self, ops: &Ops) -> bool {
        self.0.get(OPS_AT..) == Some(ops.body())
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
