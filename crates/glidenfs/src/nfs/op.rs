//! One COMPOUND operation as decoded (RFC 8881 §16.2.3, second pass). The
//! variants borrow the request buffer. Decoding reads and checks the XDR only:
//! every semantic check, and every effect, belongs to the operation's
//! execution, in the order the RFC gives its errors.
use crate::{
    ids::ClientId,
    session::{CreateSessionArgs, ExchangeArgs, Offer, Sequence, SessionId},
    volume::FileOp,
    xdr::{Result, Status},
};
use glidenfs_kernels::opcode::OpCode;

pub(crate) enum Op<'a> {
    /// An operation the server answers with `status` without looking at its
    /// arguments. Nothing after it is decoded. `code` is the opcode its reply
    /// carries.
    Refused {
        code: OpCode,
        status: Status,
    },
    /// A first operation that is not SEQUENCE or a lone session operation
    /// (RFC 8881 §2.10.6.2, §18.34.3). Nothing after it is decoded.
    Misplaced(OpCode),
    Sequence(Sequence),
    BindConn {
        id: SessionId,
        direction: u32,
    },
    ExchangeId(ExchangeArgs<'a>),
    CreateSession(CreateSessionArgs),
    DestroySession(SessionId),
    DestroyClientid(ClientId),
    /// A refusal in the callback offer is the operation's own answer.
    BackchannelCtl(Result<Offer>),
    ReclaimComplete(bool),
    File(FileOp<'a>),
}

impl Op<'_> {
    /// LOOKUP, LOOKUPP, or OPEN by component name.
    pub(super) fn looks_up_a_name(&self) -> bool {
        match self {
            Self::File(FileOp::Lookup(_) | FileOp::LookupP) => true,
            Self::File(FileOp::Open(args)) => args.by_name(),
            _ => false,
        }
    }

    /// The data a READ asks for; nothing for any other operation.
    pub(super) fn read_count(&self) -> usize {
        match self {
            Self::File(FileOp::Read(args)) => args.count() as usize,
            _ => 0,
        }
    }

    /// The opcode of this operation in the request and its reply (§18, §16.2.3).
    pub(crate) fn code(&self) -> OpCode {
        match self {
            Self::Refused { code, .. } | Self::Misplaced(code) => *code,
            Self::Sequence(_) => OpCode::Sequence,
            Self::BindConn { .. } => OpCode::BindConnToSession,
            Self::ExchangeId(_) => OpCode::ExchangeId,
            Self::CreateSession(_) => OpCode::CreateSession,
            Self::DestroySession(_) => OpCode::DestroySession,
            Self::DestroyClientid(_) => OpCode::DestroyClientid,
            Self::BackchannelCtl(_) => OpCode::BackchannelCtl,
            Self::ReclaimComplete(_) => OpCode::ReclaimComplete,
            Self::File(op) => op.code(),
        }
    }

    /// Whether the operations after this one are left undecoded: its own
    /// answer is a refusal, which ends the COMPOUND here.
    pub(super) fn ends_decode(&self) -> bool {
        match self {
            Self::Refused { .. } | Self::Misplaced(_) => true,
            Self::File(FileOp::Create(args)) => args.refused(),
            Self::File(FileOp::Setattr(args)) => args.refused(),
            Self::File(FileOp::Open(args)) => args.refused(),
            Self::BackchannelCtl(offer) => offer.is_err(),
            Self::CreateSession(args) => args.refused(),
            _ => false,
        }
    }
}
