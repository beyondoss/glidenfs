//! One COMPOUND operation as decoded (RFC 8881 §16.2.3, second pass). The
//! variants borrow the request buffer. Decoding reads and checks the XDR only:
//! every semantic check, and every effect, belongs to the operation's
//! execution, in the order the RFC gives its errors.
use crate::{
    ids::ClientId,
    session::{CreateSessionArgs, ExchangeArgs, Offer, Sequence, SessionId},
    volume::{
        Bitmap, StateId,
        args::{
            CreateArgs, DowngradeArgs, LockArgs, OpenRequest, ReadArgs, ReaddirArgs, Secinfo,
            SetattrArgs, UnlockArgs, VerifyArgs, WriteArgs,
        },
    },
    xdr::{Result, Status},
};
use glidenfs_kernels::opcode::{OpCode, RunsOn};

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

/// An operation on the current filehandle and its client's opens and locks,
/// which [`Files::execute`](crate::volume::Files::execute) runs.
pub(crate) enum FileOp<'a> {
    Access(u32),
    Close(StateId),
    Commit,
    Create(CreateArgs<'a>),
    FreeStateid(StateId),
    Getattr(Bitmap<'a>),
    GetFh,
    Link(&'a [u8]),
    Lock(LockArgs<'a>),
    Lockt(LockArgs<'a>),
    Locku(UnlockArgs),
    Lookup(&'a [u8]),
    LookupP,
    Open(OpenRequest<'a>),
    OpenDowngrade(DowngradeArgs),
    PutFh(&'a [u8]),
    PutPubFh,
    PutRootFh,
    Read(ReadArgs),
    Readdir(ReaddirArgs<'a>),
    ReadLink,
    Remove(&'a [u8]),
    Rename { old: &'a [u8], new: &'a [u8] },
    RestoreFh,
    SaveFh,
    Secinfo(Secinfo<'a>),
    Setattr(SetattrArgs),
    TestStateid(&'a [u8]),
    Verify(VerifyArgs<'a>),
    Write(WriteArgs<'a>),
}

impl Op<'_> {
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

    /// Where the operation may run: nothing blocks to refuse one.
    pub(crate) fn runs_on(&self) -> RunsOn {
        match self {
            Self::Refused { .. } | Self::Misplaced(_) => RunsOn::Either,
            Self::Sequence(_)
            | Self::BindConn { .. }
            | Self::ExchangeId(_)
            | Self::CreateSession(_)
            | Self::DestroySession(_)
            | Self::DestroyClientid(_)
            | Self::BackchannelCtl(_)
            | Self::ReclaimComplete(_)
            | Self::File(_) => self.code().runs_on(),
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

impl FileOp<'_> {
    /// The opcode of this operation.
    pub(crate) fn code(&self) -> OpCode {
        match self {
            Self::Access(_) => OpCode::Access,
            Self::Close(_) => OpCode::Close,
            Self::Commit => OpCode::Commit,
            Self::Create(_) => OpCode::Create,
            Self::FreeStateid(_) => OpCode::FreeStateid,
            Self::Getattr(_) => OpCode::Getattr,
            Self::GetFh => OpCode::Getfh,
            Self::Link(_) => OpCode::Link,
            Self::Lock(_) => OpCode::Lock,
            Self::Lockt(_) => OpCode::Lockt,
            Self::Locku(_) => OpCode::Locku,
            Self::Lookup(_) => OpCode::Lookup,
            Self::LookupP => OpCode::Lookupp,
            Self::Open(_) => OpCode::Open,
            Self::OpenDowngrade(_) => OpCode::OpenDowngrade,
            Self::PutFh(_) => OpCode::Putfh,
            Self::PutPubFh => OpCode::Putpubfh,
            Self::PutRootFh => OpCode::Putrootfh,
            Self::Read(_) => OpCode::Read,
            Self::Readdir(_) => OpCode::Readdir,
            Self::ReadLink => OpCode::Readlink,
            Self::Remove(_) => OpCode::Remove,
            Self::Rename { .. } => OpCode::Rename,
            Self::RestoreFh => OpCode::Restorefh,
            Self::SaveFh => OpCode::Savefh,
            Self::Secinfo(secinfo) => secinfo.code(),
            Self::Setattr(_) => OpCode::Setattr,
            Self::TestStateid(_) => OpCode::TestStateid,
            Self::Verify(args) => args.code(),
            Self::Write(_) => OpCode::Write,
        }
    }
}
