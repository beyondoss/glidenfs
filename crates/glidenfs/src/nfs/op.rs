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

/// Which thread may run an operation; a COMPOUND takes the greatest of its
/// operations'.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RunsOn {
    /// It cannot block: the reader may run it when nothing else is waiting.
    Either,
    /// It can block: a worker runs it if one is free.
    Worker,
    /// Only the connection's reader has what it needs.
    Reader,
}

pub(crate) enum Op<'a> {
    /// An operation the server answers with `status` without looking at its
    /// arguments. Nothing after it is decoded. `code` is the opcode its reply
    /// carries.
    Refused {
        code: u32,
        status: Status,
    },
    /// A first operation that is not SEQUENCE or a lone session operation
    /// (RFC 8881 §2.10.6.2, §18.34.3). Nothing after it is decoded.
    Misplaced(u32),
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
    Rename {
        old: &'a [u8],
        new: &'a [u8],
    },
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
    pub(crate) fn code(&self) -> u32 {
        match self {
            Self::Refused { code, .. } | Self::Misplaced(code) => *code,
            Self::Access(_) => 3,
            Self::Close(_) => 4,
            Self::Commit => 5,
            Self::Create(_) => 6,
            Self::Getattr(_) => 9,
            Self::GetFh => 10,
            Self::Link(_) => 11,
            Self::Lock(_) => 12,
            Self::Lockt(_) => 13,
            Self::Locku(_) => 14,
            Self::Lookup(_) => 15,
            Self::LookupP => 16,
            Self::Verify(args) => args.code(),
            Self::Open(_) => 18,
            Self::OpenDowngrade(_) => 21,
            Self::PutFh(_) => 22,
            Self::PutPubFh => 23,
            Self::PutRootFh => 24,
            Self::Read(_) => 25,
            Self::Readdir(_) => 26,
            Self::ReadLink => 27,
            Self::Remove(_) => 28,
            Self::Rename { .. } => 29,
            Self::RestoreFh => 31,
            Self::SaveFh => 32,
            Self::Secinfo(secinfo) => secinfo.code(),
            Self::Setattr(_) => 34,
            Self::Write(_) => 38,
            Self::BackchannelCtl(_) => 40,
            Self::BindConn { .. } => 41,
            Self::ExchangeId(_) => 42,
            Self::CreateSession(_) => 43,
            Self::DestroySession(_) => 44,
            Self::FreeStateid(_) => 45,
            Self::Sequence(_) => 53,
            Self::TestStateid(_) => 55,
            Self::DestroyClientid(_) => 57,
            Self::ReclaimComplete(_) => 58,
        }
    }

    /// Where the operation may run. Every operation is named here: a new one
    /// does not compile until it is placed.
    pub(crate) fn runs_on(&self) -> RunsOn {
        match self {
            // RFC 8881 §18.34 to §18.37 and §18.50: these read or change the
            // state of the connection they came on.
            Self::BindConn { .. }
            | Self::ExchangeId(_)
            | Self::CreateSession(_)
            | Self::DestroySession(_)
            | Self::DestroyClientid(_) => RunsOn::Reader,
            // They read what the server or the kernel already holds: nothing
            // is written, flushed or granted.
            Self::Refused { .. }
            | Self::Misplaced(_)
            | Self::Sequence(_)
            | Self::Access(_)
            | Self::Getattr(_)
            | Self::GetFh
            | Self::Lookup(_)
            | Self::LookupP
            | Self::PutFh(_)
            | Self::PutPubFh
            | Self::PutRootFh
            | Self::ReadLink
            | Self::RestoreFh
            | Self::SaveFh
            | Self::Secinfo(_)
            | Self::Verify(_) => RunsOn::Either,
            // Data and metadata I/O, flushes, and the open and lock tables,
            // which are held across flushes.
            Self::BackchannelCtl(_)
            | Self::ReclaimComplete(_)
            | Self::Close(_)
            | Self::Commit
            | Self::Create(_)
            | Self::FreeStateid(_)
            | Self::Link(_)
            | Self::Lock(_)
            | Self::Lockt(_)
            | Self::Locku(_)
            | Self::Open(_)
            | Self::OpenDowngrade(_)
            | Self::Read(_)
            | Self::Readdir(_)
            | Self::Remove(_)
            | Self::Rename { .. }
            | Self::Setattr(_)
            | Self::TestStateid(_)
            | Self::Write(_) => RunsOn::Worker,
        }
    }

    /// Whether the operations after this one are left undecoded: its own
    /// answer is a refusal, which ends the COMPOUND here.
    pub(super) fn ends_decode(&self) -> bool {
        match self {
            Self::Refused { .. } | Self::Misplaced(_) => true,
            Self::Create(args) => args.refused(),
            Self::Setattr(args) => args.refused(),
            Self::Open(args) => args.refused(),
            Self::BackchannelCtl(offer) => offer.is_err(),
            Self::CreateSession(args) => args.refused(),
            _ => false,
        }
    }
}
