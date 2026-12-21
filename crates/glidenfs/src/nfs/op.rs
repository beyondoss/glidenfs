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

    /// Whether the operation reads or changes the state of the connection it
    /// came on (RFC 8881 §18.34 to §18.37 and §18.50), so only that
    /// connection's reader may run it.
    pub(crate) fn needs_connection(&self) -> bool {
        matches!(
            self,
            Self::BindConn { .. }
                | Self::ExchangeId(_)
                | Self::CreateSession(_)
                | Self::DestroySession(_)
                | Self::DestroyClientid(_)
        )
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
