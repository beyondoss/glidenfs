//! The operations [`Files`](super::Files) runs, as decoded.
use super::{
    Bitmap, StateId,
    args::{
        CreateArgs, DowngradeArgs, LockArgs, OpenRequest, ReadArgs, ReaddirArgs, Secinfo,
        SetattrArgs, UnlockArgs, VerifyArgs, WriteArgs, WriteAt,
    },
};
use glidenfs_kernels::opcode::OpCode;

/// An operation on the current filehandle and its client's opens and locks,
/// which [`Files::execute`](super::Files::execute) runs.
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
            Self::Write(args) => match args.at {
                WriteAt::Offset(_) => OpCode::Write,
                WriteAt::End => OpCode::Append,
            },
        }
    }
}
