//! The operations of NFSv4.1 (RFC 8881 §17, §18) with their wire numbers, and
//! what the server decides from the operation alone. The matches are
//! exhaustive, so a new operation does not compile until it is placed in each.
#![deny(clippy::wildcard_enum_match_arm)]
use vstd::prelude::*;

verus! {

/// nfs_opnum4: the discriminant is the number on the wire, and each variant is
/// the operation RFC 8881 gives that name.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpCode {
    Access = 3,
    Close = 4,
    Commit = 5,
    Create = 6,
    Delegpurge = 7,
    Delegreturn = 8,
    Getattr = 9,
    Getfh = 10,
    Link = 11,
    Lock = 12,
    Lockt = 13,
    Locku = 14,
    Lookup = 15,
    Lookupp = 16,
    Nverify = 17,
    Open = 18,
    Openattr = 19,
    OpenConfirm = 20,
    OpenDowngrade = 21,
    Putfh = 22,
    Putpubfh = 23,
    Putrootfh = 24,
    Read = 25,
    Readdir = 26,
    Readlink = 27,
    Remove = 28,
    Rename = 29,
    Renew = 30,
    Restorefh = 31,
    Savefh = 32,
    Secinfo = 33,
    Setattr = 34,
    Setclientid = 35,
    SetclientidConfirm = 36,
    Verify = 37,
    Write = 38,
    ReleaseLockowner = 39,
    BackchannelCtl = 40,
    BindConnToSession = 41,
    ExchangeId = 42,
    CreateSession = 43,
    DestroySession = 44,
    FreeStateid = 45,
    GetDirDelegation = 46,
    Getdeviceinfo = 47,
    Getdevicelist = 48,
    Layoutcommit = 49,
    Layoutget = 50,
    Layoutreturn = 51,
    SecinfoNoName = 52,
    Sequence = 53,
    SetSsv = 54,
    TestStateid = 55,
    WantDelegation = 56,
    DestroyClientid = 57,
    ReclaimComplete = 58,
    /// What a reply carries for an operation number that names none.
    Illegal = 10044,
    /// GlideNFS's own operation, with a number no version of NFS uses: a
    /// WRITE with no offset, at the end of the file as it is when the server
    /// writes (`O_APPEND`). Only our client sends it.
    Append = 0x474e_0001,
}

} // verus!

/// Whether this server provides an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    /// The server runs it, or answers it from its arguments.
    Served,
    /// NFSv4.0 only: an NFSv4.1 server MUST NOT implement it (§17). It answers
    /// NFS4ERR_NOTSUPP wherever it appears.
    Prohibited,
    /// OPTIONAL, or required only for a feature this server never offers. It
    /// answers NFS4ERR_NOTSUPP after SEQUENCE.
    NotProvided,
    /// No operation: NFS4ERR_OP_ILLEGAL (§15.1.3.4).
    Illegal,
}

/// Which thread may run an operation; a COMPOUND takes the greatest of its
/// operations'.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RunsOn {
    /// It cannot block: the reader runs it.
    Either,
    /// It can block: a worker runs it if one is free.
    Worker,
    /// Only the connection's reader has what it needs.
    Reader,
}

/// What the export's storage must be able to do before an operation starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// Nothing: state release and exact replay stay available after storage
    /// loss.
    Open,
    /// Serve ordinary I/O.
    Io,
    /// Have finished recovery.
    Recovery,
}

/// The storage checks of one operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Storage {
    /// The capability the storage must have.
    pub gate: Gate,
    /// No durability barrier of this export has failed.
    pub writeback: bool,
}

impl OpCode {
    /// The operation a request's opcode word names, if any.
    pub fn from_wire(number: u32) -> Option<Self> {
        Some(match number {
            3 => Self::Access,
            4 => Self::Close,
            5 => Self::Commit,
            6 => Self::Create,
            7 => Self::Delegpurge,
            8 => Self::Delegreturn,
            9 => Self::Getattr,
            10 => Self::Getfh,
            11 => Self::Link,
            12 => Self::Lock,
            13 => Self::Lockt,
            14 => Self::Locku,
            15 => Self::Lookup,
            16 => Self::Lookupp,
            17 => Self::Nverify,
            18 => Self::Open,
            19 => Self::Openattr,
            20 => Self::OpenConfirm,
            21 => Self::OpenDowngrade,
            22 => Self::Putfh,
            23 => Self::Putpubfh,
            24 => Self::Putrootfh,
            25 => Self::Read,
            26 => Self::Readdir,
            27 => Self::Readlink,
            28 => Self::Remove,
            29 => Self::Rename,
            30 => Self::Renew,
            31 => Self::Restorefh,
            32 => Self::Savefh,
            33 => Self::Secinfo,
            34 => Self::Setattr,
            35 => Self::Setclientid,
            36 => Self::SetclientidConfirm,
            37 => Self::Verify,
            38 => Self::Write,
            39 => Self::ReleaseLockowner,
            40 => Self::BackchannelCtl,
            41 => Self::BindConnToSession,
            42 => Self::ExchangeId,
            43 => Self::CreateSession,
            44 => Self::DestroySession,
            45 => Self::FreeStateid,
            46 => Self::GetDirDelegation,
            47 => Self::Getdeviceinfo,
            48 => Self::Getdevicelist,
            49 => Self::Layoutcommit,
            50 => Self::Layoutget,
            51 => Self::Layoutreturn,
            52 => Self::SecinfoNoName,
            53 => Self::Sequence,
            54 => Self::SetSsv,
            55 => Self::TestStateid,
            56 => Self::WantDelegation,
            57 => Self::DestroyClientid,
            58 => Self::ReclaimComplete,
            10044 => Self::Illegal,
            0x474e_0001 => Self::Append,
            _ => return None,
        })
    }

    /// The number this operation has in a request and its reply.
    pub fn wire(self) -> u32 {
        self as u32
    }

    /// Whether the server provides it.
    pub fn support(self) -> Support {
        match self {
            // NFSv4.0 open confirmation, lease renewal, client identity and
            // lock-owner release: sessions and EXCHANGE_ID replace them.
            Self::OpenConfirm
            | Self::Renew
            | Self::Setclientid
            | Self::SetclientidConfirm
            | Self::ReleaseLockowner => Support::Prohibited,
            // No delegations are granted (so none are purged, returned or
            // wanted), there are no named attributes, and this is no pNFS
            // server.
            Self::Delegpurge
            | Self::Delegreturn
            | Self::Openattr
            | Self::GetDirDelegation
            | Self::Getdeviceinfo
            | Self::Getdevicelist
            | Self::Layoutcommit
            | Self::Layoutget
            | Self::Layoutreturn
            | Self::WantDelegation => Support::NotProvided,
            Self::Illegal => Support::Illegal,
            Self::Access
            | Self::Close
            | Self::Commit
            | Self::Create
            | Self::Getattr
            | Self::Getfh
            | Self::Link
            | Self::Lock
            | Self::Lockt
            | Self::Locku
            | Self::Lookup
            | Self::Lookupp
            | Self::Nverify
            | Self::Open
            | Self::OpenDowngrade
            | Self::Putfh
            | Self::Putpubfh
            | Self::Putrootfh
            | Self::Read
            | Self::Readdir
            | Self::Readlink
            | Self::Remove
            | Self::Rename
            | Self::Restorefh
            | Self::Savefh
            | Self::Secinfo
            | Self::Setattr
            | Self::Verify
            | Self::Write
            | Self::Append
            | Self::BackchannelCtl
            | Self::BindConnToSession
            | Self::ExchangeId
            | Self::CreateSession
            | Self::DestroySession
            | Self::FreeStateid
            | Self::SecinfoNoName
            | Self::Sequence
            | Self::SetSsv
            | Self::TestStateid
            | Self::DestroyClientid
            | Self::ReclaimComplete => Support::Served,
        }
    }

    /// Where the operation may run when the server serves it.
    pub fn runs_on(self) -> RunsOn {
        match self {
            // RFC 8881 §18.34 to §18.37 and §18.50: these read or change the
            // state of the connection they came on.
            Self::BindConnToSession
            | Self::ExchangeId
            | Self::CreateSession
            | Self::DestroySession
            | Self::DestroyClientid => RunsOn::Reader,
            // They read what the server or the kernel already holds: nothing
            // is written, flushed or granted. An operation that is not served
            // is only refused.
            Self::Sequence
            | Self::Access
            | Self::Getattr
            | Self::Getfh
            | Self::Lookup
            | Self::Lookupp
            | Self::Putfh
            | Self::Putpubfh
            | Self::Putrootfh
            | Self::Readlink
            | Self::Restorefh
            | Self::Savefh
            | Self::Secinfo
            | Self::SecinfoNoName
            | Self::Verify
            | Self::Nverify
            | Self::Delegpurge
            | Self::Delegreturn
            | Self::Openattr
            | Self::OpenConfirm
            | Self::Renew
            | Self::Setclientid
            | Self::SetclientidConfirm
            | Self::ReleaseLockowner
            | Self::GetDirDelegation
            | Self::Getdeviceinfo
            | Self::Getdevicelist
            | Self::Layoutcommit
            | Self::Layoutget
            | Self::Layoutreturn
            | Self::SetSsv
            | Self::WantDelegation
            | Self::Illegal => RunsOn::Either,
            // Data and metadata I/O, flushes, and the open and lock tables,
            // which are held across flushes.
            Self::BackchannelCtl
            | Self::ReclaimComplete
            | Self::Close
            | Self::Commit
            | Self::Create
            | Self::FreeStateid
            | Self::Link
            | Self::Lock
            | Self::Lockt
            | Self::Locku
            | Self::Open
            | Self::OpenDowngrade
            | Self::Read
            | Self::Readdir
            | Self::Remove
            | Self::Rename
            | Self::Setattr
            | Self::TestStateid
            | Self::Write
            | Self::Append => RunsOn::Worker,
        }
    }

    /// The storage checks before it runs.
    pub fn storage(self) -> Storage {
        let (gate, writeback) = match self {
            Self::Link
            | Self::Read
            | Self::Remove
            | Self::Rename
            | Self::Setattr
            | Self::Write
            | Self::Append => (Gate::Io, true),
            Self::Lockt => (Gate::Io, false),
            Self::Create => (Gate::Recovery, true),
            Self::Commit => (Gate::Open, true),
            Self::Access
            | Self::Close
            | Self::Delegpurge
            | Self::Delegreturn
            | Self::Getattr
            | Self::Getfh
            | Self::Lock
            | Self::Locku
            | Self::Lookup
            | Self::Lookupp
            | Self::Nverify
            | Self::Open
            | Self::Openattr
            | Self::OpenConfirm
            | Self::OpenDowngrade
            | Self::Putfh
            | Self::Putpubfh
            | Self::Putrootfh
            | Self::Readdir
            | Self::Readlink
            | Self::Renew
            | Self::Restorefh
            | Self::Savefh
            | Self::Secinfo
            | Self::Setclientid
            | Self::SetclientidConfirm
            | Self::Verify
            | Self::ReleaseLockowner
            | Self::BackchannelCtl
            | Self::BindConnToSession
            | Self::ExchangeId
            | Self::CreateSession
            | Self::DestroySession
            | Self::FreeStateid
            | Self::GetDirDelegation
            | Self::Getdeviceinfo
            | Self::Getdevicelist
            | Self::Layoutcommit
            | Self::Layoutget
            | Self::Layoutreturn
            | Self::SecinfoNoName
            | Self::Sequence
            | Self::SetSsv
            | Self::TestStateid
            | Self::WantDelegation
            | Self::DestroyClientid
            | Self::ReclaimComplete
            | Self::Illegal => (Gate::Open, false),
        };
        Storage { gate, writeback }
    }

    /// LOCK, LOCKT and OPEN grant or test a lock or share, so lapsed leases
    /// are expired again right before them.
    pub fn grants_state(self) -> bool {
        matches!(self, Self::Lock | Self::Lockt | Self::Open)
    }

    /// The put-filehandle operations of RFC 8881 §2.6.3.1.1.
    pub fn puts_filehandle(self) -> bool {
        matches!(
            self,
            Self::Putfh | Self::Putpubfh | Self::Putrootfh | Self::Restorefh
        )
    }

    /// SECINFO or SECINFO_NO_NAME.
    pub fn is_secinfo(self) -> bool {
        matches!(self, Self::Secinfo | Self::SecinfoNoName)
    }
}
