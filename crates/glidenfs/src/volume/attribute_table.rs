//! The one table of fattr4 attributes (RFC 8881 §5): each attribute's number,
//! the direction §5 gives it, and what this server does with it.
//! `supported_attrs`, `suppattr_exclcreat`, the GETATTR encoders, the VERIFY
//! comparison and the decoders of createattrs and SETATTR all derive from it.

/// How a value lies in attrlist4, which is what comparing two needs.
#[derive(Clone, Copy)]
pub(super) enum Wire {
    Bitmap,
    Bool,
    Word,
    Quad,
    Fsid,
    Handle,
    Mode,
    Text,
    Time,
}

/// The encoder of a readable attribute.
#[derive(Clone, Copy)]
pub(super) enum Get {
    Supported,
    Type,
    FhExpireType,
    Change,
    Size,
    True,
    False,
    Fsid,
    LeaseTime,
    NoError,
    Filehandle,
    Fileid,
    Space(Space),
    MaxFileSize,
    MaxLink,
    MaxName,
    MaxTransfer,
    Mode,
    NumLinks,
    Owner,
    OwnerGroup,
    RawDevice,
    SpaceUsed,
    TimeAccess,
    TimeDelta,
    TimeMetadata,
    TimeModify,
    MountedOnFileid,
    ExclusiveCreate,
    Charset,
}

/// The file system's space and file counts.
#[derive(Clone, Copy)]
pub(super) enum Space {
    FilesAvailable,
    FilesFree,
    FilesTotal,
    Available,
    Free,
    Total,
}

/// The decoder of a settable attribute.
#[derive(Clone, Copy)]
pub(super) enum Set {
    Size,
    Mode,
    Owner,
    OwnerGroup,
    TimeAccess,
    TimeModify,
    /// Validated, then refused: it is not advertised.
    ModeSetMasked,
}

/// Where a settable attribute may be named.
#[derive(Clone, Copy)]
pub(super) enum At {
    /// SETATTR, createattrs and an exclusive create's (§18.16.3).
    ExclusiveCreate,
    /// SETATTR and createattrs.
    Create,
    /// SETATTR only (§5.8.2.46).
    SetattrOnly,
}

/// The direction RFC 8881 §5 gives an attribute, with this server's encoder
/// and decoder; `None` for a direction it does not serve.
#[derive(Clone, Copy)]
pub(super) enum Access {
    Read(Option<(Get, Wire)>),
    Write(Option<(Set, At)>),
    ReadWrite(Option<(Get, Wire)>, Option<(Set, At)>),
}

macro_rules! attributes {
    ($($name:ident = $number:literal: $access:expr),* $(,)?) => {
        /// Every attribute RFC 8881 §5 numbers.
        #[derive(Clone, Copy)]
        pub(super) enum Attribute {
            $($name = $number),*
        }

        impl Attribute {
            const ALL: &[Self] = &[$(Self::$name),*];

            pub(super) const fn from_number(number: u32) -> Option<Self> {
                match number {
                    $($number => Some(Self::$name),)*
                    _ => None,
                }
            }

            const fn access(self) -> Access {
                match self {
                    $(Self::$name => $access),*
                }
            }
        }
    };
}

use Access::{Read, ReadWrite, Write};

const fn get(encoder: Get, wire: Wire) -> Option<(Get, Wire)> {
    Some((encoder, wire))
}

const fn set(decoder: Set, at: At) -> Option<(Set, At)> {
    Some((decoder, at))
}

attributes! {
    SupportedAttrs = 0: Read(get(Get::Supported, Wire::Bitmap)),
    Type = 1: Read(get(Get::Type, Wire::Word)),
    FhExpireType = 2: Read(get(Get::FhExpireType, Wire::Word)),
    Change = 3: Read(get(Get::Change, Wire::Quad)),
    Size = 4: ReadWrite(get(Get::Size, Wire::Quad), set(Set::Size, At::ExclusiveCreate)),
    LinkSupport = 5: Read(get(Get::True, Wire::Bool)),
    SymlinkSupport = 6: Read(get(Get::True, Wire::Bool)),
    NamedAttr = 7: Read(get(Get::False, Wire::Bool)),
    Fsid = 8: Read(get(Get::Fsid, Wire::Fsid)),
    UniqueHandles = 9: Read(get(Get::True, Wire::Bool)),
    LeaseTime = 10: Read(get(Get::LeaseTime, Wire::Word)),
    RdattrError = 11: Read(get(Get::NoError, Wire::Word)),
    Acl = 12: ReadWrite(None, None),
    AclSupport = 13: Read(None),
    Archive = 14: ReadWrite(None, None),
    CanSetTime = 15: Read(get(Get::True, Wire::Bool)),
    CaseInsensitive = 16: Read(None),
    CasePreserving = 17: Read(None),
    ChownRestricted = 18: Read(None),
    Filehandle = 19: Read(get(Get::Filehandle, Wire::Handle)),
    Fileid = 20: Read(get(Get::Fileid, Wire::Quad)),
    FilesAvail = 21: Read(get(Get::Space(Space::FilesAvailable), Wire::Quad)),
    FilesFree = 22: Read(get(Get::Space(Space::FilesFree), Wire::Quad)),
    FilesTotal = 23: Read(get(Get::Space(Space::FilesTotal), Wire::Quad)),
    FsLocations = 24: Read(None),
    Hidden = 25: ReadWrite(None, None),
    Homogeneous = 26: Read(get(Get::True, Wire::Bool)),
    MaxFileSize = 27: Read(get(Get::MaxFileSize, Wire::Quad)),
    MaxLink = 28: Read(get(Get::MaxLink, Wire::Word)),
    MaxName = 29: Read(get(Get::MaxName, Wire::Word)),
    MaxRead = 30: Read(get(Get::MaxTransfer, Wire::Quad)),
    MaxWrite = 31: Read(get(Get::MaxTransfer, Wire::Quad)),
    MimeType = 32: ReadWrite(None, None),
    Mode = 33: ReadWrite(get(Get::Mode, Wire::Mode), set(Set::Mode, At::ExclusiveCreate)),
    NoTrunc = 34: Read(get(Get::True, Wire::Bool)),
    NumLinks = 35: Read(get(Get::NumLinks, Wire::Word)),
    // Step 10 of the file-owner design: these two decoders already run; what
    // makes them settable is the ownership check, not this table.
    Owner = 36: ReadWrite(get(Get::Owner, Wire::Text), set(Set::Owner, At::ExclusiveCreate)),
    OwnerGroup = 37: ReadWrite(
        get(Get::OwnerGroup, Wire::Text),
        set(Set::OwnerGroup, At::ExclusiveCreate)
    ),
    QuotaAvailHard = 38: Read(None),
    QuotaAvailSoft = 39: Read(None),
    QuotaUsed = 40: Read(None),
    RawDev = 41: Read(get(Get::RawDevice, Wire::Quad)),
    SpaceAvail = 42: Read(get(Get::Space(Space::Available), Wire::Quad)),
    SpaceFree = 43: Read(get(Get::Space(Space::Free), Wire::Quad)),
    SpaceTotal = 44: Read(get(Get::Space(Space::Total), Wire::Quad)),
    SpaceUsed = 45: Read(get(Get::SpaceUsed, Wire::Quad)),
    System = 46: ReadWrite(None, None),
    TimeAccess = 47: Read(get(Get::TimeAccess, Wire::Time)),
    TimeAccessSet = 48: Write(set(Set::TimeAccess, At::Create)),
    TimeBackup = 49: ReadWrite(None, None),
    TimeCreate = 50: ReadWrite(None, None),
    TimeDelta = 51: Read(get(Get::TimeDelta, Wire::Time)),
    TimeMetadata = 52: Read(get(Get::TimeMetadata, Wire::Time)),
    TimeModify = 53: Read(get(Get::TimeModify, Wire::Time)),
    TimeModifySet = 54: Write(set(Set::TimeModify, At::Create)),
    MountedOnFileid = 55: Read(get(Get::MountedOnFileid, Wire::Quad)),
    DirNotifDelay = 56: Read(None),
    DirentNotifDelay = 57: Read(None),
    Dacl = 58: ReadWrite(None, None),
    Sacl = 59: ReadWrite(None, None),
    ChangePolicy = 60: Read(None),
    FsStatus = 61: Read(None),
    FsLayoutTypes = 62: Read(None),
    LayoutHint = 63: Write(None),
    LayoutTypes = 64: Read(None),
    LayoutBlksize = 65: Read(None),
    LayoutAlignment = 66: Read(None),
    FsLocationsInfo = 67: Read(None),
    MdsThreshold = 68: Read(None),
    RetentionGet = 69: Read(None),
    RetentionSet = 70: Write(None),
    RetentevtGet = 71: Read(None),
    RetentevtSet = 72: Write(None),
    RetentionHold = 73: ReadWrite(None, None),
    ModeSetMasked = 74: Write(set(Set::ModeSetMasked, At::SetattrOnly)),
    SuppattrExclcreat = 75: Read(get(Get::ExclusiveCreate, Wire::Bitmap)),
    FsCharsetCap = 76: Read(get(Get::Charset, Wire::Word)),
}

/// The attributes for which `test` holds, as a bitmap.
macro_rules! bits_where {
    ($attr:ident => $test:expr) => {{
        let mut bits = 0;
        let mut rest = Attribute::ALL;
        while let [$attr, tail @ ..] = rest {
            if $test {
                bits |= $attr.bit();
            }
            rest = tail;
        }
        bits
    }};
}

impl Attribute {
    pub(super) const fn bit(self) -> u128 {
        1 << self as u32
    }

    pub(super) const fn get(self) -> Option<(Get, Wire)> {
        match self.access() {
            Read(get) | ReadWrite(get, _) => get,
            Write(_) => None,
        }
    }

    pub(super) const fn set(self) -> Option<(Set, At)> {
        match self.access() {
            Write(set) | ReadWrite(_, set) => set,
            Read(_) => None,
        }
    }

    /// RFC 8881 §5.5: GETATTR never returns it and SETATTR never takes it.
    pub(super) const fn get_only(self) -> bool {
        matches!(self.access(), Read(_))
    }
}

/// RFC 8881 §§5.5-5.7. These are set-only even on an export that does not
/// implement them.
pub(super) const SET_ONLY: u128 = bits_where!(a => matches!(a.access(), Write(_)));

/// Settable through SETATTR and never in createattrs.
pub(super) const SETATTR_ONLY: u128 =
    bits_where!(a => matches!(a.set(), Some((_, At::SetattrOnly))));

/// supported_attrs (§5.8.1.1). The one SETATTR-only attribute, mode_set_masked,
/// is decoded to validate it and is not advertised.
pub(super) const SUPPORTED: u128 = bits_where!(a => a.get().is_some()
    || matches!(a.set(), Some((_, At::ExclusiveCreate | At::Create))));

/// suppattr_exclcreat (§5.8.1.14).
pub(super) const EXCLUSIVE_ATTRS: u128 =
    bits_where!(a => matches!(a.set(), Some((_, At::ExclusiveCreate))));
