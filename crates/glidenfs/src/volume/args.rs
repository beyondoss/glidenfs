//! The arguments of the operations that act on the current filehandle,
//! decoded once per COMPOUND (RFC 8881 §16.2.3: a request that is not
//! well-formed XDR has no effect).
//!
//! Decoding only reads. Whether an argument is acceptable (a name, a range, a
//! share mode) is decided when the operation runs, after the checks the RFC
//! orders before it, so these types hold what the wire said. A reader whose
//! refusal is the operation's own answer (attributes, an open's createhow)
//! keeps its refusal as a `Result` for the operation to report at that point.
use super::{attributes::Attributes, attrs::Bitmap, creation::Creation, stateid::StateId};
use crate::xdr::{BAD_XDR, Input, Result, refusable};
use glidenfs_kernels::opcode::OpCode;

/// Largest linktext this server decodes for CREATE of a symlink.
const LINK_LIMIT: usize = 4096;

/// NFS4_OPAQUE_LIMIT as this server applies it to lock and open owners
/// (RFC 8881 §18.10.1).
const OWNER_LIMIT: usize = 1024;

/// A READ or WRITE range and the stateid that authorizes it (§§18.22.1, 18.32.1).
pub(crate) struct ReadArgs {
    pub(super) stateid: StateId,
    pub(super) offset: u64,
    pub(super) count: u32,
}

impl ReadArgs {
    pub(crate) fn count(&self) -> u32 {
        self.count
    }

    pub(crate) fn decode(x: &mut Input<'_>) -> Result<Self> {
        Ok(Self {
            stateid: StateId::decode(x)?,
            offset: x.quad()?,
            count: x.word()?,
        })
    }
}

/// Where a write's bytes go.
#[derive(Clone, Copy)]
pub(crate) enum WriteAt {
    /// WRITE: at the offset it names.
    Offset(u64),
    /// APPEND: at the end of the file as it is when they are written.
    End,
}

/// WRITE4args (§18.32.1), or APPEND's, which names no offset.
pub(crate) struct WriteArgs<'a> {
    pub(super) stateid: StateId,
    pub(super) at: WriteAt,
    pub(super) stable: u32,
    pub(super) data: &'a [u8],
}

impl<'a> WriteArgs<'a> {
    pub(crate) fn decode(x: &mut Input<'a>) -> Result<Self> {
        let stateid = StateId::decode(x)?;
        let at = WriteAt::Offset(x.quad()?);
        Self::rest(stateid, at, x)
    }

    pub(crate) fn decode_append(x: &mut Input<'a>) -> Result<Self> {
        let stateid = StateId::decode(x)?;
        Self::rest(stateid, WriteAt::End, x)
    }

    fn rest(stateid: StateId, at: WriteAt, x: &mut Input<'a>) -> Result<Self> {
        let stable = x.word()?;
        // stable_how4 is an XDR enum (RFC 8881 §§15.1.1.1, 18.32.1).
        if stable > 2 {
            return Err(BAD_XDR);
        }
        Ok(Self {
            stateid,
            at,
            stable,
            data: x.opaque(usize::MAX)?,
        })
    }
}

/// READDIR4args (RFC 8881 §18.23.1). dircount is a hint this server ignores.
pub(crate) struct ReaddirArgs<'a> {
    pub(super) cookie: u64,
    pub(super) verifier: u64,
    pub(super) max: u32,
    pub(super) attrs: Bitmap<'a>,
}

impl<'a> ReaddirArgs<'a> {
    pub(crate) fn decode(x: &mut Input<'a>) -> Result<Self> {
        let cookie = x.quad()?;
        let verifier = x.quad()?;
        let _dircount = x.word()?;
        Ok(Self {
            cookie,
            verifier,
            max: x.word()?,
            attrs: Bitmap::read(x)?,
        })
    }
}

/// OPEN_DOWNGRADE4args (RFC 8881 §18.18.1).
pub(crate) struct DowngradeArgs {
    pub(super) stateid: StateId,
    pub(super) access: u32,
    pub(super) deny: u32,
}

impl DowngradeArgs {
    pub(crate) fn decode(x: &mut Input<'_>) -> Result<Self> {
        let stateid = StateId::decode(x)?;
        x.word()?; // open_seqid
        Ok(Self {
            stateid,
            access: x.word()?,
            deny: x.word()?,
        })
    }
}

/// VERIFY4args and NVERIFY4args (RFC 8881 §§18.31.1, 18.15.1). `op` says which.
pub(crate) struct VerifyArgs<'a> {
    pub(super) op: OpCode,
    pub(super) mask: Bitmap<'a>,
    pub(super) expected: &'a [u8],
}

impl<'a> VerifyArgs<'a> {
    /// The opcode: NVERIFY or VERIFY.
    pub(crate) fn code(&self) -> OpCode {
        self.op
    }
    pub(crate) fn decode(op: OpCode, x: &mut Input<'a>) -> Result<Self> {
        Ok(Self {
            op,
            mask: Bitmap::read(x)?,
            expected: x.opaque(usize::MAX)?,
        })
    }
}

/// CREATE4args (RFC 8881 §18.4.1). The type, name and attributes are checked
/// in that order when the operation runs.
pub(crate) struct CreateArgs<'a> {
    pub(super) kind: u32,
    pub(super) link: &'a [u8],
    pub(super) name: &'a [u8],
    pub(super) attrs: Result<Attributes>,
}

impl<'a> CreateArgs<'a> {
    pub(crate) fn decode(x: &mut Input<'a>) -> Result<Self> {
        let kind = x.word()?;
        let link = match kind {
            // NF4LNK: linktext
            5 => x.opaque(LINK_LIMIT)?,
            // NF4BLK, NF4CHR: specdata
            3 | 4 => {
                x.take(8)?;
                &[]
            }
            _ => &[],
        };
        Ok(Self {
            kind,
            link,
            name: x.opaque(usize::MAX)?,
            attrs: refusable(Attributes::for_create(x))?,
        })
    }
    pub(crate) fn refused(&self) -> bool {
        self.attrs.is_err()
    }
}

/// SETATTR4args (RFC 8881 §18.30.1).
pub(crate) struct SetattrArgs {
    pub(super) stateid: StateId,
    pub(super) attrs: Result<Attributes>,
}

impl SetattrArgs {
    pub(crate) fn decode(x: &mut Input<'_>) -> Result<Self> {
        Ok(Self {
            stateid: StateId::decode(x)?,
            attrs: refusable(Attributes::for_setattr(x))?,
        })
    }
    pub(crate) fn refused(&self) -> bool {
        self.attrs.is_err()
    }
}

/// open_claim4 (RFC 8881 §18.16.1), each with what it carries.
#[derive(Clone, Copy)]
pub(super) enum Claim<'a> {
    /// CLAIM_NULL: the name to open under the current directory.
    Null(&'a [u8]),
    /// CLAIM_PREVIOUS: the delegation type being reclaimed.
    Previous(u32),
    /// CLAIM_DELEGATE_CUR: the name. The delegation stateid designates
    /// nothing, as no delegation is ever granted.
    DelegateCur(&'a [u8]),
    /// CLAIM_DELEGATE_PREV.
    DelegatePrev(&'a [u8]),
    /// CLAIM_FH.
    Fh,
    /// CLAIM_DELEG_CUR_FH.
    DelegCurFh,
    /// CLAIM_DELEG_PREV_FH.
    DelegPrevFh,
}

impl<'a> Claim<'a> {
    fn decode(x: &mut Input<'a>) -> Result<Self> {
        // open_claim_type4 is an XDR enum 0..=6 (RFC 8881 §18.16.1); a
        // discriminant outside it is a decode error, before any state gate.
        Ok(match x.word()? {
            0 => Self::Null(x.opaque(usize::MAX)?),
            1 => {
                // open_delegation_type4 is an XDR enum (RFC 4506 §4.3).
                let delegation = x.word()?;
                if delegation > 3 {
                    return Err(BAD_XDR);
                }
                Self::Previous(delegation)
            }
            2 => {
                StateId::decode(x)?;
                Self::DelegateCur(x.opaque(usize::MAX)?)
            }
            3 => Self::DelegatePrev(x.opaque(usize::MAX)?),
            4 => Self::Fh,
            5 => {
                StateId::decode(x)?;
                Self::DelegCurFh
            }
            6 => Self::DelegPrevFh,
            _ => return Err(BAD_XDR),
        })
    }
}

/// SECINFO and SECINFO_NO_NAME (RFC 8881 §§18.29.1, 18.45.1).
#[derive(Clone, Copy)]
pub(crate) enum Secinfo<'a> {
    Name(&'a [u8]),
    CurrentFh,
    Parent,
}

impl<'a> Secinfo<'a> {
    /// The opcode: SECINFO for a name, else SECINFO_NO_NAME.
    pub(crate) fn code(&self) -> OpCode {
        if matches!(self, Self::Name(_)) {
            OpCode::Secinfo
        } else {
            OpCode::SecinfoNoName
        }
    }
    /// SECINFO: a name.
    pub(crate) fn named(x: &mut Input<'a>) -> Result<Self> {
        Ok(Self::Name(x.opaque(usize::MAX)?))
    }
    /// SECINFO_NO_NAME: secinfo_style4 is an XDR enum (§18.45.1).
    pub(crate) fn nameless(x: &mut Input<'a>) -> Result<Self> {
        match x.word()? {
            0 => Ok(Self::CurrentFh),
            1 => Ok(Self::Parent),
            _ => Err(BAD_XDR),
        }
    }
}

/// OPEN4args (RFC 8881 §18.16.1). `claim` is absent when createhow was
/// refused: nothing after a refusal is decoded.
pub(crate) struct OpenRequest<'a> {
    pub(super) requested: u32,
    pub(super) deny: u32,
    pub(super) owner: &'a [u8],
    pub(super) create: Result<(Creation, Attributes)>,
    pub(super) claim: Option<Claim<'a>>,
}

impl<'a> OpenRequest<'a> {
    pub(crate) fn decode(x: &mut Input<'a>) -> Result<Self> {
        x.word()?; // seqid
        let requested = x.word()?;
        let deny = x.word()?;
        x.quad()?; // clientid
        let owner = x.opaque(OWNER_LIMIT)?;
        let create = refusable(Creation::decode(x))?;
        let claim = if create.is_ok() {
            Some(Claim::decode(x)?)
        } else {
            None
        };
        Ok(Self {
            requested,
            deny,
            owner,
            create,
            claim,
        })
    }
    pub(crate) fn refused(&self) -> bool {
        self.create.is_err()
    }
    /// Whether the claim names a component of the current directory.
    pub(crate) fn by_name(&self) -> bool {
        matches!(
            self.claim,
            Some(Claim::Null(_) | Claim::DelegateCur(_) | Claim::DelegatePrev(_))
        )
    }
}

/// Who a LOCK or LOCKT names (RFC 8881 §§18.10.1, 18.11.1).
pub(super) enum LockOwner<'a> {
    /// LOCKT: the lock owner by name.
    Named(&'a [u8]),
    /// LOCK by a new lock owner, through its open stateid.
    New { open: StateId, name: &'a [u8] },
    /// LOCK by an existing lock owner, through its lock stateid.
    Existing(StateId),
}

/// LOCK4args and LOCK4args-shaped LOCKT4args. `reclaim` is LOCK's only.
pub(crate) struct LockArgs<'a> {
    pub(super) kind: u32,
    pub(super) reclaim: bool,
    pub(super) offset: u64,
    pub(super) length: u64,
    pub(super) owner: LockOwner<'a>,
}

/// nfs_lock_type4 is an XDR enum: a value outside 1..=4 does not decode.
fn lock_type(x: &mut Input<'_>) -> Result<u32> {
    let kind = x.word()?;
    if (1..=4).contains(&kind) {
        Ok(kind)
    } else {
        Err(BAD_XDR)
    }
}

impl<'a> LockArgs<'a> {
    /// LOCK or LOCKT, as `op` says.
    pub(crate) fn decode(op: OpCode, x: &mut Input<'a>) -> Result<Self> {
        let kind = lock_type(x)?;
        let reclaim = op == OpCode::Lock && x.boolean()?;
        let offset = x.quad()?;
        let length = x.quad()?;
        let owner = if op == OpCode::Lockt {
            x.quad()?; // clientid
            LockOwner::Named(x.opaque(OWNER_LIMIT)?)
        } else if x.boolean()? {
            x.word()?; // open_seqid
            let open = StateId::decode(x)?;
            x.word()?; // lock_seqid
            x.quad()?; // clientid
            LockOwner::New {
                open,
                name: x.opaque(OWNER_LIMIT)?,
            }
        } else {
            let id = StateId::decode(x)?;
            x.word()?; // lock_seqid
            LockOwner::Existing(id)
        };
        Ok(Self {
            kind,
            reclaim,
            offset,
            length,
            owner,
        })
    }
}

/// LOCKU4args (RFC 8881 §18.12.1).
pub(crate) struct UnlockArgs {
    pub(super) stateid: StateId,
    pub(super) offset: u64,
    pub(super) length: u64,
}

impl UnlockArgs {
    pub(crate) fn decode(x: &mut Input<'_>) -> Result<Self> {
        lock_type(x)?; // It plays no part in which bytes are released.
        x.word()?; // seqid
        Ok(Self {
            stateid: StateId::decode(x)?,
            offset: x.quad()?,
            length: x.quad()?,
        })
    }
}
