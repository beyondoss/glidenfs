//! RFC 8881 §16.2.3 second pass: decode the COMPOUND, once, before executing
//! any of it, up to the first operation whose arguments are not well-formed
//! XDR. That operation is never interpreted: its slot answers NFS4ERR_BADXDR
//! (§15.1.1.1 is an operation status, and "the request ends before all the
//! arguments have been seen" is one of its causes), so the operations before
//! it, all fully decoded, run and the COMPOUND ends there. That includes the
//! first operation (one result) and the last when bytes remain after it:
//! §15.1.1.1 "The arguments for this operation do not match those specified
//! in the XDR definition", and the argarray length fixes the operations, so
//! the leftover bytes are that operation's, which answers BADXDR unexecuted
//! (RC13). Only a malformed header or an unreadable first opcode word has no
//! operation to name: the request fails as BADXDR with no results.
//!
//! Each operation is read exactly once into an [`Op`] that borrows the
//! request, and execution never reads the request again. Only BADXDR from a
//! reader counts as malformed. Any other error is a refusal the operation
//! reports itself when it runs, and it ends the COMPOUND at that operation, so
//! nothing after it is decoded.
use super::{FileOp, Op};
use crate::{
    ids::ClientId,
    session::{CreateSessionArgs, ExchangeArgs, MAX_OPS, Offer, Sequence, SessionId},
    status::{NOT_ONLY_OP, NOTSUPP, OP_ILLEGAL, RETRY_UNCACHED_REP, SEQUENCE_POS},
    volume::{
        Bitmap, StateId,
        args::{
            CreateArgs, DowngradeArgs, LockArgs, OpenRequest, ReadArgs, ReaddirArgs, Secinfo,
            SetattrArgs, UnlockArgs, VerifyArgs, WriteArgs,
        },
    },
    xdr::{BAD_XDR, Input, Malformed, Result, Status, refusable},
};
use glidenfs_kernels::opcode::{OpCode, Support};

/// NFS4_FHSIZE (RFC 8881 §2.2.5).
const FH_SIZE: usize = 128;
/// stateid4: seqid and 12 opaque bytes (RFC 8881 §8.2.2).
const STATEID: usize = 16;
/// One slot per operation of a COMPOUND.
pub(super) type Slot<'a> = Option<Op<'a>>;

/// The decoded operations of one COMPOUND, in slots the caller keeps on its
/// stack (a COMPOUND has at most [`MAX_OPS`]), so decoding allocates nothing
/// per operation and never moves an operation once it is written.
pub(super) struct Ops<'s, 'a> {
    slots: &'s mut [Slot<'a>],
}

impl<'s, 'a> Ops<'s, 'a> {
    pub(super) fn new(slots: &'s mut [Slot<'a>]) -> Self {
        Self { slots }
    }

    pub(super) fn get(&self, index: u32) -> Option<&Op<'a>> {
        self.slots.get(index as usize)?.as_ref()
    }

    /// The opcode at `index`, if the COMPOUND has one there.
    pub(super) fn code(&self, index: u32) -> Option<OpCode> {
        self.get(index).map(Op::code)
    }
}

/// How many slots a COMPOUND of `count` operations needs: the smallest tier
/// that holds it, or one where only the first operation is decoded.
pub(super) fn tier(count: u32) -> usize {
    match count {
        0..=4 => 4,
        5..=8 => 8,
        9..=MAX_OPS => MAX_OPS as usize,
        _ => 1,
    }
}

/// Decode `count` operations from `x` into `ops`. More than [`MAX_OPS`] never
/// run, so the session's TOO_MANY_OPS answers first and only the first
/// operation, which carries the session, is decoded.
pub(super) fn request<'a>(ops: &mut Ops<'_, 'a>, x: &mut Input<'a>, count: u32) -> Result<()> {
    let wide = count > MAX_OPS;
    for (index, slot) in (0..count).zip(ops.slots.iter_mut()) {
        let code = match x.word() {
            Ok(number) => OpCode::from_wire(number).unwrap_or(OpCode::Illegal),
            // The request ends before the operation's opcode: no operation to
            // name, so the reply names the illegal one.
            Err(Malformed) if index > 0 && !wide => {
                *slot = Some(Op::Refused {
                    code: OpCode::Illegal,
                    status: BAD_XDR,
                });
                return Ok(());
            }
            // The first operation of an oversized request answers itself.
            Err(e) if wide => {
                *slot = Some(Op::Refused {
                    code: OpCode::Illegal,
                    status: e.into(),
                });
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        let read = if index == 0 {
            first(code, count, x, slot)
        } else {
            rest(code, x, slot)
        };
        match read {
            Err(e) if wide => {
                *slot = Some(Op::Refused { code, status: e });
            }
            // Op `index` is malformed; its arguments are never interpreted.
            Err(BAD_XDR) => {
                *slot = Some(Op::Refused {
                    code,
                    status: BAD_XDR,
                });
                return Ok(());
            }
            read => read?,
        }
        if wide || slot.as_ref().is_some_and(Op::ends_decode) {
            return Ok(());
        }
    }
    // RFC 8881 §15.1.1.1: bytes left after the last operation mean its
    // arguments do not match the XDR definition (RC13). It answers BADXDR and
    // does not run; the operations before it do.
    match x.end() {
        Err(Malformed) => {
            let last = (count as usize)
                .checked_sub(1)
                .and_then(|at| ops.slots.get_mut(at))
                .ok_or(BAD_XDR)?;
            let code = last.as_ref().map_or(OpCode::Illegal, Op::code);
            *last = Some(Op::Refused {
                code,
                status: BAD_XDR,
            });
            Ok(())
        }
        done => Ok(done?),
    }
}

/// The refusal an operation gets wherever it appears, including as the second
/// operation of an uncached retry (§2.10.6.1.3): a prohibited v4.0 operation
/// and a number that names none have mandatory errors.
fn unsupported(code: OpCode) -> Option<Op<'static>> {
    let status = match code.support() {
        Support::Prohibited => NOTSUPP,
        Support::Illegal => OP_ILLEGAL,
        Support::Served | Support::NotProvided => return None,
    };
    Some(Op::Refused { code, status })
}

/// The status an uncached retry answers for the operation after SEQUENCE
/// (§2.10.6.1.3): the operation's own refusal if its opcode has one, else
/// that the reply was not cached.
pub(super) fn opcode_status(code: OpCode) -> Status {
    match unsupported(code) {
        Some(Op::Refused { status, .. }) => status,
        _ => RETRY_UNCACHED_REP,
    }
}

// The first operation is SEQUENCE, or a lone session operation. Anything
// else is refused before its arguments are read (§2.10.6.2, §18.34.3).
fn first<'a>(code: OpCode, count: u32, x: &mut Input<'a>, slot: &mut Slot<'a>) -> Result<()> {
    if let Some(refused) = unsupported(code) {
        *slot = Some(refused);
        return Ok(());
    }
    match code {
        OpCode::Sequence => *slot = Some(Op::Sequence(Sequence::read(x)?)),
        OpCode::BindConnToSession if count == 1 => *slot = Some(bind_conn(x)?),
        OpCode::ExchangeId
        | OpCode::CreateSession
        | OpCode::DestroySession
        | OpCode::DestroyClientid
            if count == 1 =>
        {
            return rest(code, x, slot);
        }
        _ => *slot = Some(Op::Misplaced(code)),
    }
    Ok(())
}

fn bind_conn<'a>(x: &mut Input<'a>) -> Result<Op<'a>> {
    let id = session_id(x)?;
    let direction = x.word()?;
    x.boolean()?;
    // channel_dir_from_client4 is an XDR enum (§15.1.1.1).
    if matches!(direction, 1 | 2 | 3 | 7) {
        Ok(Op::BindConn { id, direction })
    } else {
        Err(BAD_XDR)
    }
}

fn file(op: FileOp<'_>) -> Slot<'_> {
    Some(Op::File(op))
}

fn refused<'a>(code: OpCode, status: Status) -> Slot<'a> {
    Some(Op::Refused { code, status })
}

// One operation at any position after the first. Operations that are refused
// whatever their arguments (unknown, prohibited, not provided, misplaced) are
// not read: their arguments have no defined encoding here. Each arm writes its
// operation straight into the slot.
#[deny(clippy::wildcard_enum_match_arm)]
pub(crate) fn rest<'a>(code: OpCode, x: &mut Input<'a>, slot: &mut Slot<'a>) -> Result<()> {
    if let Some(refused) = unsupported(code) {
        *slot = Some(refused);
        return Ok(());
    }
    match code {
        OpCode::Access => *slot = file(FileOp::Access(x.word()?)),
        OpCode::Close => *slot = file(close(x)?),
        OpCode::Commit => *slot = file(commit(x)?),
        OpCode::Create => *slot = file(FileOp::Create(CreateArgs::decode(x)?)),
        OpCode::Getattr => *slot = file(FileOp::Getattr(Bitmap::read(x)?)),
        OpCode::Getfh => *slot = file(FileOp::GetFh),
        OpCode::Link => *slot = file(FileOp::Link(x.opaque(usize::MAX)?)),
        OpCode::Lock => *slot = file(FileOp::Lock(LockArgs::decode(code, x)?)),
        OpCode::Lockt => *slot = file(FileOp::Lockt(LockArgs::decode(code, x)?)),
        OpCode::Locku => *slot = file(FileOp::Locku(UnlockArgs::decode(x)?)),
        OpCode::Lookup => *slot = file(FileOp::Lookup(x.opaque(usize::MAX)?)),
        OpCode::Lookupp => *slot = file(FileOp::LookupP),
        OpCode::Verify | OpCode::Nverify => {
            *slot = file(FileOp::Verify(VerifyArgs::decode(code, x)?));
        }
        OpCode::Open => *slot = file(FileOp::Open(OpenRequest::decode(x)?)),
        OpCode::OpenDowngrade => *slot = file(FileOp::OpenDowngrade(DowngradeArgs::decode(x)?)),
        OpCode::Putfh => *slot = file(FileOp::PutFh(x.opaque(FH_SIZE)?)),
        OpCode::Putpubfh => *slot = file(FileOp::PutPubFh),
        OpCode::Putrootfh => *slot = file(FileOp::PutRootFh),
        OpCode::Read => *slot = file(FileOp::Read(ReadArgs::decode(x)?)),
        OpCode::Readdir => *slot = file(FileOp::Readdir(ReaddirArgs::decode(x)?)),
        OpCode::Readlink => *slot = file(FileOp::ReadLink),
        OpCode::Remove => *slot = file(FileOp::Remove(x.opaque(usize::MAX)?)),
        OpCode::Rename => *slot = file(rename(x)?),
        OpCode::Restorefh => *slot = file(FileOp::RestoreFh),
        OpCode::Savefh => *slot = file(FileOp::SaveFh),
        OpCode::Secinfo => *slot = file(FileOp::Secinfo(Secinfo::named(x)?)),
        OpCode::Setattr => *slot = file(FileOp::Setattr(SetattrArgs::decode(x)?)),
        OpCode::Write => *slot = file(FileOp::Write(WriteArgs::decode(x)?)),
        OpCode::Append => *slot = file(FileOp::Write(WriteArgs::decode_append(x)?)),
        OpCode::FreeStateid => *slot = file(FileOp::FreeStateid(StateId::decode(x)?)),
        OpCode::SecinfoNoName => *slot = file(FileOp::Secinfo(Secinfo::nameless(x)?)),
        OpCode::TestStateid => *slot = file(test_stateid(x)?),
        OpCode::BackchannelCtl => {
            *slot = Some(Op::BackchannelCtl(refusable(Offer::read(x))?));
        }
        // BIND_CONN is only the first operation (§18.34.3).
        OpCode::BindConnToSession => *slot = refused(code, NOT_ONLY_OP),
        OpCode::ExchangeId => *slot = Some(Op::ExchangeId(ExchangeArgs::decode(x)?)),
        OpCode::CreateSession => *slot = Some(Op::CreateSession(CreateSessionArgs::decode(x)?)),
        OpCode::DestroySession => *slot = Some(Op::DestroySession(session_id(x)?)),
        OpCode::Sequence => *slot = refused(code, SEQUENCE_POS),
        // SET_SSV: the state protection this server grants never allows it
        // (§18.47.3), so its arguments are read for the answer and nothing more.
        OpCode::SetSsv => *slot = refused(code, set_ssv(x)),
        OpCode::DestroyClientid => *slot = Some(Op::DestroyClientid(ClientId(x.quad()?))),
        OpCode::ReclaimComplete => *slot = Some(Op::ReclaimComplete(x.boolean()?)),
        // Why each is not served: `OpCode::support`.
        OpCode::Delegpurge
        | OpCode::Delegreturn
        | OpCode::Openattr
        | OpCode::GetDirDelegation
        | OpCode::Getdeviceinfo
        | OpCode::Getdevicelist
        | OpCode::Layoutcommit
        | OpCode::Layoutget
        | OpCode::Layoutreturn
        | OpCode::WantDelegation
        | OpCode::OpenConfirm
        | OpCode::Renew
        | OpCode::Setclientid
        | OpCode::SetclientidConfirm
        | OpCode::ReleaseLockowner
        | OpCode::Illegal => *slot = refused(code, NOTSUPP),
    }
    Ok(())
}

fn close<'a>(x: &mut Input<'a>) -> Result<FileOp<'a>> {
    x.word()?; // seqid
    Ok(FileOp::Close(StateId::decode(x)?))
}

fn commit<'a>(x: &mut Input<'a>) -> Result<FileOp<'a>> {
    //= rfc8881.txt#section-18.3.1
    //# struct COMMIT4args {
    //#     /* CURRENT_FH: file */
    //#     offset4 offset;
    //#     count4 count;
    //# };
    x.0 = glidenfs_kernels::commit::after_args(x.0).ok_or(BAD_XDR)?;
    Ok(FileOp::Commit)
}

fn rename<'a>(x: &mut Input<'a>) -> Result<FileOp<'a>> {
    let old = x.opaque(usize::MAX)?;
    Ok(FileOp::Rename {
        old,
        new: x.opaque(usize::MAX)?,
    })
}

// A count and that many stateids.
fn test_stateid<'a>(x: &mut Input<'a>) -> Result<FileOp<'a>> {
    let count = usize::try_from(x.word()?).unwrap_or(usize::MAX);
    Ok(FileOp::TestStateid(x.take(count.saturating_mul(STATEID))?))
}

/// SET_SSV4args are two opaques; a malformed one is the answer, else INVAL.
fn set_ssv(x: &mut Input<'_>) -> Status {
    match x.opaque(usize::MAX).and_then(|_| x.opaque(usize::MAX)) {
        Ok(_) => crate::status::INVAL,
        Err(e) => e.into(),
    }
}

fn session_id(x: &mut Input<'_>) -> Result<SessionId> {
    Ok(SessionId(u128::from_be_bytes(x.fixed()?)))
}
