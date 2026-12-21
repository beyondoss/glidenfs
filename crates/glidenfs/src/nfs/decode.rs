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
use super::Op;
use crate::{
    ids::ClientId,
    session::{CreateSessionArgs, ExchangeArgs, MAX_OPS, Offer, Sequence},
    status::{NOT_ONLY_OP, NOTSUPP, OP_ILLEGAL, SEQUENCE_POS},
    volume::{
        Bitmap, StateId,
        args::{
            CreateArgs, DowngradeArgs, LockArgs, OpenRequest, ReadArgs, ReaddirArgs, Secinfo,
            SetattrArgs, UnlockArgs, VerifyArgs, WriteArgs,
        },
    },
    xdr::{BAD_XDR, Input, Result, Status, refusable},
};

/// NFS4_FHSIZE (RFC 8881 §2.2.5).
const FH_SIZE: usize = 128;
/// stateid4: seqid and 12 opaque bytes (RFC 8881 §8.2.2).
const STATEID: usize = 16;
/// The opcode a reply carries for an operation that is not one.
pub(super) const ILLEGAL: u32 = 10044;
/// NFS4ERR_RETRY_UNCACHED_REP (RFC 8881 §15.1.10.5).
const RETRY_UNCACHED_REP: u32 = 10068;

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

    /// The opcode at `index`, or 0 where the COMPOUND has none.
    pub(super) fn code(&self, index: u32) -> u32 {
        self.get(index).map_or(0, Op::code)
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
            Ok(code) => code,
            // The request ends before the operation's opcode: no operation to
            // name, so the reply names the illegal one.
            Err(BAD_XDR) if index > 0 && !wide => {
                *slot = Some(Op::Refused {
                    code: ILLEGAL,
                    status: BAD_XDR,
                });
                return Ok(());
            }
            // The first operation of an oversized request answers itself.
            Err(e) if wide => {
                *slot = Some(Op::Refused {
                    code: ILLEGAL,
                    status: e,
                });
                return Ok(());
            }
            Err(e) => return Err(e),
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
        Err(BAD_XDR) => {
            let last = ops.slots.get_mut(count as usize - 1).ok_or(BAD_XDR)?;
            let code = last.as_ref().map_or(ILLEGAL, Op::code);
            *last = Some(Op::Refused {
                code,
                status: BAD_XDR,
            });
            Ok(())
        }
        done => done,
    }
}

/// Prohibited v4.0 operations and unknown opcodes have mandatory errors,
/// including as the second operation of an uncached retry (§2.10.6.1.3).
fn unsupported(code: u32) -> Option<Op<'static>> {
    match code {
        20 | 30 | 35 | 36 | 39 => Some(Op::Refused {
            code,
            status: NOTSUPP,
        }),
        3..=58 => None,
        _ => Some(Op::Refused {
            code: ILLEGAL,
            status: OP_ILLEGAL,
        }),
    }
}

/// The status an uncached retry answers for the operation after SEQUENCE
/// (§2.10.6.1.3): the operation's own refusal if its opcode has one, else
/// that the reply was not cached.
pub(super) fn opcode_status(code: u32) -> u32 {
    match unsupported(code) {
        Some(Op::Refused { status, .. }) => status.0,
        _ => RETRY_UNCACHED_REP,
    }
}

// The first operation is SEQUENCE, or a lone session operation. Anything
// else is refused before its arguments are read (§2.10.6.2, §18.34.3).
fn first<'a>(code: u32, count: u32, x: &mut Input<'a>, slot: &mut Slot<'a>) -> Result<()> {
    if let Some(refused) = unsupported(code) {
        *slot = Some(refused);
        return Ok(());
    }
    match code {
        53 => *slot = Some(Op::Sequence(Sequence::read(x)?)),
        41 if count == 1 => *slot = Some(bind_conn(x)?),
        42 | 43 | 44 | 57 if count == 1 => return session(code, x, slot),
        _ => *slot = Some(Op::Misplaced(code)),
    }
    Ok(())
}

fn bind_conn<'a>(x: &mut Input<'a>) -> Result<Op<'a>> {
    let id = x.fixed()?;
    let direction = x.word()?;
    x.boolean()?;
    // channel_dir_from_client4 is an XDR enum (§15.1.1.1).
    if matches!(direction, 1 | 2 | 3 | 7) {
        Ok(Op::BindConn { id, direction })
    } else {
        Err(BAD_XDR)
    }
}

// One operation at any position after the first. Operations that are refused
// whatever their arguments (unknown, prohibited, misplaced) are not read:
// their arguments have no defined encoding here.
pub(crate) fn rest<'a>(code: u32, x: &mut Input<'a>, slot: &mut Slot<'a>) -> Result<()> {
    if let Some(refused) = unsupported(code) {
        *slot = Some(refused);
        return Ok(());
    }
    match code {
        40..=44 | 53 | 54 | 57 | 58 => session(code, x, slot),
        _ => filehandle(code, x, slot),
    }
}

// The operations of the current filehandle, in opcode order. Those the
// server does not implement have no encoding to read. Each arm writes its
// operation straight into the slot.
fn filehandle<'a>(code: u32, x: &mut Input<'a>, slot: &mut Slot<'a>) -> Result<()> {
    match code {
        3 => *slot = Some(Op::Access(x.word()?)),
        4 => {
            x.word()?; // seqid
            *slot = Some(Op::Close(StateId::decode(x)?));
        }
        5 => {
            //= rfc8881.txt#section-18.3.1
            //# struct COMMIT4args {
            //#     /* CURRENT_FH: file */
            //#     offset4 offset;
            //#     count4 count;
            //# };
            x.0 = glidenfs_kernels::commit::after_args(x.0).ok_or(BAD_XDR)?;
            *slot = Some(Op::Commit);
        }
        6 => *slot = Some(Op::Create(CreateArgs::decode(x)?)),
        9 => *slot = Some(Op::Getattr(Bitmap::read(x)?)),
        10 => *slot = Some(Op::GetFh),
        11 => *slot = Some(Op::Link(x.opaque(usize::MAX)?)),
        12 => *slot = Some(Op::Lock(LockArgs::decode(code, x)?)),
        13 => *slot = Some(Op::Lockt(LockArgs::decode(code, x)?)),
        14 => *slot = Some(Op::Locku(UnlockArgs::decode(x)?)),
        15 => *slot = Some(Op::Lookup(x.opaque(usize::MAX)?)),
        16 => *slot = Some(Op::LookupP),
        17 | 37 => *slot = Some(Op::Verify(VerifyArgs::decode(code, x)?)),
        18 => *slot = Some(Op::Open(OpenRequest::decode(x)?)),
        21 => *slot = Some(Op::OpenDowngrade(DowngradeArgs::decode(x)?)),
        22 => *slot = Some(Op::PutFh(x.opaque(FH_SIZE)?)),
        23 => *slot = Some(Op::PutPubFh),
        24 => *slot = Some(Op::PutRootFh),
        25 => *slot = Some(Op::Read(ReadArgs::decode(x)?)),
        26 => *slot = Some(Op::Readdir(ReaddirArgs::decode(x)?)),
        27 => *slot = Some(Op::ReadLink),
        28 => *slot = Some(Op::Remove(x.opaque(usize::MAX)?)),
        29 => {
            let old = x.opaque(usize::MAX)?;
            *slot = Some(Op::Rename {
                old,
                new: x.opaque(usize::MAX)?,
            });
        }
        31 => *slot = Some(Op::RestoreFh),
        32 => *slot = Some(Op::SaveFh),
        33 => *slot = Some(Op::Secinfo(Secinfo::named(x)?)),
        34 => *slot = Some(Op::Setattr(SetattrArgs::decode(x)?)),
        38 => *slot = Some(Op::Write(WriteArgs::decode(x)?)),
        45 => *slot = Some(Op::FreeStateid(StateId::decode(x)?)),
        52 => *slot = Some(Op::Secinfo(Secinfo::nameless(x)?)),
        // TEST_STATEID: a count and that many stateids.
        55 => {
            let count = usize::try_from(x.word()?).unwrap_or(usize::MAX);
            *slot = Some(Op::TestStateid(x.take(count.saturating_mul(STATEID))?));
        }
        _ => {
            *slot = Some(Op::Refused {
                code,
                status: NOTSUPP,
            });
        }
    }
    Ok(())
}

// The session operations and the operations that never run after the first.
fn session<'a>(code: u32, x: &mut Input<'a>, slot: &mut Slot<'a>) -> Result<()> {
    let op = match code {
        40 => Op::BackchannelCtl(refusable(Offer::read(x))?),
        // BIND_CONN is only the first operation (§18.34.3).
        41 => Op::Refused {
            code,
            status: NOT_ONLY_OP,
        },
        42 => Op::ExchangeId(ExchangeArgs::decode(x)?),
        43 => Op::CreateSession(CreateSessionArgs::decode(x)?),
        44 => Op::DestroySession(x.fixed()?),
        53 => Op::Refused {
            code,
            status: SEQUENCE_POS,
        },
        // SET_SSV: the state protection this server grants never allows it
        // (§18.47.3), so its arguments are read for the answer and nothing more.
        54 => Op::Refused {
            code,
            status: set_ssv(x),
        },
        57 => Op::DestroyClientid(ClientId(x.quad()?)),
        58 => Op::ReclaimComplete(x.boolean()?),
        _ => Op::Refused {
            code,
            status: NOTSUPP,
        },
    };
    *slot = Some(op);
    Ok(())
}

/// SET_SSV4args are two opaques; a malformed one is the answer, else INVAL.
fn set_ssv(x: &mut Input<'_>) -> Status {
    match x.opaque(usize::MAX).and_then(|_| x.opaque(usize::MAX)) {
        Ok(_) => crate::status::INVAL,
        Err(e) => e,
    }
}
