//! RFC 8881 §16.2.3 second pass: decode the whole COMPOUND before executing
//! any of it. A request that is not well-formed XDR has no side effect, not
//! even a SEQUENCE slot, and fails as NFS4ERR_BADXDR.
//!
//! The pass borrows the request and keeps no state: each operation's
//! arguments are walked on a copy of the cursor and the execute pass reads
//! them again. Only BADXDR from the readers shared with execution counts as
//! malformed. Any other error is a refusal the operation reports itself, and
//! it ends the COMPOUND at that operation, so nothing after it is decoded.
use crate::{
    session::{self, MAX_OPS, Sequence},
    volume,
    xdr::{BAD_XDR, Input, Result},
};

/// stateid4: seqid and 12 opaque bytes (RFC 8881 §8.2.2).
const STATEID: usize = 16;
/// sessionid4 (RFC 8881 §2.10.3).
const SESSION_ID: usize = 16;
/// READDIR's cookie, cookieverf, dircount and maxcount (RFC 8881 §18.23.1).
const READDIR_FIXED: usize = 8 + 8 + 4 + 4;
/// NFS4_FHSIZE (RFC 8881 §2.2.5).
const FH_SIZE: usize = 128;
/// NFS4_OPAQUE_LIMIT as this server applies it to owners (RFC 8881 §18.10.1).
const OWNER_LIMIT: usize = 1024;
/// Largest linktext this server decodes for CREATE of a symlink.
const LINK_LIMIT: usize = 4096;

/// Whether the operations after this one are still decoded.
enum Flow {
    Next,
    Stop,
}

/// Decode `count` operations from `x`. More than [`MAX_OPS`] never run, so
/// the session's TOO_MANY_OPS answers first and nothing is decoded.
pub(super) fn request(mut x: Input<'_>, count: u32) -> Result<()> {
    if count > MAX_OPS {
        return Ok(());
    }
    for index in 0..count {
        let op = x.word()?;
        let flow = if index == 0 {
            first(op, count, &mut x)?
        } else {
            args(op, &mut x)?
        };
        if matches!(flow, Flow::Stop) {
            return Ok(());
        }
    }
    x.end()
}

// The first operation is SEQUENCE, or a lone session operation. Anything
// else is refused before its arguments are read (§2.10.6.2, §18.34.3).
fn first(op: u32, count: u32, x: &mut Input<'_>) -> Result<Flow> {
    match op {
        53 => refusal(Sequence::read(x)),
        41 if count == 1 => {
            x.take(SESSION_ID)?;
            let direction = x.word()?;
            x.boolean()?;
            // channel_dir_from_client4 is an XDR enum (§15.1.1.1).
            if matches!(direction, 1 | 2 | 3 | 7) {
                Ok(Flow::Next)
            } else {
                Err(BAD_XDR)
            }
        }
        42 | 43 | 44 | 57 if count == 1 => args(op, x),
        _ => Ok(Flow::Stop),
    }
}

// The arguments of one operation at any position. Operations that are
// refused whatever their arguments (unknown, prohibited, misplaced) stop the
// walk: their arguments have no defined encoding here.
fn args(op: u32, x: &mut Input<'_>) -> Result<Flow> {
    match op {
        // ACCESS
        3 => {
            x.word()?;
        }
        // CLOSE: seqid, stateid
        4 => {
            x.word()?;
            x.take(STATEID)?;
        }
        // COMMIT
        5 => x.0 = glidenfs_kernels::commit::after_args(x.0).ok_or(BAD_XDR)?,
        6 => return create(x),
        // GETATTR
        9 => bitmap(x)?,
        // GETFH, LOOKUPP, PUTPUBFH, PUTROOTFH, READLINK, RESTOREFH, SAVEFH
        10 | 16 | 23 | 24 | 27 | 31 | 32 => {}
        // LINK, LOOKUP, REMOVE, SECINFO
        11 | 15 | 28 | 33 => {
            x.opaque(usize::MAX)?;
        }
        12..=14 | 45 => lock(op, x)?,
        // NVERIFY, VERIFY
        17 | 37 => {
            bitmap(x)?;
            x.opaque(usize::MAX)?;
        }
        18 => return open(x),
        // OPEN_DOWNGRADE: stateid, seqid, share_access, share_deny
        21 => {
            x.take(STATEID)?;
            x.take(12)?;
        }
        // PUTFH
        22 => {
            x.opaque(FH_SIZE)?;
        }
        // READ: stateid, offset, count
        25 => {
            x.take(STATEID)?;
            x.quad()?;
            x.word()?;
        }
        // READDIR: cookie, verifier, dircount, maxcount, attr_request
        26 => {
            x.take(READDIR_FIXED)?;
            bitmap(x)?;
        }
        // RENAME
        29 => {
            x.opaque(usize::MAX)?;
            x.opaque(usize::MAX)?;
        }
        // SETATTR: stateid, obj_attributes
        34 => {
            x.take(STATEID)?;
            return refusal(volume::skip_setattr_attributes(x));
        }
        // WRITE: stateid, offset, stable, data
        38 => {
            x.take(STATEID)?;
            x.quad()?;
            // stable_how4 is an XDR enum (§15.1.1.1).
            if x.word()? > 2 {
                return Err(BAD_XDR);
            }
            x.opaque(usize::MAX)?;
        }
        40 => return refusal(session::skip_backchannel_ctl(x)),
        42 => return refusal(session::skip_exchange_id(x)),
        43 => return refusal(session::skip_create_session(x)),
        // DESTROY_SESSION
        44 => {
            x.take(SESSION_ID)?;
        }
        // SECINFO_NO_NAME: secinfo_style4 is an XDR enum (§18.45.1).
        52 => {
            if x.word()? > 1 {
                return Err(BAD_XDR);
            }
        }
        // TEST_STATEID
        55 => {
            let count = usize::try_from(x.word()?).unwrap_or(usize::MAX);
            x.take(count.saturating_mul(STATEID))?;
        }
        // DESTROY_CLIENTID
        57 => {
            x.quad()?;
        }
        // RECLAIM_COMPLETE
        58 => {
            x.boolean()?;
        }
        _ => return Ok(Flow::Stop),
    }
    Ok(Flow::Next)
}

/// bitmap4: a count and that many words, with no upper bound (§3.3.7).
fn bitmap(x: &mut Input<'_>) -> Result<()> {
    let words = usize::try_from(x.word()?).unwrap_or(usize::MAX);
    x.take(words.saturating_mul(4))?;
    Ok(())
}

// A reader shared with execution: malformed is BADXDR, anything else is the
// operation's own refusal and ends the walk.
fn refusal<T>(read: Result<T>) -> Result<Flow> {
    match read {
        Ok(_) => Ok(Flow::Next),
        Err(BAD_XDR) => Err(BAD_XDR),
        Err(_) => Ok(Flow::Stop),
    }
}

// An offset and a length (§18.10.1).
fn region(x: &mut Input<'_>) -> Result<()> {
    x.quad()?;
    x.quad()?;
    Ok(())
}

// LOCK, LOCKT, LOCKU and FREE_STATEID (§§18.10.1, 18.11.1, 18.12.1, 18.38.1).
fn lock(op: u32, x: &mut Input<'_>) -> Result<()> {
    if op == 45 {
        x.take(STATEID)?;
        return Ok(());
    }
    // nfs_lock_type4 is an XDR enum: a value outside 1..=4 does not decode.
    if !(1..=4).contains(&x.word()?) {
        return Err(BAD_XDR);
    }
    match op {
        // seqid, lock_stateid, offset, length
        14 => {
            x.word()?;
            x.take(STATEID)?;
            region(x)
        }
        // offset, length, owner
        13 => {
            region(x)?;
            x.quad()?;
            x.opaque(OWNER_LIMIT)?;
            Ok(())
        }
        // reclaim, offset, length, then a new or an existing lock owner
        _ => {
            x.boolean()?;
            region(x)?;
            if x.boolean()? {
                // open_seqid, open_stateid, lock_seqid, lock_owner
                x.word()?;
                x.take(STATEID)?;
                x.word()?;
                x.quad()?;
                x.opaque(OWNER_LIMIT)?;
            } else {
                // lock_stateid, lock_seqid
                x.take(STATEID)?;
                x.word()?;
            }
            Ok(())
        }
    }
}

// CREATE: createtype4, component, createattrs (§18.4.1).
fn create(x: &mut Input<'_>) -> Result<Flow> {
    match x.word()? {
        // NF4LNK: linktext
        5 => {
            x.opaque(LINK_LIMIT)?;
        }
        // NF4BLK, NF4CHR: specdata
        3 | 4 => {
            x.take(8)?;
        }
        _ => {}
    }
    x.opaque(usize::MAX)?;
    refusal(volume::skip_create_attributes(x))
}

// OPEN: seqid, share_access, share_deny, owner, openhow, open_claim4
// (§18.16.1).
fn open(x: &mut Input<'_>) -> Result<Flow> {
    x.take(12)?;
    x.quad()?;
    x.opaque(OWNER_LIMIT)?;
    if matches!(refusal(volume::skip_open_how(x))?, Flow::Stop) {
        return Ok(Flow::Stop);
    }
    // open_claim_type4 is an XDR enum 0..=6 (§18.16.1).
    match x.word()? {
        // CLAIM_NULL, CLAIM_DELEGATE_PREV: file
        0 | 3 => {
            x.opaque(usize::MAX)?;
        }
        // CLAIM_PREVIOUS: open_delegation_type4 (an XDR enum 0..=3)
        1 => {
            if x.word()? > 3 {
                return Err(BAD_XDR);
            }
        }
        // CLAIM_DELEGATE_CUR: delegate_stateid, file
        2 => {
            x.take(STATEID)?;
            x.opaque(usize::MAX)?;
        }
        // CLAIM_FH, CLAIM_DELEG_PREV_FH carry nothing
        4 | 6 => {}
        // CLAIM_DELEG_CUR_FH: delegate_stateid
        5 => {
            x.take(STATEID)?;
        }
        _ => return Err(BAD_XDR),
    }
    Ok(Flow::Next)
}
