//! Lock reclaim in the grace period, with two clients that held state before an orderly restart:
//! LOCKT before the client's RECLAIM_COMPLETE, a reclaim of a lock never held, and a reclaim that
//! conflicts with another client's reclaimed lock (RFC 8881 §8.4.2.1, §15.1.9.4, §15.1.9.5). The outcome
//! each row requires lives in verify/evidence/locking.toml and is decided by verify/duvet/rowev.py.
use super::super::locking_rows::{LK_54, LK_55, LK_56, StateId, lockt, open_stateid};
use super::*;

/// nfs_lock_type4 WRITE_LT (RFC 8881 §18.10.1).
const WRITE_LT: u32 = 2;
/// The second client's owner, and its lock-owner.
const SECOND_SALT: u64 = 0x6c62;
const SECOND_RANGE: (u64, u64) = (5, 1);
/// A byte no client held before the restart.
const NEVER_HELD: (u64, u64) = (100, 1);
const NEVER_HELD_OWNER: &[u8] = b"restart-never-held";
const CONFLICT_OWNER: &[u8] = b"restart-conflict";
const BOTH_OWNER: &[u8] = b"restart-both-owner";
const OP_OPEN: u32 = 18;
/// OPEN4_SHARE_ACCESS_BOTH with OPEN4_SHARE_ACCESS_WANT_NO_DELEG (RFC 8881 §18.16.1): no delegation that a
/// second client's OPEN or the guest's own check would have to recall. open_claim_type4 CLAIM_NULL and
/// CLAIM_PREVIOUS, OPEN_DELEGATE_NONE.
const ACCESS_BOTH_NO_DELEG: u32 = 3 | 0x400;
const CLAIM_NULL: u32 = 0;
const CLAIM_PREVIOUS: u32 = 1;
const DELEGATE_NONE: u32 = 0;

/// A reclaiming LOCK by a new lock-owner on the open `held` (RFC 8881 §18.10.1).
fn reclaim_lock(
    kind: u32,
    owner: &[u8],
    held: &StateId,
    client: u64,
    (offset, length): (u64, u64),
) -> Result<Call> {
    let mut call = ops(&[OP_LOCK, kind, 1]);
    call.quad(offset);
    call.quad(length);
    call.words(&[1, 0]);
    call.0.extend_from_slice(held);
    call.words(&[0]);
    call.quad(client);
    call.opaque(owner)?;
    Ok(call)
}

/// OPEN for read and write of `data`, or the reclaim of such an open (RFC 8881 §18.16.1).
fn open_both(client: u64, reclaim: bool) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, 0, ACCESS_BOTH_NO_DELEG, 0]);
    call.quad(client);
    call.opaque(BOTH_OWNER)?;
    if reclaim {
        call.words(&[0, CLAIM_PREVIOUS, DELEGATE_NONE]);
    } else {
        call.words(&[0, CLAIM_NULL]);
        call.opaque(b"data")?;
    }
    Ok(call)
}

/// A client that has finished its first boot: a global RECLAIM_COMPLETE, an open of `data` and a read
/// lock on `range`. Returns the boot, the directory and file handles.
fn hold(
    rec: &mut Recorder<'_>,
    nonce: u64,
    range: (u64, u64),
    marks: &'static str,
) -> Result<(Boot, Vec<u8>, Vec<u8>)> {
    let mut boot = Boot::open(rec, nonce)?;
    boot.global_reclaim_complete(rec, marks)?;
    let (directory, file) = super::super::commit_rows::locate(rec, &mut |cache| boot.next(cache))?;
    let open_null = open_both(boot.client, false)?;
    let opened = exchange(rec, &mut boot, ("open-before", &[], &directory, open_null))?;
    let held = open_stateid(&opened)?;
    let lock = lock_open(READ_LT, false, &held, boot.client, range)?;
    exchange(rec, &mut boot, ("lock-before", &[], &file, lock))?;
    Ok((boot, directory, file))
}

pub(crate) fn locking_grace(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
    control: Control<'_>,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build).controlled(control);
    let second_nonce = nonce ^ SECOND_SALT;
    // Boot 0: A holds a read lock on byte 0, B one on byte 5; both have finished reclaiming.
    let (_, _, file) = hold(&mut rec, nonce, HELD, "reclaim-complete-0")?;
    hold(&mut rec, second_nonce, SECOND_RANGE, "reclaim-complete-0-b")?;

    // Boot 1: both reclaim in the grace period.
    rec.restart()?;
    let mut a = Boot::open(&mut rec, nonce)?;
    let mut b = Boot::open(&mut rec, second_nonce)?;
    let reclaim = open_both(a.client, true)?;
    let reclaimed = exchange(&mut rec, &mut a, ("open-reclaim", &[], &file, reclaim))?;
    // A refused reclaim is a result the rows judge, not an error of the case: the zero stateid goes on.
    let reopened = open_stateid(&reclaimed).unwrap_or([0; 16]);
    let lock = reclaim_lock(READ_LT, LOCK_OWNER, &reopened, a.client, HELD)?;
    exchange(&mut rec, &mut a, ("lock-reclaim", &[], &file, lock))?;

    // A has not said it is done: even asking about a lock is refused until it has.
    let probe = lockt(READ_LT, LATE.0, LATE.1, a.client, b"restart-lockt")?;
    exchange(&mut rec, &mut a, ("lockt-grace", &[LK_54], &file, probe))?;
    // A reclaim of a byte no client held: the server may accept it or know it is invalid.
    let never = reclaim_lock(READ_LT, NEVER_HELD_OWNER, &reopened, a.client, NEVER_HELD)?;
    exchange(
        &mut rec,
        &mut a,
        ("lock-reclaim-never-held", &[LK_56], &file, never),
    )?;

    // B reclaims its open and then asks for a WRITE lock over the byte A has just reclaimed.
    let reclaim = open_both(b.client, true)?;
    let reclaimed = exchange(&mut rec, &mut b, ("open-reclaim-b", &[], &file, reclaim))?;
    let reopened_b = open_stateid(&reclaimed).unwrap_or([0; 16]);
    let conflict = reclaim_lock(WRITE_LT, CONFLICT_OWNER, &reopened_b, b.client, HELD)?;
    exchange(
        &mut rec,
        &mut b,
        ("lock-reclaim-conflict", &[LK_55], &file, conflict),
    )?;
    a.global_reclaim_complete(&mut rec, "reclaim-complete-1")?;
    b.global_reclaim_complete(&mut rec, "reclaim-complete-1-b")?;
    rec.finish(dir)
}
