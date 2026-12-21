//! A reclaim that conflicts with a lock another client has just reclaimed (RFC 8881 §8.4.2.1.1,
//! §15.1.9.5), over one restart. Verdicts live in verify/evidence/io-recovery.toml.
//!
//! Instance 0: client X write-locks byte 0, client Y write-locks byte 8, both complete reclaim. After
//! the restart X reclaims its open and its lock; Y reclaims its open and then asks to reclaim a lock
//! on byte 0 as well, which X holds.
use super::super::io_recovery_rows::{G_11, G_12, open_previous_both};
use super::*;

const X_SALT: u64 = 0xf1;
const Y_SALT: u64 = 0xf2;
const X_BYTE: u64 = 0;
const Y_BYTE: u64 = 8;

/// G-11 and G-12.
pub(crate) fn io_recovery_conflict(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
    control: Control<'_>,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build).controlled(control);
    let mut x = Boot::open(&mut rec, nonce ^ X_SALT)?;
    x.global_reclaim_complete(&mut rec, "reclaim-complete-x")?;
    let (directory, file) = super::commit_rows::locate(&mut rec, &mut |cache| x.next(cache))?;
    let places = (&directory[..], &file[..]);
    open_and_lock(
        &mut rec,
        &mut x,
        places,
        ("open-x", "lock-x", b"conflict-x"),
        (X_BYTE, 1),
    )
    .map_err(|e| format!("open-x: {e}"))?;
    let mut y = Boot::open(&mut rec, nonce ^ Y_SALT)?;
    y.global_reclaim_complete(&mut rec, "reclaim-complete-y")?;
    open_and_lock(
        &mut rec,
        &mut y,
        places,
        ("open-y", "lock-y", b"conflict-y"),
        (Y_BYTE, 1),
    )
    .map_err(|e| format!("open-y: {e}"))?;

    rec.restart()?;
    // X reclaims its write lock first; Y, which reclaims a read open, then asks for a read lock on the
    // byte X holds.
    let mut x = Boot::open(&mut rec, nonce ^ X_SALT)?;
    let claim = open_previous_both(x.client)?;
    let reclaimed = exchange(&mut rec, &mut x, ("reclaim-open-x", &[], &file, claim))?;
    let held = open_stateid(&reclaimed).map_err(|e| format!("reclaim-open-x: {e}"))?;
    let lock = lock_open(WRITE_LT, true, &held, x.client, (X_BYTE, 1))?;
    exchange(&mut rec, &mut x, ("reclaim-lock-x", &[G_12], &file, lock))?;
    let mut y = Boot::open(&mut rec, nonce ^ Y_SALT)?;
    let claim = open_read(y.client, Claim::Previous)?;
    let reclaimed = exchange(&mut rec, &mut y, ("reclaim-open-y", &[], &file, claim))?;
    let held = open_stateid(&reclaimed).map_err(|e| format!("reclaim-open-y: {e}"))?;
    let lock = lock_open(READ_LT, true, &held, y.client, (X_BYTE, 1))?;
    exchange(
        &mut rec,
        &mut y,
        ("reclaim-lock-y", &[G_11, G_12], &file, lock),
    )?;
    rec.finish(dir)
}
