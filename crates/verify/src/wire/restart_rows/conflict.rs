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
    )?;
    let mut y = Boot::open(&mut rec, nonce ^ Y_SALT)?;
    y.global_reclaim_complete(&mut rec, "reclaim-complete-y")?;
    open_and_lock(
        &mut rec,
        &mut y,
        places,
        ("open-y", "lock-y", b"conflict-y"),
        (Y_BYTE, 1),
    )?;

    rec.restart()?;
    // X reclaims first; Y then asks for the byte X holds.
    for (salt, (open_step, lock_step), rows) in [
        (X_SALT, ("reclaim-open-x", "reclaim-lock-x"), &[G_12][..]),
        (
            Y_SALT,
            ("reclaim-open-y", "reclaim-lock-y"),
            &[G_11, G_12][..],
        ),
    ] {
        let mut boot = Boot::open(&mut rec, nonce ^ salt)?;
        let claim = open_previous_both(boot.client)?;
        let reclaimed = exchange(&mut rec, &mut boot, (open_step, &[], &file, claim))?;
        let held = open_stateid(&reclaimed).map_err(|e| format!("{open_step}: {e}"))?;
        let lock = lock_open(WRITE_LT, true, &held, boot.client, (X_BYTE, 1))?;
        exchange(&mut rec, &mut boot, (lock_step, rows, &file, lock))?;
    }
    rec.finish(dir)
}
