//! The edge conditions of RFC 8881 §8.4.3 and the release of a client's locks by a new verifier
//! (§8.4.1), over one file, three restarts of the server's life. Verdicts live in
//! verify/evidence/io-recovery.toml and are decided by verify/duvet/rowev.py, never here.
//!
//! Instance 0: client A locks byte 0, C byte 4, E byte 8; B holds an open. E presents a new verifier
//! and its old lock is released (B gets byte 8). A goes quiet for a lease while B, C and E renew, so
//! B can take byte 0 (A's lease expired). Instance 1 (after a restart): A reclaims (edge condition 1),
//! B reclaims and completes, C stays connected without reclaiming until the grace period is over, and
//! B then locks byte 4. Instance 2 (after a crash): C reclaims (edge condition 2), B reclaims as a
//! client that did complete.
use super::super::evidence::exchange_id_as;
use super::super::io_recovery_rows::{G_04, G_05, G_06};
use super::*;

/// Salts that make the case's clients distinct owners.
const A_SALT: u64 = 0xe1;
const B_SALT: u64 = 0xe2;
const C_SALT: u64 = 0xe3;
const E_SALT: u64 = 0xe4;
/// Another verifier for E's owner (RFC 8881 §18.35.3: a new verifier is a new incarnation).
const E_NEW_VERIFIER: u64 = 0xe5e5;
/// The byte each client locks.
const A_BYTE: u64 = 0;
const C_BYTE: u64 = 4;
const E_BYTE: u64 = 8;

/// A new lock owner of `taker` on `byte`, through the open `held`.
fn take(taker: &Boot, held: &StateId, (byte, owner): (u64, &[u8])) -> Result<Call> {
    lock_new(
        (WRITE_LT, byte, 1),
        (held, 0, 0),
        (taker.client, owner),
    )
}

/// Renew every lease in `alive` for a lease and a margin, so each peer's grace period (and any lease of
/// a client left out) is over when this returns.
fn renew_for_a_lease(rec: &mut Recorder<'_>, alive: &mut [&mut Boot]) -> Result<()> {
    let mut lease = 0;
    for boot in alive.iter_mut() {
        boot.seq += 1;
        lease = u64::from(read_lease(rec, &boot.session, boot.seq, &[])?);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(lease + LEASE_MARGIN);
    while std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_secs(lease / RENEWALS_PER_LEASE));
        for boot in alive.iter_mut() {
            boot.seq += 1;
            read_lease(rec, &boot.session, boot.seq, &[])?;
        }
    }
    Ok(())
}

/// OPEN of the fixture file by `boot` and its open stateid (no lock).
fn open_only(
    rec: &mut Recorder<'_>,
    boot: &mut Boot,
    directory: &[u8],
    (step_name, owner): (&'static str, &[u8]),
) -> Result<StateId> {
    let call = then(
        then(
            then(boot.next(false), &putfh(directory)?),
            &open(boot.client, owner)?,
        ),
        &getfh(),
    );
    Ok(open_result(&rec.call(step_name, &[], 4, &call)?.reply)?.0)
}

/// E presents a new verifier under its old owner and confirms it: a new incarnation of the client.
fn new_incarnation(rec: &mut Recorder<'_>, nonce: u64) -> Result<Boot> {
    let sent = rec.call(
        "exchange-id-new-verifier",
        &[],
        1,
        &exchange_id_as(nonce, nonce ^ E_NEW_VERIFIER)?,
    )?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    let (client, first) = (res.quad()?, res.word()?);
    let session = open_session(rec, client, first, &[])?;
    Ok(Boot {
        client,
        session,
        seq: 0,
        created: first,
    })
}

/// G-04, G-05 and G-06.
pub(crate) fn io_recovery_edges(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
    control: Control<'_>,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build).controlled(control);

    // Instance 0.
    let mut a = Boot::open(&mut rec, nonce ^ A_SALT)?;
    a.global_reclaim_complete(&mut rec, "reclaim-complete-a")?;
    let (directory, file) = super::commit_rows::locate(&mut rec, &mut |cache| a.next(cache))?;
    let places = (&directory[..], &file[..]);
    open_and_lock(
        &mut rec,
        &mut a,
        places,
        ("open-a", "lock-a", b"edges-a"),
        (A_BYTE, 1),
    )?;
    let mut c = Boot::open(&mut rec, nonce ^ C_SALT)?;
    c.global_reclaim_complete(&mut rec, "reclaim-complete-c")?;
    open_and_lock(
        &mut rec,
        &mut c,
        places,
        ("open-c", "lock-c", b"edges-c"),
        (C_BYTE, 1),
    )?;
    let mut e = Boot::open(&mut rec, nonce ^ E_SALT)?;
    e.global_reclaim_complete(&mut rec, "reclaim-complete-e")?;
    open_and_lock(
        &mut rec,
        &mut e,
        places,
        ("open-e", "lock-e", b"edges-e"),
        (E_BYTE, 1),
    )?;
    let mut b = Boot::open(&mut rec, nonce ^ B_SALT)?;
    b.global_reclaim_complete(&mut rec, "reclaim-complete-b")?;
    let b_open = open_only(&mut rec, &mut b, &directory, ("open-b", b"edges-b"))?;

    // E's lock holds until E's new verifier is confirmed (RFC 8881 §8.4.1).
    let ask = take(&b, &b_open, (E_BYTE, b"edges-b-e-held"))?;
    exchange(
        &mut rec,
        &mut b,
        ("lock-before-new-verifier", &[G_04], &file, ask),
    )?;
    let mut e = new_incarnation(&mut rec, nonce ^ E_SALT)?;
    let ask = take(&b, &b_open, (E_BYTE, b"edges-b-e-free"))?;
    exchange(
        &mut rec,
        &mut b,
        ("lock-after-new-verifier", &[G_04], &file, ask),
    )?;

    // A goes quiet for a lease; B takes A's byte.
    renew_for_a_lease(&mut rec, &mut [&mut b, &mut c, &mut e])?;
    let ask = take(&b, &b_open, (A_BYTE, b"edges-b-a"))?;
    exchange(
        &mut rec,
        &mut b,
        ("lock-after-expiry", &[G_05], &file, ask),
    )?;

    // Instance 1: A's lease expired and B holds its byte, so A may not reclaim (edge condition 1).
    rec.restart()?;
    let mut a = Boot::open(&mut rec, nonce ^ A_SALT)?;
    let claim = open_read(a.client, Claim::Previous)?;
    exchange(
        &mut rec,
        &mut a,
        ("reclaim-after-expiry", &[G_05], &file, claim),
    )?;
    let mut b = Boot::open(&mut rec, nonce ^ B_SALT)?;
    let claim = open_read(b.client, Claim::Previous)?;
    let reclaimed = exchange(
        &mut rec,
        &mut b,
        ("reclaim-completed-client", &[G_05], &file, claim),
    )?;
    let b_open = open_stateid(&reclaimed)?;
    b.global_reclaim_complete(&mut rec, "reclaim-complete-b-1")?;
    // C is connected and has not reclaimed; nobody else pending, so the grace period runs its course.
    let mut c = Boot::open(&mut rec, nonce ^ C_SALT)?;
    renew_for_a_lease(&mut rec, &mut [&mut b, &mut c])?;
    let ask = take(&b, &b_open, (C_BYTE, b"edges-b-c"))?;
    exchange(
        &mut rec,
        &mut b,
        ("lock-after-grace", &[G_06], &file, ask),
    )?;

    // Instance 2: C had not completed its reclaims when grace ended (edge condition 2).
    rec.crash()?;
    let mut c = Boot::open(&mut rec, nonce ^ C_SALT)?;
    let claim = open_read(c.client, Claim::Previous)?;
    exchange(
        &mut rec,
        &mut c,
        ("reclaim-incomplete", &[G_06], &file, claim),
    )?;
    let mut b = Boot::open(&mut rec, nonce ^ B_SALT)?;
    let claim = open_read(b.client, Claim::Previous)?;
    exchange(
        &mut rec,
        &mut b,
        ("reclaim-completed-control", &[G_06], &file, claim),
    )?;
    rec.finish(dir)
}
