//! Rows that only a server restart can decide, recorded against Linux nfsd and GlideNFS: grace after a
//! restart, reclaim, RECLAIM_COMPLETE, the write verifier, lost sessions and client IDs, and the lease.
//! A case stops the server between exchanges with `Recorder::restart` (orderly) or `Recorder::crash`
//! (unclean); the steps after it run on a new connection but in the same capture. The outcome each row
//! requires lives in verify/evidence/{io-recovery,sessions}.toml and is decided by verify/duvet/rowev.py
//! from the capture, never here. See verify/EVIDENCE.md "Restart, crash and lease".
use super::commit_rows::{commit, putfh, step};
use super::evidence::{
    Control, OP_PUTROOTFH, Recorder, Rows, open_session, ops, sequence, setup, then, wait_lease,
};
use super::io_recovery_rows::{
    ANONYMOUS, Claim, D_04, G_10, G_14, R_15, UNSTABLE4, W_08, W_27, ZEROS, open_read, read,
    reclaim_complete, write,
};
use super::sessions_rows::{SL35, SQ20};
use super::*;
use std::path::Path;

/// The clientid and session a case holds on one boot of the server.
struct Boot {
    client: u64,
    session: Id,
    seq: u32,
}

impl Boot {
    /// EXCHANGE_ID with the case's owner (so a restarted server sees the same client again) and
    /// CREATE_SESSION.
    fn open(rec: &mut Recorder<'_>, nonce: u64) -> Result<Self> {
        let (client, first) = setup(rec, nonce, &[])?;
        let session = open_session(rec, client, first, &[])?;
        Ok(Self {
            client,
            session,
            seq: 0,
        })
    }

    fn next(&mut self, cache: bool) -> Call {
        self.seq += 1;
        sequence(&self.session, self.seq, 0, cache)
    }

    fn on(&mut self, handle: &[u8], op: &Call) -> Result<Call> {
        Ok(then(then(self.next(false), &putfh(handle)?), op))
    }

    fn global_reclaim_complete(
        &mut self,
        rec: &mut Recorder<'_>,
        name: &'static str,
    ) -> Result<()> {
        step(
            rec,
            name,
            &[],
            2,
            &then(self.next(false), &reclaim_complete(false)),
        )
    }
}

fn exchange(
    rec: &mut Recorder<'_>,
    boot: &mut Boot,
    (name, rows, handle, op): (&'static str, Rows<'_>, &[u8], Call),
) -> Result<()> {
    let call = boot.on(handle, &op)?;
    step(rec, name, rows, 3, &call)
}

/// Grace, reclaim and the write verifier across an orderly restart and then a crash, one file.
pub(crate) fn io_recovery(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
    control: Control<'_>,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build).controlled(control);
    // Boot 0: a client that has finished reclaiming holds an open and has seen the first verifier.
    let mut boot = Boot::open(&mut rec, nonce)?;
    boot.global_reclaim_complete(&mut rec, "reclaim-complete-0")?;
    let (directory, file) = super::commit_rows::locate(&mut rec, &mut |cache| boot.next(cache))?;
    let open_null = open_read(boot.client, Claim::Null("data"))?;
    exchange(
        &mut rec,
        &mut boot,
        ("open-before", &[], &directory, open_null),
    )?;
    let verifier = commit(0, 0);
    exchange(
        &mut rec,
        &mut boot,
        ("commit-before", &[W_08], &file, verifier),
    )?;

    // Boot 1: the same client after an orderly restart, inside the grace period.
    rec.restart()?;
    let mut boot = Boot::open(&mut rec, nonce)?;
    let open_null = open_read(boot.client, Claim::Null("data"))?;
    exchange(
        &mut rec,
        &mut boot,
        ("open-grace", &[G_10], &directory, open_null),
    )?;
    exchange(
        &mut rec,
        &mut boot,
        ("read-grace", &[R_15], &file, read(&ANONYMOUS, 0, 1)),
    )?;
    let put = write(&ANONYMOUS, 0, UNSTABLE4, &ZEROS)?;
    exchange(&mut rec, &mut boot, ("write-grace", &[W_27], &file, put))?;
    let reclaim = open_read(boot.client, Claim::Previous)?;
    exchange(
        &mut rec,
        &mut boot,
        ("open-reclaim", &[G_14], &file, reclaim),
    )?;
    boot.global_reclaim_complete(&mut rec, "reclaim-complete-1")?;
    exchange(
        &mut rec,
        &mut boot,
        ("commit-restart", &[W_08], &file, commit(0, 0)),
    )?;
    let put = write(&ANONYMOUS, 16, UNSTABLE4, &ZEROS)?;
    exchange(&mut rec, &mut boot, ("write-unstable", &[D_04], &file, put))?;

    // Boot 2: after a crash the verifier of the unstable write is no longer the server's.
    rec.crash()?;
    let mut boot = Boot::open(&mut rec, nonce)?;
    boot.global_reclaim_complete(&mut rec, "reclaim-complete-2")?;
    exchange(
        &mut rec,
        &mut boot,
        ("commit-crash", &[D_04], &file, commit(0, 0)),
    )?;
    rec.finish(dir)
}

/// Lost sessions, RESTART_RECLAIM_NEEDED and the lease after a crash.
pub(crate) fn sessions(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
    control: Control<'_>,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build).controlled(control);
    let mut boot = Boot::open(&mut rec, nonce)?;
    boot.global_reclaim_complete(&mut rec, "reclaim-complete-0")?;
    // State the server owes a reclaim for after the crash (RFC 8881 §8.4.2.1).
    let (directory, _) = super::commit_rows::locate(&mut rec, &mut |cache| boot.next(cache))?;
    let open_null = open_read(boot.client, Claim::Null("data"))?;
    exchange(
        &mut rec,
        &mut boot,
        ("open-before", &[], &directory, open_null),
    )?;
    let lost = boot.session;
    let live = then(boot.next(false), &ops(&[OP_PUTROOTFH]));
    step(&mut rec, "seq-live", &[], 2, &live)?;

    rec.crash()?;
    // The old session does not exist on the new instance (RFC 8881 §2.10.6.4 loss of session).
    step(
        &mut rec,
        "seq-lost-session",
        &[SL35],
        1,
        &sequence(&lost, boot.seq + 1, 0, false),
    )?;
    let mut boot = Boot::open(&mut rec, nonce)?;
    let pending = then(boot.next(false), &ops(&[OP_PUTROOTFH]));
    step(&mut rec, "seq-before-reclaim", &[SQ20], 2, &pending)?;
    boot.global_reclaim_complete(&mut rec, "reclaim-complete-1")?;
    let done = then(boot.next(false), &ops(&[OP_PUTROOTFH]));
    step(&mut rec, "seq-after-reclaim", &[SQ20], 2, &done)?;
    // No request for a lease; each peer waits its own. No row decides the answer, which the RFC
    // leaves to the server (it may keep a client's state past its lease until another client needs it).
    wait_lease(&mut rec, &boot.session, boot.seq + 1)?;
    boot.seq += 1;
    let after = then(boot.next(false), &ops(&[OP_PUTROOTFH]));
    step(&mut rec, "seq-after-lease", &[], 2, &after)?;
    rec.finish(dir)
}
