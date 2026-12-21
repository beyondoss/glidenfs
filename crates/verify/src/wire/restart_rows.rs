//! Rows that only a server restart can decide, recorded against Linux nfsd and GlideNFS: grace after a
//! restart, reclaim, RECLAIM_COMPLETE, the write verifier, lost sessions and client IDs, and the lease.
//! A case stops the server between exchanges with `Recorder::restart` (orderly) or `Recorder::crash`
//! (unclean); the steps after it run on a new connection but in the same capture. The outcome each row
//! requires lives in verify/evidence/{io-recovery,sessions}.toml and is decided by verify/duvet/rowev.py
//! from the capture, never here. See verify/EVIDENCE.md "Restart, crash and lease".
use super::commit_rows::{commit, getfh, putfh, step};
use super::evidence::{
    Control, OP_PUTROOTFH, Recorder, Rows, compound_results, create_session, exchange_id,
    open_session, ops, sequence, setup, then, wait_lease,
};
use super::io_recovery_rows::{
    ANONYMOUS, Claim, D_04, G_10, G_14, G_25, R_15, RV_01, SS_01, SS_02, SS_09, SS_10, UNSTABLE4,
    W_08, W_27, ZEROS, close, open_read, read, reclaim_complete, write,
};
use super::locking_rows::{
    LK_51, LK_52, LK_53, StateId, lock_new, lock_result, locku, open, open_result, open_stateid,
};
use super::sessions_rows::{CL24, CL26, CL29, SL35, SQ20};
use super::state_rows::{H18, K05, K11, O11, R01, S26, T13};
use super::*;
use std::path::Path;

/// The clientid and session a case holds on one boot of the server.
struct Boot {
    client: u64,
    session: Id,
    seq: u32,
    /// The csa_sequence of the CREATE_SESSION that made the session.
    created: u32,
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
            created: first,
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
) -> Result<Vec<u8>> {
    let call = boot.on(handle, &op)?;
    Ok(rec.call(name, rows, 3, &call)?.reply)
}

const OP_LOCK: u32 = 12;
const OP_TEST_STATEID: u32 = 55;
/// nfs_lock_type4 READ_LT (RFC 8881 §18.10.1): the case opens for read.
const READ_LT: u32 = 1;
const LOCK_OWNER: &[u8] = b"restart-lock-owner";
/// The one byte the case locks, and the byte it asks to reclaim once the client has said it is done.
const HELD: (u64, u64) = (0, 1);
const LATE: (u64, u64) = (2, 1);

/// TEST_STATEID of one stateid (RFC 8881 §18.48.1).
fn test_stateid(id: &StateId) -> Call {
    let mut call = ops(&[OP_TEST_STATEID, 1]);
    call.0.extend_from_slice(id);
    call
}

/// LOCK by a new lock owner on the open `held` (RFC 8881 §18.10.1); `reclaim` asks to reclaim it.
fn lock_open(
    reclaim: bool,
    held: &StateId,
    client: u64,
    (offset, length): (u64, u64),
) -> Result<Call> {
    let mut call = ops(&[OP_LOCK, READ_LT, u32::from(reclaim)]);
    call.quad(offset);
    call.quad(length);
    call.words(&[1, 0]);
    call.0.extend_from_slice(held);
    call.words(&[0]);
    call.quad(client);
    call.opaque(LOCK_OWNER)?;
    Ok(call)
}

/// Rows a family attaches to the steps of `boots`. A step with no rows still runs: the next one needs it.
#[derive(Default)]
struct Marks {
    commit_before: Rows<'static>,
    lost_session: Rows<'static>,
    stale_client: Rows<'static>,
    open_grace: Rows<'static>,
    read_grace: Rows<'static>,
    write_grace: Rows<'static>,
    test_grace: Rows<'static>,
    open_reclaim: Rows<'static>,
    lock_reclaim: Rows<'static>,
    lock_late: Rows<'static>,
    commit_restart: Rows<'static>,
    write_unstable: Rows<'static>,
    commit_crash: Rows<'static>,
}

/// Grace, reclaim and the write verifier across an orderly restart and then a crash, one file.
fn boots(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    (nonce, peer, build, dir): (u64, Peer, &str, &Path),
    control: Control<'_>,
    marks: &Marks,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build).controlled(control);
    // Boot 0: a client that has finished reclaiming holds an open and a lock and has seen the first
    // verifier.
    let mut boot = Boot::open(&mut rec, nonce)?;
    boot.global_reclaim_complete(&mut rec, "reclaim-complete-0")?;
    let (directory, file) = super::commit_rows::locate(&mut rec, &mut |cache| boot.next(cache))?;
    let open_null = open_read(boot.client, Claim::Null("data"))?;
    let opened = exchange(
        &mut rec,
        &mut boot,
        ("open-before", &[], &directory, open_null),
    )?;
    let held = open_stateid(&opened)?;
    let lock = lock_open(false, &held, boot.client, HELD)?;
    exchange(&mut rec, &mut boot, ("lock-before", &[], &file, lock))?;
    exchange(
        &mut rec,
        &mut boot,
        ("commit-before", marks.commit_before, &file, commit(0, 0)),
    )?;
    let (lost, lost_seq, lost_client) = (boot.session, boot.seq, boot.client);

    // Boot 1: the same client after an orderly restart. Its old identifiers are gone, then it
    // sends everything that grace can refuse before it says it has finished reclaiming.
    rec.restart()?;
    let probe = then(
        then(sequence(&lost, lost_seq + 1, 0, false), &putfh(&file)?),
        &close(&held),
    );
    step(&mut rec, "seq-lost-session", marks.lost_session, 3, &probe)?;
    let stale = create_session(lost_client, 1);
    step(
        &mut rec,
        "create-session-stale",
        marks.stale_client,
        1,
        &stale,
    )?;
    let mut boot = Boot::open(&mut rec, nonce)?;
    let open_null = open_read(boot.client, Claim::Null("data"))?;
    exchange(
        &mut rec,
        &mut boot,
        ("open-grace", marks.open_grace, &directory, open_null),
    )?;
    exchange(
        &mut rec,
        &mut boot,
        (
            "read-grace",
            marks.read_grace,
            &file,
            read(&ANONYMOUS, 0, 1),
        ),
    )?;
    let put = write(&ANONYMOUS, 0, UNSTABLE4, &ZEROS)?;
    exchange(
        &mut rec,
        &mut boot,
        ("write-grace", marks.write_grace, &file, put),
    )?;
    let test = then(boot.next(false), &test_stateid(&held));
    step(&mut rec, "test-stateid-grace", marks.test_grace, 2, &test)?;
    let reclaim = open_read(boot.client, Claim::Previous)?;
    let reclaimed = exchange(
        &mut rec,
        &mut boot,
        ("open-reclaim", marks.open_reclaim, &file, reclaim),
    )?;
    let reopened = open_stateid(&reclaimed)?;
    let lock = lock_open(true, &reopened, boot.client, HELD)?;
    exchange(
        &mut rec,
        &mut boot,
        ("lock-reclaim", marks.lock_reclaim, &file, lock),
    )?;
    boot.global_reclaim_complete(&mut rec, "reclaim-complete-1")?;
    // Once the client has sent RECLAIM_COMPLETE the server refuses a reclaim (RFC 8881 §18.51.3).
    let lock = lock_open(true, &reopened, boot.client, LATE)?;
    exchange(
        &mut rec,
        &mut boot,
        ("lock-reclaim-late", marks.lock_late, &file, lock),
    )?;
    exchange(
        &mut rec,
        &mut boot,
        ("commit-restart", marks.commit_restart, &file, commit(0, 0)),
    )?;
    let put = write(&ANONYMOUS, 16, UNSTABLE4, &ZEROS)?;
    exchange(
        &mut rec,
        &mut boot,
        ("write-unstable", marks.write_unstable, &file, put),
    )?;

    // Boot 2: after a crash the verifier of the unstable write is no longer the server's.
    rec.crash()?;
    let mut boot = Boot::open(&mut rec, nonce)?;
    boot.global_reclaim_complete(&mut rec, "reclaim-complete-2")?;
    exchange(
        &mut rec,
        &mut boot,
        ("commit-crash", marks.commit_crash, &file, commit(0, 0)),
    )?;
    rec.finish(dir)
}

/// Grace, reclaim and the write verifier: the io-recovery rows of the restart scenario.
pub(crate) fn io_recovery(
    case: &'static str,
    streams: (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
    control: Control<'_>,
) -> Result<()> {
    let marks = Marks {
        commit_before: &[W_08],
        lost_session: &[SS_01],
        stale_client: &[SS_02, SS_09],
        open_grace: &[G_10],
        read_grace: &[R_15],
        write_grace: &[W_27],
        open_reclaim: &[G_14],
        lock_reclaim: &[G_25],
        commit_restart: &[W_08],
        write_unstable: &[D_04],
        commit_crash: &[D_04],
        ..Marks::default()
    };
    boots(case, streams, (nonce, peer, build, dir), control, &marks)
}

/// Grace, reclaim and lost identifiers: the state rows of the restart scenario.
pub(crate) fn state(
    case: &'static str,
    streams: (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
    control: Control<'_>,
) -> Result<()> {
    let marks = Marks {
        lost_session: &[S26],
        stale_client: &[R01],
        open_grace: &[O11, K05],
        read_grace: &[K11],
        write_grace: &[K11],
        test_grace: &[T13],
        open_reclaim: &[O11, H18],
        ..Marks::default()
    };
    boots(case, streams, (nonce, peer, build, dir), control, &marks)
}

/// Lock reclaim after RECLAIM_COMPLETE: the locking rows of the restart scenario.
pub(crate) fn locking(
    case: &'static str,
    streams: (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
    control: Control<'_>,
) -> Result<()> {
    let marks = Marks {
        lock_late: &[LK_53],
        ..Marks::default()
    };
    boots(case, streams, (nonce, peer, build, dir), control, &marks)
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

/// Salts that make the lease case's other clients distinct owners.
const DORMANT_SALT: u64 = 0xd0;
const UNCONFIRMED_SALT: u64 = 0xc0;
const CONFLICTING_SALT: u64 = 0xb0;
/// nfs_lock_type4 WRITE_LT (RFC 8881 §18.10.1).
const WRITE_LT: u32 = 2;

/// Rows a family attaches to the steps of `lease`.
#[derive(Default)]
struct LeaseMarks {
    released_session: Rows<'static>,
    released_create: Rows<'static>,
    unconfirmed_create: Rows<'static>,
    owner_exchange: Rows<'static>,
    owner_create: Rows<'static>,
    conflicting_lock: Rows<'static>,
    expired_unlock: Rows<'static>,
}

/// EXCHANGE_ID without the CREATE_SESSION that would confirm it: the client id and its sequence id.
fn exchange_only(
    rec: &mut Recorder<'_>,
    (name, rows): (&'static str, Rows<'_>),
    nonce: u64,
) -> Result<(u64, u32)> {
    let sent = rec.call(name, rows, 1, &exchange_id(nonce)?)?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    Ok((res.quad()?, res.word()?))
}

/// Lease expiry with no server restart: a client with a lock, one with no state, and one never
/// confirmed all go quiet for a lease; then a second client takes the lock.
fn lease(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    (nonce, peer, build, dir): (u64, Peer, &str, &Path),
    marks: &LeaseMarks,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build);
    let mut holder = Boot::open(&mut rec, nonce)?;
    holder.global_reclaim_complete(&mut rec, "reclaim-complete-holder")?;
    let (directory, file) = super::commit_rows::locate(&mut rec, &mut |cache| holder.next(cache))?;
    let call = then(
        then(
            then(holder.next(false), &putfh(&directory)?),
            &open(holder.client, b"lease-holder")?,
        ),
        &getfh(),
    );
    let (held_open, _) = open_result(&rec.call("open-holder", &[], 4, &call)?.reply)?;
    let take = lock_new(
        (WRITE_LT, HELD.0, HELD.1),
        (&held_open, 0, 0),
        (holder.client, b"lease-holder-lock"),
    )?;
    let locked = exchange(&mut rec, &mut holder, ("lock-holder", &[], &file, take))?;
    let held = lock_result(&locked, OP_LOCK)?;
    let mut dormant = Boot::open(&mut rec, nonce ^ DORMANT_SALT)?;
    dormant.global_reclaim_complete(&mut rec, "reclaim-complete-dormant")?;
    let unconfirmed = exchange_only(
        &mut rec,
        ("exchange-id-unconfirmed", &[]),
        nonce ^ UNCONFIRMED_SALT,
    )?;

    // The holder renews with its `lease-time` read, so only it keeps a lease through the wait.
    wait_lease(&mut rec, &holder.session, holder.seq + 1)?;
    holder.seq += 1;

    let probe = then(dormant.next(false), &ops(&[OP_PUTROOTFH]));
    step(
        &mut rec,
        "seq-after-lease-dormant",
        marks.released_session,
        2,
        &probe,
    )?;
    let again = create_session(dormant.client, dormant.created + 1);
    step(
        &mut rec,
        "create-session-dormant",
        marks.released_create,
        1,
        &again,
    )?;
    let never = create_session(unconfirmed.0, unconfirmed.1);
    step(
        &mut rec,
        "create-session-unconfirmed",
        marks.unconfirmed_create,
        1,
        &never,
    )?;
    let (client, first) = exchange_only(
        &mut rec,
        ("exchange-id-dormant-again", marks.owner_exchange),
        nonce ^ DORMANT_SALT,
    )?;
    step(
        &mut rec,
        "create-session-dormant-again",
        marks.owner_create,
        1,
        &create_session(client, first),
    )?;

    let mut taker = Boot::open(&mut rec, nonce ^ CONFLICTING_SALT)?;
    taker.global_reclaim_complete(&mut rec, "reclaim-complete-taker")?;
    let call = then(
        then(
            then(taker.next(false), &putfh(&directory)?),
            &open(taker.client, b"lease-taker")?,
        ),
        &getfh(),
    );
    let (taken_open, _) = open_result(&rec.call("open-taker", &[], 4, &call)?.reply)?;
    let take = lock_new(
        (WRITE_LT, HELD.0, HELD.1),
        (&taken_open, 0, 0),
        (taker.client, b"lease-taker-lock"),
    )?;
    exchange(
        &mut rec,
        &mut taker,
        ("lock-after-expiry", marks.conflicting_lock, &file, take),
    )?;
    let release = locku(WRITE_LT, 0, &held, HELD.0, HELD.1);
    exchange(
        &mut rec,
        &mut holder,
        ("locku-after-expiry", marks.expired_unlock, &file, release),
    )?;
    rec.finish(dir)
}

/// Lease expiry: the sessions rows (client ids released or kept, owner reuse, unconfirmed records).
pub(crate) fn sessions_lease(
    case: &'static str,
    streams: (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let marks = LeaseMarks {
        released_session: &[CL29],
        released_create: &[CL29],
        unconfirmed_create: &[CL24],
        owner_exchange: &[CL26],
        owner_create: &[CL26],
        ..LeaseMarks::default()
    };
    lease(case, streams, (nonce, peer, build, dir), &marks)
}

/// Lease expiry: the locking rows (a conflicting lock is granted; the holder's state is gone).
pub(crate) fn locking_lease(
    case: &'static str,
    streams: (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let marks = LeaseMarks {
        conflicting_lock: &[LK_51],
        expired_unlock: &[LK_52],
        ..LeaseMarks::default()
    };
    lease(case, streams, (nonce, peer, build, dir), &marks)
}

/// Lease expiry: the io-recovery rows (client invalidation, revocation for a conflict).
pub(crate) fn io_recovery_lease(
    case: &'static str,
    streams: (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let marks = LeaseMarks {
        released_session: &[SS_10],
        released_create: &[SS_10],
        conflicting_lock: &[RV_01],
        ..LeaseMarks::default()
    };
    lease(case, streams, (nonce, peer, build, dir), &marks)
}
