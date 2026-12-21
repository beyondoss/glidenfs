//! Rows that only a server restart can decide, recorded against Linux nfsd and GlideNFS: grace after a
//! restart, reclaim, RECLAIM_COMPLETE, the write verifier, lost sessions and client IDs, and the lease.
//! A case stops the server between exchanges with `Recorder::restart` (orderly) or `Recorder::crash`
//! (unclean); the steps after it run on a new connection but in the same capture. The outcome each row
//! requires lives in verify/evidence/{io-recovery,sessions}.toml and is decided by verify/duvet/rowev.py
//! from the capture, never here. See verify/EVIDENCE.md "Restart, crash and lease".
use super::commit_rows::{commit, getfh, putfh, step};
use super::evidence::{
    Control, OP_PUTROOTFH, Offer, Recorder, Rows, compound_results, create_session, exchange_id,
    granted, open_session, open_session_offering, ops, read_lease, sequence, setup, then,
    wait_lease,
};
use super::io_recovery_rows::{
    ANONYMOUS, Claim, D_04, FILE_SYNC4, G_01, G_10, G_13, G_14, G_20, G_25, G_26, R_15, RV_01,
    S_06, SS_01, SS_02, SS_03, SS_04, SS_06, SS_09, SS_10, UNSTABLE4, W_05, W_08, W_27, ZEROS,
    close, keep_size, open_read, read, reclaim_complete, write,
};
use super::locking_rows::{
    LK_51, LK_52, LK_53, StateId, lock_new, lock_result, locku, open, open_result, open_stateid,
};
use super::remainder_rows::REBT1;
use super::sessions_rows::{CL24, CL26, CL29, SL35, SQ20};
use super::state_rows::{F15, H18, K05, K11, L02, L04, L08, O11, O12, R01, R02, S26, T09, T13};
use super::*;
use std::path::Path;

mod conflict;
mod edges;
mod grace;
pub(crate) use conflict::io_recovery_conflict;
pub(crate) use edges::io_recovery_edges;
pub(crate) use grace::locking_grace;

/// The clientid and session a case holds on one boot of the server.
pub(super) struct Boot {
    pub(super) client: u64,
    pub(super) session: Id,
    pub(super) seq: u32,
    /// The csa_sequence of the CREATE_SESSION that made the session.
    pub(super) created: u32,
}

impl Boot {
    /// EXCHANGE_ID with the case's owner (so a restarted server sees the same client again) and
    /// CREATE_SESSION.
    pub(super) fn open(rec: &mut Recorder<'_>, nonce: u64) -> Result<Self> {
        let (client, first) = setup(rec, nonce, &[])?;
        let session = open_session(rec, client, first, &[])?;
        Ok(Self {
            client,
            session,
            seq: 0,
            created: first,
        })
    }

    /// `open`, with the rows `marks` attaches to this boot's EXCHANGE_ID and CREATE_SESSION recorded
    /// under the step names `labels`.
    fn open_marked(
        rec: &mut Recorder<'_>,
        nonce: u64,
        (exchange, create): (Labelled<'_>, Labelled<'_>),
    ) -> Result<Self> {
        let sent = rec.call(exchange.0, exchange.1, 1, &exchange_id(nonce)?)?;
        let mut res = compound_results(&sent.reply)?;
        res.op(42)?;
        let (client, first) = (res.quad()?, res.word()?);
        let sent = rec.call(create.0, create.1, 1, &create_session(client, first))?;
        let (session, _) = granted(&sent.reply)?;
        Ok(Self {
            client,
            session,
            seq: 0,
            created: first,
        })
    }

    /// `open` with a session whose fore channel offers `offer`.
    pub(super) fn open_offering(rec: &mut Recorder<'_>, nonce: u64, offer: Offer) -> Result<Self> {
        let (client, first) = setup(rec, nonce, &[])?;
        let session = open_session_offering(rec, (client, first), offer)?;
        Ok(Self {
            client,
            session,
            seq: 0,
            created: first,
        })
    }

    pub(super) fn next(&mut self, cache: bool) -> Call {
        self.seq += 1;
        sequence(&self.session, self.seq, 0, cache)
    }

    fn on(&mut self, handle: &[u8], op: &Call) -> Result<Call> {
        Ok(then(then(self.next(false), &putfh(handle)?), op))
    }

    pub(super) fn global_reclaim_complete(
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

/// A step name and the rows it answers.
type Labelled<'a> = (&'static str, Rows<'a>);

pub(super) fn exchange(
    rec: &mut Recorder<'_>,
    boot: &mut Boot,
    (name, rows, handle, op): (&'static str, Rows<'_>, &[u8], Call),
) -> Result<Vec<u8>> {
    let call = boot.on(handle, &op)?;
    Ok(rec.call(name, rows, 3, &call)?.reply)
}

const OP_LOCK: u32 = 12;
const OP_TEST_STATEID: u32 = 55;
const OP_FREE_STATEID: u32 = 45;
/// Seconds past the lease that every grace period is certainly over (the guests' own slack, evidence.rs).
const LEASE_MARGIN: u64 = 3;
/// nfs_lock_type4 READ_LT (RFC 8881 §18.10.1): the case opens for read.
const READ_LT: u32 = 1;
const LOCK_OWNER: &[u8] = b"restart-lock-owner";
/// The one byte the case locks, and the byte it asks to reclaim once the client has said it is done.
const HELD: (u64, u64) = (0, 1);
const LATE: (u64, u64) = (2, 1);
/// A range the client never held, which it asks to reclaim.
const UNHELD: (u64, u64) = (5, 1);

/// TEST_STATEID of one stateid (RFC 8881 §18.48.1).
fn test_stateid(id: &StateId) -> Call {
    let mut call = ops(&[OP_TEST_STATEID, 1]);
    call.0.extend_from_slice(id);
    call
}

/// LOCK of `kind` by a new lock owner on the open `held` (RFC 8881 §18.10.1); `reclaim` asks to reclaim it.
fn lock_open(
    kind: u32,
    reclaim: bool,
    held: &StateId,
    client: u64,
    (offset, length): (u64, u64),
) -> Result<Call> {
    let mut call = ops(&[OP_LOCK, kind, u32::from(reclaim)]);
    call.quad(offset);
    call.quad(length);
    call.words(&[1, 0]);
    call.0.extend_from_slice(held);
    call.words(&[0]);
    call.quad(client);
    // One lock owner per range: a second range is not a second use of one owner.
    let mut owner = LOCK_OWNER.to_vec();
    owner.extend_from_slice(&offset.to_be_bytes());
    call.opaque(&owner)?;
    Ok(call)
}

/// Rows a family attaches to the steps of `boots`. A step with no rows still runs: the next one needs it.
#[derive(Default)]
struct Marks {
    /// The first boot's EXCHANGE_ID and CREATE_SESSION, and the second boot's.
    exchange_first: Rows<'static>,
    create_first: Rows<'static>,
    exchange_second: Rows<'static>,
    create_second: Rows<'static>,
    destroy_stale: Rows<'static>,
    setattr_grace: Rows<'static>,
    open_reclaim_held: Rows<'static>,
    read_crash: Rows<'static>,
    commit_before: Rows<'static>,
    lost_session: Rows<'static>,
    stale_client: Rows<'static>,
    open_grace: Rows<'static>,
    read_grace: Rows<'static>,
    write_grace: Rows<'static>,
    test_grace: Rows<'static>,
    free_grace: Rows<'static>,
    free_grace_open: Rows<'static>,
    /// CLAIM_PREVIOUS once the grace period is over; the case runs the extra boot only if a family marks it.
    late_reclaim: Rows<'static>,
    open_reclaim: Rows<'static>,
    lock_reclaim: Rows<'static>,
    lock_late: Rows<'static>,
    lock_unheld: Rows<'static>,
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
    let mut boot = Boot::open_marked(
        &mut rec,
        nonce,
        (
            ("exchange-id-0", marks.exchange_first),
            ("create-session-0", marks.create_first),
        ),
    )?;
    boot.global_reclaim_complete(&mut rec, "reclaim-complete-0")?;
    let (directory, file) = super::commit_rows::locate(&mut rec, &mut |cache| boot.next(cache))?;
    let open_null = open_read(boot.client, Claim::Null("data"))?;
    let opened = exchange(
        &mut rec,
        &mut boot,
        ("open-before", &[], &directory, open_null),
    )?;
    let held = open_stateid(&opened)?;
    let lock = lock_open(READ_LT, false, &held, boot.client, HELD)?;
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
    // An operation that takes the old client id and is neither SEQUENCE nor preceded by one.
    step(
        &mut rec,
        "destroy-clientid-stale",
        marks.destroy_stale,
        1,
        &destroy_clientid(lost_client),
    )?;
    let stale = create_session(lost_client, 1);
    step(
        &mut rec,
        "create-session-stale",
        marks.stale_client,
        1,
        &stale,
    )?;
    let mut boot = Boot::open_marked(
        &mut rec,
        nonce,
        (
            ("exchange-id-1", marks.exchange_second),
            ("create-session-1", marks.create_second),
        ),
    )?;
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
    exchange(
        &mut rec,
        &mut boot,
        (
            "setattr-grace",
            marks.setattr_grace,
            &file,
            keep_size(&ANONYMOUS),
        ),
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
    let lock = lock_open(READ_LT, true, &reopened, boot.client, HELD)?;
    exchange(
        &mut rec,
        &mut boot,
        ("lock-reclaim", marks.lock_reclaim, &file, lock),
    )?;
    // A reclaim of a byte this client never locked: the server has no record of ranges to refuse it by.
    let lock = lock_open(READ_LT, true, &reopened, boot.client, UNHELD)?;
    exchange(
        &mut rec,
        &mut boot,
        ("lock-reclaim-unheld", marks.lock_unheld, &file, lock),
    )?;
    // A reclaim that claims a delegation no server of this boot or the last one granted.
    let claimed = open_read(boot.client, Claim::PreviousHeld(READ_DELEGATION))?;
    exchange(
        &mut rec,
        &mut boot,
        (
            "open-reclaim-delegation",
            marks.open_reclaim_held,
            &file,
            claimed,
        ),
    )?;
    // FREE_STATEID needs no current filehandle and is not refused in grace (RFC 8881 §15.2 lists neither
    // NOFILEHANDLE nor GRACE for it): a stateid no instance issued is unknown, the reclaimed open is held.
    let mut unknown = held;
    unknown[4..].fill(UNKNOWN_OTHER);
    let free_old = then(boot.next(false), &free_stateid(&unknown));
    step(&mut rec, "free-grace", marks.free_grace, 2, &free_old)?;
    let free_new = then(boot.next(false), &free_stateid(&reopened));
    step(
        &mut rec,
        "free-grace-open",
        marks.free_grace_open,
        2,
        &free_new,
    )?;
    boot.global_reclaim_complete(&mut rec, "reclaim-complete-1")?;
    // Once the client has sent RECLAIM_COMPLETE the server refuses a reclaim (RFC 8881 §18.51.3).
    let lock = lock_open(READ_LT, true, &reopened, boot.client, LATE)?;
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
    let put = write(&ANONYMOUS, 16, UNSTABLE4, &PATTERN)?;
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
    exchange(
        &mut rec,
        &mut boot,
        (
            "read-crash",
            marks.read_crash,
            &file,
            read(&ANONYMOUS, 16, 16),
        ),
    )?;
    // The fixture file must end byte-identical: put the zeros back, stably.
    let put = write(&ANONYMOUS, 16, FILE_SYNC4, &ZEROS)?;
    exchange(&mut rec, &mut boot, ("write-restore", &[], &file, put))?;
    if !marks.late_reclaim.is_empty() {
        // Boot 3: the client waits the grace period out, renewing its lease, and then reclaims.
        rec.restart()?;
        let mut boot = Boot::open(&mut rec, nonce)?;
        hold_lease(&mut rec, &mut boot)?;
        let reclaim = open_read(boot.client, Claim::Previous)?;
        exchange(
            &mut rec,
            &mut boot,
            (
                "open-reclaim-after-grace",
                marks.late_reclaim,
                &file,
                reclaim,
            ),
        )?;
    }
    rec.finish(dir)
}

/// The data of the UNSTABLE write the crash must not lose without changing the verifier.
const PATTERN: [u8; 16] = *b"unstable-pattern";
/// open_delegation_type4 OPEN_DELEGATE_READ (RFC 8881 §18.16.1).
const READ_DELEGATION: u32 = 1;
const OP_DESTROY_CLIENTID: u32 = 57;

/// DESTROY_CLIENTID of `client` (RFC 8881 §18.50), alone in its COMPOUND.
fn destroy_clientid(client: u64) -> Call {
    let mut call = ops(&[OP_DESTROY_CLIENTID]);
    call.quad(client);
    call
}

/// Seconds between the renewals `hold_lease` sends, as a fraction of the lease.
const RENEWALS_PER_LEASE: u64 = 3;

/// Stay connected without letting the lease lapse, for a lease and a margin: every peer's grace period
/// (Linux nfsd's is its lease, GlideNFS's `LEASE_SECONDS`) is over when this returns.
fn hold_lease(rec: &mut Recorder<'_>, boot: &mut Boot) -> Result<()> {
    boot.seq += 1;
    let lease = u64::from(read_lease(rec, &boot.session, boot.seq, &[])?);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(lease + LEASE_MARGIN);
    while std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_secs(lease / RENEWALS_PER_LEASE));
        boot.seq += 1;
        read_lease(rec, &boot.session, boot.seq, &[])?;
    }
    Ok(())
}

/// An `other` field no server ever issued.
const UNKNOWN_OTHER: u8 = 0x5a;

/// FREE_STATEID of one stateid (RFC 8881 §18.38.1).
fn free_stateid(id: &StateId) -> Call {
    let mut call = ops(&[OP_FREE_STATEID]);
    call.0.extend_from_slice(id);
    call
}

/// The remainder rows of the restart scenario (pynfs REBT1: stale client ID, reclaim in grace).
pub(crate) fn remainder(
    case: &'static str,
    streams: (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
    control: Control<'_>,
) -> Result<()> {
    let marks = Marks {
        stale_client: &[REBT1],
        open_reclaim: &[REBT1],
        ..Marks::default()
    };
    boots(case, streams, (nonce, peer, build, dir), control, &marks)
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
        exchange_first: &[SS_04, SS_06],
        create_first: &[SS_04],
        exchange_second: &[SS_04, SS_06],
        create_second: &[SS_04],
        destroy_stale: &[SS_03],
        setattr_grace: &[S_06],
        open_reclaim_held: &[G_13],
        read_crash: &[W_05],
        commit_before: &[W_08],
        lost_session: &[SS_01],
        stale_client: &[SS_02, SS_09],
        open_grace: &[G_10],
        read_grace: &[R_15],
        write_grace: &[W_27],
        open_reclaim: &[G_14, G_01],
        lock_reclaim: &[G_25, G_01],
        lock_late: &[G_20],
        lock_unheld: &[G_26],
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
        test_grace: &[T13, T09],
        free_grace: &[F15],
        free_grace_open: &[F15],
        open_reclaim: &[O11, H18],
        late_reclaim: &[O12],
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
pub(super) const WRITE_LT: u32 = 2;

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

/// Salts that make the state lease case's clients distinct owners.
const SECOND_HOLDER_SALT: u64 = 0xa2;
const THIRD_HOLDER_SALT: u64 = 0xa3;
const TAKER_SALT: u64 = 0xa4;
/// Seconds before the lease ends at which the case checks that it still holds, and renews.
const LEASE_LEAD: u64 = 4;

/// OPEN of the directory's file and a write lock on `range`, by one client that then does nothing more.
/// Returns the lock stateid.
fn open_and_lock(
    rec: &mut Recorder<'_>,
    boot: &mut Boot,
    (directory, file): (&[u8], &[u8]),
    (open_step, lock_step, owner): (&'static str, &'static str, &[u8]),
    range: (u64, u64),
) -> Result<StateId> {
    let call = then(
        then(
            then(boot.next(false), &putfh(directory)?),
            &open(boot.client, owner)?,
        ),
        &getfh(),
    );
    let (held_open, _) = open_result(&rec.call(open_step, &[], 4, &call)?.reply)?;
    let take = lock_new(
        (WRITE_LT, range.0, range.1),
        (&held_open, 0, 0),
        (boot.client, owner),
    )?;
    let locked = exchange(rec, boot, (lock_step, &[], file, take))?;
    lock_result(&locked, OP_LOCK)
}

/// The lease (RFC 8881 §8.3) timed against the server's own `lease_time`, with no restart. Four clients:
/// `first` renews at the end of its lease and again just before it ends; `second` and `third` go quiet
/// after their locks; `taker` asks for the byte of each. Checks at `lease - lead` (nothing has expired yet)
/// and at `lease + margin` (only the quiet clients' state has).
fn state_lease(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    (nonce, peer, build, dir): (u64, Peer, &str, &Path),
    marks: &StateLeaseMarks,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build);
    let mut first = Boot::open(&mut rec, nonce)?;
    first.global_reclaim_complete(&mut rec, "reclaim-complete-first")?;
    let (directory, file) = super::commit_rows::locate(&mut rec, &mut |cache| first.next(cache))?;
    let places = (&directory[..], &file[..]);
    open_and_lock(
        &mut rec,
        &mut first,
        places,
        ("open-first", "lock-first", b"lease-first"),
        (0, 1),
    )?;
    let mut second = Boot::open(&mut rec, nonce ^ SECOND_HOLDER_SALT)?;
    second.global_reclaim_complete(&mut rec, "reclaim-complete-second")?;
    let second_lock = open_and_lock(
        &mut rec,
        &mut second,
        places,
        ("open-second", "lock-second", b"lease-second"),
        (2, 1),
    )?;
    let mut third = Boot::open(&mut rec, nonce ^ THIRD_HOLDER_SALT)?;
    third.global_reclaim_complete(&mut rec, "reclaim-complete-third")?;
    let third_lock = open_and_lock(
        &mut rec,
        &mut third,
        places,
        ("open-third", "lock-third", b"lease-third"),
        (4, 1),
    )?;
    let mut taker = Boot::open(&mut rec, nonce ^ TAKER_SALT)?;
    taker.global_reclaim_complete(&mut rec, "reclaim-complete-taker")?;
    let call = then(
        then(
            then(taker.next(false), &putfh(&directory)?),
            &open(taker.client, b"lease-taker")?,
        ),
        &getfh(),
    );
    let (taken_open, _) = open_result(&rec.call("open-taker", &[], 4, &call)?.reply)?;
    let mut ask = |rec: &mut Recorder<'_>,
                   (step, rows, byte): (&'static str, Rows<'_>, u64),
                   owner: &[u8]|
     -> Result<()> {
        let take = lock_new(
            (WRITE_LT, byte, 1),
            (&taken_open, 0, 0),
            (taker.client, owner),
        )?;
        exchange(rec, &mut taker, (step, rows, &file, take)).map(|_| ())
    };

    // T = 0: the lease is read, which renews only `first`'s.
    first.seq += 1;
    let lease = u64::from(read_lease(
        &mut rec,
        &first.session,
        first.seq,
        marks.lease_time,
    )?);
    ensure(lease > 2 * LEASE_LEAD, "lease too short to time")?;
    std::thread::sleep(std::time::Duration::from_secs(lease - LEASE_LEAD));
    // T = lease - lead: no client's lease has ended, so both locks still hold.
    ask(&mut rec, ("lock-early-first", marks.early, 0), b"taker-a")?;
    ask(&mut rec, ("lock-early-second", marks.early, 2), b"taker-b")?;
    first.seq += 1;
    read_lease(&mut rec, &first.session, first.seq, &[])?;
    std::thread::sleep(std::time::Duration::from_secs(LEASE_LEAD + LEASE_MARGIN));
    // T = lease + margin: `first` renewed at lease - lead and is still held; `second` and `third` lapsed.
    ask(&mut rec, ("lock-late-first", marks.renewed, 0), b"taker-c")?;
    ask(&mut rec, ("lock-late-second", marks.lapsed, 2), b"taker-d")?;
    let probe = then(
        then(third.next(false), &putfh(&file)?),
        &test_stateid(&third_lock),
    );
    step(&mut rec, "renew-after-lapse", marks.resumed, 3, &probe)?;
    let release = locku(WRITE_LT, 0, &second_lock, 2, 1);
    exchange(
        &mut rec,
        &mut second,
        ("locku-after-lapse", marks.reported, &file, release),
    )?;
    rec.finish(dir)
}

/// Rows a family attaches to the steps of `state_lease`.
#[derive(Default)]
struct StateLeaseMarks {
    lease_time: Rows<'static>,
    early: Rows<'static>,
    renewed: Rows<'static>,
    lapsed: Rows<'static>,
    resumed: Rows<'static>,
    reported: Rows<'static>,
}

/// Lease timing: the state rows (renewal, the advertised period, a lapsed client's state).
pub(crate) fn state_lease_rows(
    case: &'static str,
    streams: (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let marks = StateLeaseMarks {
        lease_time: &[L08],
        early: &[L08],
        renewed: &[L02],
        lapsed: &[L08, R02],
        resumed: &[L04],
        reported: &[R02],
    };
    state_lease(case, streams, (nonce, peer, build, dir), &marks)
}
