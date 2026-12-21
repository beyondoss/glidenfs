//! Rows added in round 5: lock-owner namespaces, seqids across two open-owners, CLOSE with locks left,
//! access modes of lock stateids, advisory locks, the end of the lock range, a client that restarts
//! (RFC 8881 §9.1.1, §9.4, §9.5, §18.2.3, §18.10.3, §18.35.4) and SECINFO (§18.29.3). Every step uses
//! lock-owners and ranges no other step touches, so the earlier rows of the case keep their meaning.
use super::super::evidence::exchange_id_as;
use super::super::io_recovery_rows::{ANONYMOUS, Claim, open_read, opened, read, write};
use super::ranges::Shared;
use super::*;

const OP_GETATTR: u32 = 9;
const OP_SECINFO: u32 = 33;
const OFFSET_NAMES: u64 = 2000;
const OFFSET_NOCHANGE: u64 = 2100;
const OFFSET_OPENS: u64 = 2200;
const OFFSET_RESTART: u64 = 2500;
const LEN: u64 = 10;
/// stable_how4 FILE_SYNC4 (RFC 8881 §18.32.1).
const FILE_SYNC: u32 = 2;
/// The all-ones "other" and seqid: the READ bypass stateid (RFC 8881 §8.2.3).
const BYPASS: StateId = [0xff; 16];
const RESTART_SALT: u64 = 0x3300_0033;
const NEW_VERIFIER: u64 = 0xff;
/// A name the pseudo-root of every export lacks.
const ABSENT_NAME: &str = "no-such-tenant";
/// attribute 1, `type`, in the first word of a bitmap.
const TYPE_BITMAP: u32 = 0b10;
/// The bytes a case writes into its own scratch file.
const SCRATCH_BYTES: &[u8] = b"gfs!";

fn on_file(file: &[u8], tail: Call) -> Result<Call> {
    Ok(then(putfh(file)?, &tail))
}

fn current(id: &StateId) -> StateId {
    with_seqid(id, 0)
}

pub(super) fn run(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    shared: &Shared<'_>,
) -> Result<()> {
    names(rec, (a, b), shared)?;
    no_change(rec, a, shared)?;
    two_open_owners(rec, (a, b), shared)
}

/// A lock-owner named like an open-owner, and another client's lock-owner with the same bytes
/// (RFC 8881 §9.1.1).
fn names(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    shared: &Shared<'_>,
) -> Result<()> {
    // "oa" is A's open-owner; as a lock-owner it is a different owner.
    let call = on_file(
        shared.file,
        lock_new(
            (WRITE_LT, OFFSET_NAMES, LEN),
            (shared.open_a, 0, 0),
            (a.id, b"oa"),
        )?,
    )?;
    let reply = send(
        rec,
        a,
        "lk61-a-lock-owner-named-as-open-owner",
        &[LK_61],
        2,
        &call,
    )?;
    let held = lock_result(&reply, OP_LOCK)?;
    // B's lock-owner with the same bytes is another owner of another client: A's lock is a conflict.
    let call = on_file(
        shared.file,
        lock_new(
            (WRITE_LT, OFFSET_NAMES, LEN),
            (shared.open_b, 0, 0),
            (b.id, b"oa"),
        )?,
    )?;
    send(rec, b, "lk61-b-same-bytes-denied", &[LK_61], 2, &call)?;
    let call = on_file(shared.file, locku(WRITE_LT, 0, &held, OFFSET_NAMES, LEN))?;
    send(rec, a, "lk61-a-release", &[], 2, &call)?;
    Ok(())
}

/// A LOCK that changes no byte: the seqid stays or advances by one (RFC 8881 §9.4).
fn no_change(rec: &mut Recorder<'_>, a: &mut Client, shared: &Shared<'_>) -> Result<()> {
    let call = on_file(
        shared.file,
        lock_new(
            (WRITE_LT, OFFSET_NOCHANGE, LEN),
            (shared.open_a, 0, 0),
            (a.id, b"x31"),
        )?,
    )?;
    let reply = send(rec, a, "lk31-lock", &[], 2, &call)?;
    let held = lock_result(&reply, OP_LOCK)?;
    let call = on_file(
        shared.file,
        lock_again(WRITE_LT, OFFSET_NOCHANGE, LEN, &held),
    )?;
    let reply = send(rec, a, "lk31-lock-again", &[LK_31], 2, &call)?;
    let held = lock_result(&reply, OP_LOCK)?;
    let call = on_file(shared.file, locku(WRITE_LT, 0, &held, OFFSET_NOCHANGE, LEN))?;
    send(rec, a, "lk31-release", &[], 2, &call)?;
    Ok(())
}

/// One lock-owner locks through the OPEN stateids of two open-owners, then CLOSEs the first open
/// (RFC 8881 §9.5, §18.2.3).
fn two_open_owners(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    shared: &Shared<'_>,
) -> Result<()> {
    let mut open_as = |step: &'static str, owner: &[u8]| -> Result<StateId> {
        let call = then(
            then(putfh(shared.directory)?, &open(a.id, owner)?),
            &getfh(),
        );
        let reply = send(rec, a, step, &[], 3, &call)?;
        Ok(open_result(&reply)?.0)
    };
    let first_open = open_as("lk34-open-first", b"o34a")?;
    let second_open = open_as("lk34-open-second", b"o34b")?;
    let call = on_file(
        shared.file,
        lock_new(
            (WRITE_LT, OFFSET_OPENS, LEN),
            (&first_open, 0, 0),
            (a.id, b"x34"),
        )?,
    )?;
    let reply = send(rec, a, "lk34-lock-first", &[LK_34], 2, &call)?;
    let held_first = lock_result(&reply, OP_LOCK)?;
    let call = on_file(
        shared.file,
        lock_new(
            (WRITE_LT, OFFSET_OPENS + LEN, LEN),
            (&second_open, 0, 0),
            (a.id, b"x34"),
        )?,
    )?;
    let reply = send(rec, a, "lk34-lock-second", &[LK_34], 2, &call)?;
    let held_second = lock_result(&reply, OP_LOCK)?;
    // The first lock stateid, at the seqid it was returned with: still current unless the second LOCK
    // went through that same stateid.
    let call = on_file(
        shared.file,
        lock_again(WRITE_LT, OFFSET_OPENS, LEN, &held_first),
    )?;
    send(rec, a, "lk34-first-stateid-again", &[LK_34], 2, &call)?;

    let call = on_file(shared.file, with_stateid(OP_CLOSE, &first_open))?;
    send(rec, a, "lk45-close-first-open", &[LK_45], 2, &call)?;
    let call = on_file(
        shared.file,
        lockt(WRITE_LT, OFFSET_OPENS, LEN, b.id, b"lb")?,
    )?;
    send(rec, b, "lk45-b-first-range", &[LK_45], 2, &call)?;

    // Release what this section holds; the statuses are not rows.
    let call = on_file(
        shared.file,
        locku(WRITE_LT, 0, &current(&held_second), OFFSET_OPENS + LEN, LEN),
    )?;
    send(rec, a, "lk34-release-second", &[], 2, &call)?;
    let call = on_file(shared.file, with_stateid(OP_CLOSE, &second_open))?;
    send(rec, a, "lk34-close-second", &[], 2, &call)?;
    Ok(())
}

/// A finite lock that ends at byte 2^64-2 does not lock byte 2^64-1 (RFC 8881 §18.10.3).
fn end_of_range(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    (file, open): (&[u8], &StateId),
) -> Result<()> {
    let call = on_file(
        file,
        lock_new((WRITE_LT, 0, LEN), (open, 0, 0), (a.id, b"x65"))?,
    )?;
    let reply = send(rec, a, "lk65-lock-start", &[], 2, &call)?;
    let held = lock_result(&reply, OP_LOCK)?;
    let call = on_file(file, lock_again(WRITE_LT, LEN, EOF - LEN, &held))?;
    let reply = send(rec, a, "lk65-lock-rest", &[], 2, &call)?;
    let held = lock_result(&reply, OP_LOCK)?;
    let call = on_file(file, lockt(READ_LT, 0, 1, b.id, b"lb")?)?;
    send(rec, b, "lk65-b-denied", &[LK_65], 2, &call)?;
    let call = on_file(file, lockt(WRITE_LT, EOF, EOF, b.id, b"lb")?)?;
    send(rec, b, "lk65-b-last-byte", &[LK_65], 2, &call)?;
    let call = on_file(file, locku(WRITE_LT, 0, &held, 0, EOF))?;
    send(rec, a, "lk65-release", &[], 2, &call)?;
    Ok(())
}

/// SECINFO in the pseudo-root consumes the current filehandle, and finds no name of another tenant
/// (RFC 8881 §18.29.3).
pub(super) fn secinfo(rec: &mut Recorder<'_>, a: &mut Client) -> Result<()> {
    let name = |name: &str| -> Result<Call> {
        let mut call = ops(&[OP_SECINFO]);
        call.opaque(name.as_bytes())?;
        Ok(call)
    };
    let call = then(then(ops(&[OP_PUTROOTFH]), &name("v000")?), &getfh());
    send(rec, a, "ti09-secinfo-consumes-fh", &[TI_09], 3, &call)?;
    let call = then(ops(&[OP_PUTROOTFH]), &name(ABSENT_NAME)?);
    send(rec, a, "ti10-secinfo-absent-name", &[TI_10], 2, &call)?;
    Ok(())
}

/// The special stateids are not tied to a client or a file (RFC 8881 §8.2.3).
pub(super) fn specials(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    file: &[u8],
) -> Result<()> {
    let call = on_file(file, read(&ANONYMOUS, 0, 1))?;
    send(rec, a, "ti35-a-anonymous-read", &[TI_35], 2, &call)?;
    send(rec, b, "ti35-b-anonymous-read", &[TI_35], 2, &call)?;
    let call = on_file(file, read(&BYPASS, 0, 1))?;
    send(rec, a, "ti35-a-bypass-read", &[TI_35], 2, &call)?;
    Ok(())
}

/// Locks held through a file only the case's scratch directory knows (RFC 8881 §9.1.2, §18.10.4): an
/// advisory lock gates no READ or WRITE, and a lock stateid has the access mode of its open.
pub(super) fn access_modes(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    (scratch, file, open_rw): (&[u8], &[u8], &StateId),
) -> Result<()> {
    let call = on_file(
        file,
        lock_new((WRITE_LT, 0, LEN), (open_rw, 0, 0), (a.id, b"adv"))?,
    )?;
    let reply = send(rec, a, "lk59-a-write-lock", &[], 2, &call)?;
    let held = lock_result(&reply, OP_LOCK)?;
    // B holds no lock and no open: its anonymous WRITE and READ meet A's WRITE lock.
    let put = write(&ANONYMOUS, 0, FILE_SYNC, SCRATCH_BYTES)?;
    send(
        rec,
        b,
        "lk59-b-write-over-lock",
        &[LK_59],
        2,
        &on_file(file, put)?,
    )?;
    let call = on_file(file, read(&ANONYMOUS, 0, 1))?;
    send(rec, b, "lk59-b-read-over-lock", &[LK_59], 2, &call)?;
    // A's lock stateid has the access mode of the read-write open behind it.
    let put = write(&held, 0, FILE_SYNC, SCRATCH_BYTES)?;
    send(
        rec,
        a,
        "lk60-write-with-rw-lock",
        &[LK_60],
        2,
        &on_file(file, put)?,
    )?;

    // A read-only open of the same file: its lock stateid cannot write, and it cannot take a WRITE lock.
    let call = then(putfh(scratch)?, &open_read(a.id, Claim::Null("f2"))?);
    let reply = send(rec, a, "lk60-open-read-only", &[], 2, &call)?;
    let open_ro = opened(&reply)?;
    let call = on_file(
        file,
        lock_new((READ_LT, LEN, LEN), (&open_ro, 0, 0), (a.id, b"ro1"))?,
    )?;
    let reply = send(rec, a, "lk60-read-lock-on-read-open", &[], 2, &call)?;
    let held_ro = lock_result(&reply, OP_LOCK)?;
    let call = on_file(
        file,
        lock_new((WRITE_LT, 2 * LEN, LEN), (&open_ro, 0, 0), (a.id, b"ro2"))?,
    )?;
    send(rec, a, "lk42-write-lock-on-read-open", &[LK_42], 2, &call)?;
    let put = write(&held_ro, 0, FILE_SYNC, SCRATCH_BYTES)?;
    send(
        rec,
        a,
        "lk60-write-with-read-lock",
        &[LK_60],
        2,
        &on_file(file, put)?,
    )?;
    let call = on_file(file, read(&held_ro, 0, 1))?;
    send(rec, a, "lk60-read-with-read-lock", &[LK_60], 2, &call)?;

    // Release what this section holds; the statuses are not rows.
    let call = on_file(file, locku(READ_LT, 0, &held_ro, LEN, LEN))?;
    send(rec, a, "lk60-release-read-lock", &[], 2, &call)?;
    let call = on_file(file, with_stateid(OP_CLOSE, &open_ro))?;
    send(rec, a, "lk60-close-read-only", &[], 2, &call)?;
    let call = on_file(file, locku(WRITE_LT, 0, &current(&held), 0, LEN))?;
    send(rec, a, "lk59-release", &[], 2, &call)?;
    end_of_range(rec, (a, b), (file, open_rw))
}

/// The handle of a removed file: PUTFH answers STALE, so neither GETATTR nor LOCK runs (RFC 8881
/// §4.2.3).
pub(super) fn removed_file(
    rec: &mut Recorder<'_>,
    a: &mut Client,
    (file, open): (&[u8], &StateId),
) -> Result<()> {
    let mut attributes = ops(&[OP_GETATTR]);
    attributes.words(&[1, TYPE_BITMAP]);
    send(
        rec,
        a,
        "ti07-removed-handle",
        &[TI_07],
        2,
        &on_file(file, attributes)?,
    )?;
    let call = on_file(
        file,
        lock_new((WRITE_LT, 0, LEN), (open, 0, 0), (a.id, b"gone"))?,
    )?;
    send(rec, a, "lk63-lock-removed-handle", &[LK_63], 2, &call)?;
    Ok(())
}

/// A client that restarts and confirms its new client id: the old incarnation's locks are released and
/// its session is gone (RFC 8881 §18.35.4 case 5).
pub(super) fn restarted_client(
    rec: &mut Recorder<'_>,
    (b, nonce): (&mut Client, u64),
    shared: &Shared<'_>,
) -> Result<()> {
    let owner = nonce ^ RESTART_SALT;
    let sent = rec.call("ti33-exchange-id", &[], 1, &exchange_id_as(owner, owner)?)?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    let (id, first) = (res.quad()?, res.word()?);
    let sent = rec.call("ti33-create-session", &[], 1, &create_session(id, first))?;
    let mut res = compound_results(&sent.reply)?;
    res.op(43)?;
    let mut old = Client {
        id,
        session: res.fixed()?,
        seq: 0,
    };
    reclaim_complete(rec, &mut old, "ti33-reclaim")?;
    let call = then(
        then(putfh(shared.directory)?, &open(old.id, b"ox")?),
        &getfh(),
    );
    let reply = send(rec, &mut old, "ti33-open", &[], 3, &call)?;
    let (open_old, _) = open_result(&reply)?;
    let call = on_file(
        shared.file,
        lock_new(
            (WRITE_LT, OFFSET_RESTART, LEN),
            (&open_old, 0, 0),
            (old.id, b"lx"),
        )?,
    )?;
    send(rec, &mut old, "ti33-lock", &[], 2, &call)?;
    let probe = on_file(
        shared.file,
        lockt(WRITE_LT, OFFSET_RESTART, LEN, b.id, b"lb")?,
    )?;
    send(rec, b, "ti33-b-before", &[TI_33], 2, &probe)?;

    // The same owner with another verifier: a new incarnation, not yet confirmed (the old one lives).
    let sent = rec.call(
        "ti33-exchange-id-restart",
        &[],
        1,
        &exchange_id_as(owner, owner ^ NEW_VERIFIER)?,
    )?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    let (new_id, new_first) = (res.quad()?, res.word()?);
    let call = old.next();
    rec.call("ti33-old-session-before-confirm", &[TI_33], 1, &call)?;
    rec.call(
        "ti33-create-session-restart",
        &[],
        1,
        &create_session(new_id, new_first),
    )?;
    send(rec, b, "ti33-b-after", &[TI_33], 2, &probe)?;
    let call = old.next();
    rec.call("ti33-old-session-after-confirm", &[TI_33], 1, &call)?;
    Ok(())
}
