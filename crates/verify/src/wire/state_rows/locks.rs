//! Lock stateids (RFC 8881 §8.2.4, §18.38.3, §18.48.3): which operations take them, that they outlive LOCKU,
//! and that FREE_STATEID ends them. verify/evidence/locking.toml covers the same sentences for the LK rows
//! on LOCKU, LOCK, CLOSE and TEST_STATEID; these steps add READ, WRITE, OPEN_DOWNGRADE and the second FREE.
use super::*;

const WRITE_LT: u32 = 2;
const LOCK_LENGTH: u64 = 10;

fn lock_new(open_id: &Stateid, client: u64, owner: &[u8]) -> Result<Call> {
    let mut call = ops(&[OP_LOCK, WRITE_LT, 0]);
    call.quad(0);
    call.quad(LOCK_LENGTH);
    call.words(&[1, 0]); // new lock owner, open_seqid
    call.0.extend_from_slice(open_id);
    call.words(&[0]); // lock_seqid
    call.quad(client);
    call.opaque(owner)?;
    Ok(call)
}

/// LOCK of more bytes under an existing lock stateid.
fn lock_again(held: &Stateid) -> Call {
    let mut call = ops(&[OP_LOCK, WRITE_LT, 0]);
    call.quad(LOCK_LENGTH * 2);
    call.quad(1);
    call.words(&[0]);
    call.0.extend_from_slice(held);
    call.words(&[0]);
    call
}

fn locku(held: &Stateid) -> Call {
    let mut call = ops(&[OP_LOCKU, WRITE_LT, 0]);
    call.0.extend_from_slice(held);
    call.quad(0);
    call.quad(LOCK_LENGTH);
    call
}

/// A lock on the file under `open_a`, taken and released, then freed, with the operations that name the
/// stateid at each stage. Closes `open_a` at the end.
pub(super) fn run(
    rec: &mut Recorder<'_>,
    a: &mut Client,
    handles: &Handles<'_>,
    open_a: &Stateid,
) -> Result<()> {
    let call = at_file(handles, &lock_new(open_a, a.id, b"xl")?)?;
    let reply = send(rec, a, "lk-lock", &[], 2, &call)?;
    let held = result_stateid(&reply, &[22], OP_LOCK)?;

    // Open and lock stateids are both testable, a bad one does not end the COMPOUND (§18.48.3), and either
    // kind is accepted for I/O (§8.2.5).
    send(
        rec,
        a,
        "lk-test-both",
        &[T05],
        1,
        &test_stateids(&[*open_a, held])?,
    )?;
    let call = then(
        then(putfh(handles.file)?, &test_stateids(&[bogus(1), *open_a])?),
        &getfh(),
    );
    send(rec, a, "lk-test-then-op", &[T04], 3, &call)?;
    let call = at_file(handles, &read(&held))?;
    send(rec, a, "lk-read-lock", &[S28], 2, &call)?;

    // A stateid of the wrong type is BAD_STATEID for the operation, though TEST_STATEID accepts it (§8.2.4).
    let call = at_file(handles, &close(0, &held))?;
    send(rec, a, "lk-close-lock", &[S25], 2, &call)?;
    let call = at_file(handles, &downgrade(&held, 0, ACCESS_READ, DENY_NONE))?;
    send(rec, a, "lk-downgrade-lock", &[S25], 2, &call)?;
    let call = at_file(handles, &locku(open_a))?;
    send(rec, a, "lk-locku-open", &[S25], 2, &call)?;
    // The type is checked before the seqid: an old open stateid in LOCKU is BAD_STATEID, not OLD_STATEID.
    let old_open = with_seqid(open_a, 1);
    let call = at_file(handles, &locku(&old_open))?;
    send(rec, a, "s24-wrong-type-old-seqid", &[S24], 2, &call)?;

    // Held locks: FREE_STATEID refuses and the stateid stays (§18.38.3).
    let call = at_file(handles, &free(&held))?;
    send(rec, a, "lk-free-held", &[F04], 2, &call)?;
    send(rec, a, "lk-test-held", &[F04], 1, &test_stateids(&[held])?)?;
    // LOCKU releases every byte; the stateid remains valid while the open stays (§8.2.4), then it is freed.
    let call = at_file(handles, &locku(&held))?;
    let reply = send(rec, a, "lk-locku", &[], 2, &call)?;
    let released = result_stateid(&reply, &[22], OP_LOCKU)?;
    let call = test_stateids(&[released])?;
    send(rec, a, "lk-test-released", &[S22], 1, &call)?;
    let call = at_file(handles, &free(&released))?;
    send(rec, a, "lk-free", &[F03, F14, F02], 2, &call)?;

    // After a successful FREE_STATEID every use of the stateid is BAD_STATEID (§18.38.3).
    let freed = [
        ("lk-freed-test", test_stateids(&[released])?, false),
        ("lk-freed-locku", locku(&released), true),
        ("lk-freed-lock", lock_again(&released), true),
        ("lk-freed-read", read(&released), true),
        ("lk-freed-write", write(&released, b"")?, true),
        ("lk-freed-close", close(0, &released), true),
        ("lk-freed-free", free(&released), true),
    ];
    for (name, tail, needs_file) in freed {
        if needs_file {
            send(rec, a, name, &[F10], 2, &at_file(handles, &tail)?)?;
        } else {
            send(rec, a, name, &[F10], 1, &tail)?;
        }
    }
    // FREE_STATEID takes a stateid and returns none: (1, 0) there is the stateid the COMPOUND last returned, and
    // the current stateid is not changed (RFC 8881 §8.2.3, §16.2.3.1.2). LOCKU returns the lock stateid, which
    // the same COMPOUND then frees through (1, 0); an OPEN's stateid, freed the same way, is still held.
    let call = at_file(handles, &lock_new(open_a, a.id, b"xm")?)?;
    let reply = send(rec, a, "lk-lock-current", &[], 2, &call)?;
    let again = result_stateid(&reply, &[22], OP_LOCK)?;
    let tail = then(locku(&again), &free(&super::shares::CURRENT));
    send(
        rec,
        a,
        "lk-free-current-lock",
        &[F13],
        3,
        &at_file(handles, &tail)?,
    )?;
    let sg = Open {
        seqid: 0,
        access: ACCESS_READ,
        deny: DENY_NONE,
        clientid: a.id,
        owner: "sg",
        claim: Claim::Fh,
    };
    let tail = then(open(&sg)?, &free(&super::shares::CURRENT));
    let reply = send(
        rec,
        a,
        "lk-free-current-open",
        &[F13],
        3,
        &at_file(handles, &tail)?,
    )?;
    let sg_open = result_stateid(&reply, &[22], OP_OPEN)?;
    let call = at_file(handles, &close(0, &with_seqid(&sg_open, 0)))?;
    send(rec, a, "lk-close-sg", &[], 2, &call)?;

    let call = at_file(handles, &close(0, open_a))?;
    send(rec, a, "lk-close-open", &[], 2, &call)?;
    Ok(())
}
