//! Conflicts between two clients, upgrade and downgrade, a LOCKU inside a range, and one lock-owner
//! locking through two opens (RFC 8881 §9.2, §9.3, §9.5, §18.10, §18.12). Every step uses lock-owners
//! and ranges no other step touches, so the earlier rows of the case keep their meaning.
use super::*;

const OFFSET_CONFLICT: u64 = 1000;
const OFFSET_SPLIT: u64 = 1100;
const OFFSET_TWO_OPENS: u64 = 1200;
const LEN: u64 = 10;
const SPLIT_LEN: u64 = 30;

/// What the case needs of the two clients and the file they share.
pub(super) struct Shared<'a> {
    pub(super) open_a: &'a StateId,
    pub(super) open_b: &'a StateId,
    pub(super) file: &'a [u8],
    pub(super) directory: &'a [u8],
}

fn on_file(file: &[u8], tail: Call) -> Result<Call> {
    Ok(then(putfh(file)?, &tail))
}

/// The same lock stateid with seqid 0, which names the current one (RFC 8881 §8.2.2).
fn current(id: &StateId) -> StateId {
    with_seqid(id, 0)
}

pub(super) fn run(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    shared: &Shared<'_>,
) -> Result<()> {
    let file = shared.file;
    conflicts(rec, (a, b), shared)?;
    split(rec, (a, b), shared)?;
    two_opens(rec, (a, b), shared)
}

/// A WRITE lock of A against B, then upgrade and downgrade of the same range.
fn conflicts(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    shared: &Shared<'_>,
) -> Result<()> {
    let file = shared.file;
    let call = on_file(
        file,
        lock_new(
            (WRITE_LT, OFFSET_CONFLICT, LEN),
            (shared.open_a, 0, 0),
            (a.id, b"ra"),
        )?,
    )?;
    let reply = send(rec, a, "rg-a-write", &[], 2, &call)?;
    let held_a = lock_result(&reply, OP_LOCK)?;

    let inside = OFFSET_CONFLICT + LEN / 2;
    let call = on_file(file, lockt(READ_LT, inside, LEN, b.id, b"rb")?)?;
    send(rec, b, "rg-b-read-vs-write", &[LK_18], 2, &call)?;
    let after = OFFSET_CONFLICT + LEN;
    let call = on_file(
        file,
        lock_new(
            (WRITE_LT, after, LEN),
            (shared.open_b, 0, 0),
            (b.id, b"rb"),
        )?,
    )?;
    let reply = send(rec, b, "rg-b-adjacent", &[LK_18], 2, &call)?;
    let held_b = lock_result(&reply, OP_LOCK)?;
    let call = on_file(file, lock_again(WRITE_LT, inside, LEN, &held_b))?;
    send(rec, b, "rg-b-overlap", &[LK_18], 2, &call)?;

    // Downgrade WRITE to READ: the range is shared, no longer exclusive.
    let call = on_file(
        file,
        lock_again(READ_LT, OFFSET_CONFLICT, LEN, &current(&held_a)),
    )?;
    send(rec, a, "rg-a-downgrade", &[LK_23], 2, &call)?;
    let call = on_file(file, lockt(READ_LT, OFFSET_CONFLICT, LEN, b.id, b"rb")?)?;
    send(rec, b, "rg-b-read-after-downgrade", &[LK_23], 2, &call)?;
    let call = on_file(file, lockt(WRITE_LT, OFFSET_CONFLICT, LEN, b.id, b"rb")?)?;
    send(rec, b, "rg-b-write-after-downgrade", &[LK_23], 2, &call)?;

    // Upgrade READ to WRITE with no other holder succeeds; with another READ holder it is denied.
    let call = on_file(
        file,
        lock_again(WRITE_LT, OFFSET_CONFLICT, LEN, &current(&held_a)),
    )?;
    send(rec, a, "rg-a-upgrade", &[LK_23], 2, &call)?;
    let call = on_file(file, lockt(READ_LT, OFFSET_CONFLICT, LEN, b.id, b"rb")?)?;
    send(rec, b, "rg-b-read-after-upgrade", &[LK_23], 2, &call)?;
    let call = on_file(
        file,
        lock_again(READ_LT, OFFSET_CONFLICT, LEN, &current(&held_a)),
    )?;
    send(rec, a, "rg-a-downgrade-again", &[], 2, &call)?;
    let call = on_file(
        file,
        lock_again(READ_LT, OFFSET_CONFLICT, LEN, &current(&held_b)),
    )?;
    send(rec, b, "rg-b-read-shared", &[LK_18], 2, &call)?;
    let call = on_file(
        file,
        lock_again(WRITE_LT, OFFSET_CONFLICT, LEN, &current(&held_a)),
    )?;
    send(rec, a, "rg-a-upgrade-denied", &[LK_23], 2, &call)?;

    // Release what this section holds.
    let call = on_file(
        file,
        locku(READ_LT, 0, &current(&held_a), OFFSET_CONFLICT, LEN),
    )?;
    send(rec, a, "rg-a-release", &[], 2, &call)?;
    let call = on_file(
        file,
        locku(READ_LT, 0, &current(&held_b), OFFSET_CONFLICT, 2 * LEN),
    )?;
    send(rec, b, "rg-b-release", &[], 2, &call)?;
    Ok(())
}

/// LOCKU of the middle of a range leaves both ends locked.
fn split(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    shared: &Shared<'_>,
) -> Result<()> {
    let file = shared.file;
    let call = on_file(
        file,
        lock_new(
            (WRITE_LT, OFFSET_SPLIT, SPLIT_LEN),
            (shared.open_a, 0, 0),
            (a.id, b"rs"),
        )?,
    )?;
    let reply = send(rec, a, "rg-split-lock", &[], 2, &call)?;
    let held = lock_result(&reply, OP_LOCK)?;
    let middle = OFFSET_SPLIT + SPLIT_LEN / 3;
    let call = on_file(file, locku(WRITE_LT, 0, &held, middle, SPLIT_LEN / 3))?;
    send(rec, a, "rg-split-locku", &[LK_25], 2, &call)?;
    for (name, offset) in [
        ("rg-split-low", OFFSET_SPLIT),
        ("rg-split-middle", middle),
        ("rg-split-high", OFFSET_SPLIT + 2 * (SPLIT_LEN / 3)),
    ] {
        let call = on_file(
            file,
            lockt(WRITE_LT, offset, SPLIT_LEN / 3, b.id, b"rb")?,
        )?;
        send(rec, b, name, &[LK_25], 2, &call)?;
    }
    Ok(())
}

/// One lock-owner locks through two opens of two open-owners: the last change wins whichever stateid
/// carried it (RFC 8881 §9.5).
fn two_opens(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    shared: &Shared<'_>,
) -> Result<()> {
    let file = shared.file;
    let call = then(
        then(putfh(shared.directory)?, &open(a.id, b"oa2")?),
        &getfh(),
    );
    let reply = send(rec, a, "rg-open-second", &[], 3, &call)?;
    let (open_two, _) = open_result(&reply)?;
    let call = on_file(
        file,
        lock_new(
            (WRITE_LT, OFFSET_TWO_OPENS, LEN),
            (shared.open_a, 0, 0),
            (a.id, b"rm"),
        )?,
    )?;
    send(rec, a, "rg-via-first", &[], 2, &call)?;
    let call = on_file(
        file,
        lock_new(
            (WRITE_LT, OFFSET_TWO_OPENS + LEN, LEN),
            (&open_two, 0, 0),
            (a.id, b"rm"),
        )?,
    )?;
    let reply = send(rec, a, "rg-via-second", &[LK_33], 2, &call)?;
    let held = lock_result(&reply, OP_LOCK)?;
    let call = on_file(
        file,
        locku(WRITE_LT, 0, &current(&held), OFFSET_TWO_OPENS, LEN),
    )?;
    send(rec, a, "rg-unlock-first-range", &[LK_33], 2, &call)?;
    let call = on_file(file, lockt(WRITE_LT, OFFSET_TWO_OPENS, LEN, b.id, b"rb")?)?;
    send(rec, b, "rg-b-first-range", &[LK_33], 2, &call)?;
    let call = on_file(
        file,
        lockt(WRITE_LT, OFFSET_TWO_OPENS + LEN, LEN, b.id, b"rb")?,
    )?;
    send(rec, b, "rg-b-second-range", &[LK_33], 2, &call)?;
    let call = on_file(
        file,
        locku(
            WRITE_LT,
            0,
            &current(&held),
            OFFSET_TWO_OPENS + LEN,
            LEN,
        ),
    )?;
    send(rec, a, "rg-unlock-second-range", &[], 2, &call)?;
    let call = on_file(file, with_stateid(OP_CLOSE, &open_two))?;
    send(rec, a, "rg-close-second", &[], 2, &call)?;
    Ok(())
}
