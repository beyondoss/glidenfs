//! LOCK on objects that are not the one file the case opened (RFC 8881 §18.10.3, §8.2.4), in a scratch
//! directory this case creates inside the export and removes again, so the fixture the paired run
//! compares before and after is unchanged. A second regular file, a symlink, a FIFO, a socket and a
//! character device are made here; files are created with mode 0600 (nfsd creates mode 0 otherwise).
use super::*;

const OP_CREATE: u32 = 6;
const OP_REMOVE: u32 = 28;
/// createtype4 (RFC 8881 §18.4.1).
const NF4BLK_CHR: u32 = 4;
const NF4DIR: u32 = 2;
const NF4LNK: u32 = 5;
const NF4SOCK: u32 = 6;
const NF4FIFO: u32 = 7;
/// mode4 is attribute 33, bit 1 of the second bitmap word.
const MODE_WORD: u32 = 0b10;
const MODE_DIR: u32 = 0o700;
const MODE_FILE: u32 = 0o600;
/// /dev/null's major and minor: a device node nfsd can create on ext4.
const NULL_DEVICE: [u32; 2] = [1, 3];
/// OPEN4_CREATE, UNCHECKED4 (RFC 8881 §18.16.1).
const OPEN4_CREATE: u32 = 1;
const UNCHECKED4: u32 = 0;
/// A range no other step of the case locks.
const FAR_OFFSET: u64 = 7_000_000;
const SCRATCH: &str = "scratch";
const CREATE_INFO: usize = 4 + 8 + 8;

fn create(kind: u32, extra: &[u32], target: Option<&str>, name: &str, mode: u32) -> Result<Call> {
    let mut call = ops(&[OP_CREATE, kind]);
    call.words(extra);
    if let Some(target) = target {
        call.opaque(target.as_bytes())?;
    }
    call.opaque(name.as_bytes())?;
    if kind == NF4LNK {
        call.words(&[0]);
    } else {
        call.words(&[2, 0, MODE_WORD, 4, mode]);
    }
    Ok(call)
}

fn remove(name: &str) -> Result<Call> {
    let mut call = ops(&[OP_REMOVE]);
    call.opaque(name.as_bytes())?;
    Ok(call)
}

/// The handle GETFH returned after PUTFH and CREATE, or nothing when the server refused the CREATE.
fn created(reply: &[u8]) -> Option<Vec<u8>> {
    let mut res = compound_results(reply).ok()?;
    res.op(53).ok()?;
    res.take(SEQUENCE_BODY).ok()?;
    res.op(OP_PUTFH).ok()?;
    res.op(OP_CREATE).ok()?;
    res.take(CREATE_INFO).ok()?;
    let words = usize::try_from(res.word().ok()?).ok()?;
    res.take(4 * words).ok()?;
    res.op(OP_GETFH).ok()?;
    Some(res.opaque(HANDLE_LIMIT).ok()?.to_vec())
}

/// OPEN of `name` for creation with mode 0600, then GETFH.
fn open_create(client: u64, name: &str) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, 0, SHARE_BOTH, 0]);
    call.quad(client);
    call.opaque(b"scratch-owner")?;
    call.words(&[OPEN4_CREATE, UNCHECKED4, 2, 0, MODE_WORD, 4, MODE_FILE, 0]);
    call.opaque(name.as_bytes())?;
    Ok(call)
}

pub(super) fn run(rec: &mut Recorder<'_>, a: &mut Client, shared: &ranges::Shared<'_>) -> Result<()> {
    let client = a.id;
    let at = |handle: &[u8], tail: Call| -> Result<Call> { Ok(then(putfh(handle)?, &tail)) };
    let new_lock = |handle: &[u8], owner: &'static [u8]| -> Result<Call> {
        at(
            handle,
            lock_new(
                (WRITE_LT, FAR_OFFSET, 1),
                (shared.open_a, 0, 0),
                (client, owner),
            )?,
        )
    };
    let reply = send(
        rec,
        a,
        "sc-mkdir",
        &[],
        3,
        &then(
            then(
                putfh(shared.directory)?,
                &create(NF4DIR, &[], None, SCRATCH, MODE_DIR)?,
            ),
            &getfh(),
        ),
    )?;
    let scratch = created_after_dir(&reply)?;

    // A directory, a symlink, a FIFO, a socket and a device are not ordinary files (§18.10.3). The open
    // stateid is a valid one of this client, so only the object's type can decide the status.
    send(
        rec,
        a,
        "lock-dir",
        &[LK_13],
        2,
        &new_lock(&scratch, b"ld")?,
    )?;
    let kinds: [(&str, &str, &[u32], Option<&str>); 4] = [
        ("sl", "sc-mk-symlink", &[], Some("data")),
        ("ff", "sc-mk-fifo", &[], None),
        ("sk", "sc-mk-socket", &[], None),
        ("cd", "sc-mk-device", &NULL_DEVICE, None),
    ];
    let mut made = Vec::new();
    for (name, step, extra, target) in kinds {
        let kind = match name {
            "sl" => NF4LNK,
            "ff" => NF4FIFO,
            "sk" => NF4SOCK,
            _ => NF4BLK_CHR,
        };
        let call = then(
            at(&scratch, create(kind, extra, target, name, MODE_FILE)?)?,
            &getfh(),
        );
        let reply = send(rec, a, step, &[], 3, &call)?;
        made.push((name, created(&reply)));
    }
    for (name, handle) in made {
        let Some(handle) = handle else { continue };
        let step = match name {
            "sl" => "lock-symlink",
            "ff" => "lock-fifo",
            "sk" => "lock-socket",
            _ => "lock-device",
        };
        let rows: Rows<'_> = if name == "sl" { &[LK_14] } else { &[LK_15] };
        send(rec, a, step, rows, 2, &new_lock(&handle, b"lo")?)?;
    }

    // A lock stateid of the case file used on another regular file: the table entry does not match the
    // current filehandle (§8.2.4).
    let call = then(
        then(putfh(&scratch)?, &open_create(a.id, "f2")?),
        &getfh(),
    );
    let reply = send(rec, a, "sc-open-f2", &[], 3, &call)?;
    let (open_f2, second) = open_result(&reply)?;
    let on_file = then(
        putfh(shared.file)?,
        &lock_new(
            (WRITE_LT, FAR_OFFSET, 1),
            (shared.open_a, 0, 0),
            (a.id, b"ls"),
        )?,
    );
    let reply = send(rec, a, "sc-lock-f1", &[], 2, &on_file)?;
    let held = lock_result(&reply, OP_LOCK)?;
    let call = at(&second, locku(WRITE_LT, 0, &held, FAR_OFFSET, 1))?;
    send(rec, a, "locku-other-file", &[LK_38], 2, &call)?;
    let call = at(&second, lock_again(WRITE_LT, FAR_OFFSET, 1, &held))?;
    send(rec, a, "lock-other-file", &[LK_38], 2, &call)?;
    let call = at(shared.file, locku(WRITE_LT, 0, &held, FAR_OFFSET, 1))?;
    send(rec, a, "sc-locku-f1", &[], 2, &call)?;

    send(
        rec,
        a,
        "sc-close-f2",
        &[],
        2,
        &at(&second, with_stateid(OP_CLOSE, &open_f2))?,
    )?;
    let at_scratch = putfh(&scratch)?;
    for (step, name) in [
        ("sc-rm-f2", "f2"),
        ("sc-rm-symlink", "sl"),
        ("sc-rm-fifo", "ff"),
        ("sc-rm-socket", "sk"),
        ("sc-rm-device", "cd"),
    ] {
        let call = then(Call(at_scratch.0.clone()), &remove(name)?);
        send(rec, a, step, &[], 2, &call)?;
    }
    let call = then(putfh(shared.directory)?, &remove(SCRATCH)?);
    send(rec, a, "sc-rmdir", &[], 2, &call)?;
    Ok(())
}

/// The handle of the directory CREATE made, from the PUTFH, CREATE, GETFH reply.
fn created_after_dir(reply: &[u8]) -> Result<Vec<u8>> {
    created(reply).ok_or_else(|| "the scratch directory was not created".to_string())
}
