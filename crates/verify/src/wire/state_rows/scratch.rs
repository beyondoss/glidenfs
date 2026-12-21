//! OPEN with creation (RFC 8881 §18.16.3), in a scratch directory that this case creates inside the export
//! and removes again, so the fixture the paired run compares before and after is unchanged. Everything
//! else the case does stays read-only.
use super::*;
use crate::wire::locking_rows::open_result;

const NF4DIR: u32 = 2;
const MODE_WORD: u32 = 0b10;
const MODE_RWX_OWNER: u32 = 0o700;
const FATTR4_MODE_BYTES: u32 = 4;
const EXISTING_FILE: &str = "f";
const NEW_FILE: &str = "g";
const HELLO: &[u8] = b"hello";
const EXCL41_FILE: &str = "x41";
const EXCL4_FILE: &str = "x4";
/// Two createverf values (RFC 8881 §18.16.1): the one the file is created with and one it does not match.
const VERIFIER: u64 = 0x0123_4567_89ab_cdef;
const OTHER_VERIFIER: u64 = 0xfedc_ba98_7654_3210;

/// Which exclusive createmode4 a loop iteration uses.
#[derive(Clone, Copy)]
enum ModeFor {
    Exclusive,
    Exclusive41,
}

impl ModeFor {
    fn create(self, verifier: u64) -> Create {
        match self {
            Self::Exclusive => Create::Exclusive(verifier),
            Self::Exclusive41 => Create::Exclusive41(verifier),
        }
    }
}

pub(super) fn create_dir(name: &str) -> Result<Call> {
    let mut call = ops(&[OP_CREATE, NF4DIR]);
    call.opaque(name.as_bytes())?;
    call.words(&[2, 0, MODE_WORD, FATTR4_MODE_BYTES, MODE_RWX_OWNER]);
    Ok(call)
}

pub(super) fn named(op: u32, name: &str) -> Result<Call> {
    let mut call = ops(&[op]);
    call.opaque(name.as_bytes())?;
    Ok(call)
}

fn getattr_size() -> Call {
    let mut call = ops(&[OP_GETATTR, 1]);
    call.words(&[FATTR4_SIZE_WORD]);
    call
}

fn open_in(client: &Client, how: &Create, claim: Claim<'_>, access: u32) -> Result<Call> {
    let args = Open {
        seqid: 0,
        access,
        deny: DENY_NONE,
        clientid: client.id,
        owner: "sc",
        claim,
    };
    open_how(&args, how)
}

pub(super) fn run(rec: &mut Recorder<'_>, a: &mut Client, handles: &Handles<'_>) -> Result<()> {
    let call = then(putfh(handles.directory)?, &create_dir(SCRATCH)?);
    send(rec, a, "scr-mkdir", &[], 2, &call)?;
    let call = then(then(putfh(handles.directory)?, &lookup(SCRATCH)?), &getfh());
    let reply = send(rec, a, "scr-lookup", &[O03], 3, &call)?;
    let scratch = handle_after(&reply, &[22, OP_LOOKUP])?;
    let in_scratch = |tail: &Call| -> Result<Call> { Ok(then(putfh(&scratch)?, tail)) };

    // CREATE is only valid with a name claim (§18.16.3).
    let tail = open_in(a, &Create::Unchecked, Claim::Fh, ACCESS_BOTH)?;
    send(
        rec,
        a,
        "scr-create-claim-fh",
        &[O02],
        2,
        &in_scratch(&tail)?,
    )?;

    // The first UNCHECKED4 creates; the current filehandle is then the file's (§18.16.3).
    let tail = then(
        open_in(
            a,
            &Create::Unchecked,
            Claim::Null(EXISTING_FILE),
            ACCESS_BOTH,
        )?,
        &getfh(),
    );
    let reply = send(rec, a, "scr-create", &[O03, O05], 3, &in_scratch(&tail)?)?;
    let (created, file) = open_result(&reply)?;
    let call = then(putfh(&file)?, &write(&created, HELLO)?);
    send(rec, a, "scr-write", &[], 2, &call)?;
    let call = then(putfh(&file)?, &close(0, &created));
    send(rec, a, "scr-close", &[], 2, &call)?;

    // UNCHECKED4 on an existing file is no error and leaves it alone; with size 0 it truncates (§18.16.3).
    let name = Claim::Null(EXISTING_FILE);
    let tail = then(
        open_in(a, &Create::Unchecked, name, ACCESS_BOTH)?,
        &then(getfh(), &getattr_size()),
    );
    let reply = send(rec, a, "scr-open-existing", &[O05], 4, &in_scratch(&tail)?)?;
    let (kept, _) = open_result(&reply)?;
    let name = Claim::Null(EXISTING_FILE);
    let tail = then(
        open_in(a, &Create::Truncate, name, ACCESS_BOTH)?,
        &then(getfh(), &getattr_size()),
    );
    send(rec, a, "scr-truncate", &[O05], 4, &in_scratch(&tail)?)?;
    let call = then(putfh(&file)?, &close(0, &kept));
    send(rec, a, "scr-close-existing", &[], 2, &call)?;

    // GUARDED4 refuses an existing name and otherwise creates like UNCHECKED4.
    let name = Claim::Null(EXISTING_FILE);
    let tail = open_in(a, &Create::Guarded, name, ACCESS_BOTH)?;
    send(
        rec,
        a,
        "scr-guarded-existing",
        &[O06],
        2,
        &in_scratch(&tail)?,
    )?;
    let tail = then(
        open_in(a, &Create::Guarded, Claim::Null(NEW_FILE), ACCESS_BOTH)?,
        &getfh(),
    );
    let reply = send(rec, a, "scr-guarded-new", &[O06], 3, &in_scratch(&tail)?)?;
    let (guarded, guarded_file) = open_result(&reply)?;
    let call = then(putfh(&guarded_file)?, &close(0, &guarded));
    send(rec, a, "scr-close-guarded", &[], 2, &call)?;

    // Exclusive creation (§18.16.3-4): the first OPEN creates and stores the verifier, the same verifier again
    // uses the existing file, another verifier is EXIST. Both modes, one name each.
    for (mode, file_name, [create, retry, other]) in [
        (
            ModeFor::Exclusive41,
            EXCL41_FILE,
            ["scr-excl41-create", "scr-excl41-retry", "scr-excl41-other"],
        ),
        (
            ModeFor::Exclusive,
            EXCL4_FILE,
            ["scr-excl4-create", "scr-excl4-retry", "scr-excl4-other"],
        ),
    ] {
        let with = |verifier| mode.create(verifier);
        let client = a.id;
        let named_open = |how: &Create| {
            let args = Open {
                seqid: 0,
                access: ACCESS_BOTH,
                deny: DENY_NONE,
                clientid: client,
                owner: "sc",
                claim: Claim::Null(file_name),
            };
            let tail = then(open_how(&args, how)?, &getfh());
            in_scratch(&tail)
        };
        let reply = send(
            rec,
            a,
            create,
            &[O07, O35],
            3,
            &named_open(&with(VERIFIER))?,
        )?;
        let (exclusive, exclusive_file) = open_result(&reply)?;
        send(rec, a, retry, &[O07, O40], 3, &named_open(&with(VERIFIER))?)?;
        send(
            rec,
            a,
            other,
            &[O07],
            3,
            &named_open(&with(OTHER_VERIFIER))?,
        )?;
        let call = then(
            putfh(&exclusive_file)?,
            &close(0, &with_seqid(&exclusive, 0)),
        );
        send(rec, a, "scr-excl-close", &[], 2, &call)?;
    }

    // Remove what the case made, so the export is as it was.
    for (name, file) in [
        ("scr-remove-existing", EXISTING_FILE),
        ("scr-remove-guarded", NEW_FILE),
        ("scr-remove-excl41", EXCL41_FILE),
        ("scr-remove-excl4", EXCL4_FILE),
    ] {
        send(rec, a, name, &[], 2, &in_scratch(&named(OP_REMOVE, file)?)?)?;
    }
    let call = then(putfh(handles.directory)?, &named(OP_REMOVE, SCRATCH)?);
    send(rec, a, "scr-rmdir", &[], 2, &call)?;
    Ok(())
}
