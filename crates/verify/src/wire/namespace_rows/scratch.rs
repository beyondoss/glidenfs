//! Namespace rows that change the tree (RFC 8881 §18.4, §18.26, §18.30, §18.23), in a scratch directory this
//! case creates inside the export and removes again, so the fixture the paired run compares before and after
//! is unchanged (verify/EVIDENCE.md). Files are created with mode 0600: nfsd creates mode 0 otherwise.
use super::*;
use crate::wire::locking_rows::open_result;

pub(super) const OP_CLOSE: u32 = 4;
const OP_OPEN: u32 = 18;
/// OPEN4_SHARE_ACCESS_BOTH, share_deny NONE (RFC 8881 §18.16.1).
const SHARE_BOTH: u32 = 3;
/// OPEN4_CREATE with UNCHECKED4 (RFC 8881 §18.16.1): the name is created or reused.
const OPEN4_CREATE: u32 = 1;
const UNCHECKED4: u32 = 0;
const MODE_RW_OWNER: u32 = 0o600;
/// Bits above the twelve a mode defines (RFC 8881 §6.2.4).
const UNDEFINED_MODE_BITS: u32 = 0o70000;
/// time_modify (53) and time_modify_set (54) in the second bitmap word (RFC 8881 §5.8.2.35, §5.8.2.36).
pub(super) const TIME_MODIFY_WORD1: u32 = 1 << (53 - 32);
pub(super) const TIME_MODIFY_SET_WORD1: u32 = 1 << (54 - 32);
/// settime4 SET_TO_CLIENT_TIME4 (RFC 8881 §3.3.5) and the time it carries: 1_000_000_000 s, 0 ns.
pub(super) const SET_TO_CLIENT_TIME: u32 = 1;
pub(super) const CLIENT_SECONDS: u32 = 1_000_000_000;
const OWNER: &[u8] = b"ns-scratch";
const SCRATCH: &str = "scratch";

/// OPEN of `name` for creation with mode 0600, then GETFH: the stateid and handle come from the reply.
pub(super) fn open_create(client: u64, name: &str) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, 0, SHARE_BOTH, 0]);
    call.quad(client);
    call.opaque(OWNER)?;
    call.words(&[
        OPEN4_CREATE,
        UNCHECKED4,
        2,
        0,
        MODE_WORD,
        4,
        MODE_RW_OWNER,
        0,
    ]);
    call.opaque(name.as_bytes())?;
    Ok(call)
}

pub(super) fn close(stateid: &[u8; 16]) -> Call {
    let mut call = ops(&[OP_CLOSE, 0]);
    call.0.extend_from_slice(stateid);
    call
}

/// Create `name` (mode 0600) and close it; `rows` are the rows the OPEN answers.
pub(super) fn make_file(
    w: &mut Walk<'_, '_>,
    client: u64,
    in_scratch: &Call,
    (open_step, close_step): (&'static str, &'static str),
    rows: Rows<'_>,
    name: &str,
) -> Result<()> {
    let getfh = ops(&[OP_GETFH]);
    let sent = w.go(
        open_step,
        rows,
        &[in_scratch, &open_create(client, name)?, &getfh],
    )?;
    let (stateid, handle) = open_result(&sent.reply)?;
    w.go(close_step, &[], &[&putfh(&handle)?, &close(&stateid)])?;
    Ok(())
}

pub(super) fn run(w: &mut Walk<'_, '_>, client: u64, in_dir: &Call) -> Result<()> {
    let getfh = ops(&[OP_GETFH]);
    let (savefh, restorefh) = (ops(&[OP_SAVEFH]), ops(&[OP_RESTOREFH]));
    // CREATE answers with the attributes it set (§18.4.3).
    let sent = w.go(
        "sc-mkdir",
        &[NC06],
        &[in_dir, &create_dir(SCRATCH)?, &getfh],
    )?;
    let scratch = handle_after(&sent, &[22, OP_CREATE])?;
    let in_sc = putfh(&scratch)?;

    // createattrs may carry time_modify_set; GETATTR then shows the client's time (§18.4.3, §18.30.3).
    let mode_and_time = fattr(
        &[0, ATTR_MODE_WORD1 | TIME_MODIFY_SET_WORD1],
        &[MODE_RWX_OWNER, SET_TO_CLIENT_TIME, 0, CLIENT_SECONDS, 0],
    )?;
    let timed = create_of(NF4DIR, None, "sc-t", &mode_and_time)?;
    w.go(
        "sc-create-times",
        &[NC09],
        &[&in_sc, &timed, &getattr(&[0, TIME_MODIFY_WORD1])],
    )?;
    // A mode with bits no mode defines is INVAL, in CREATE and in SETATTR (§6.2.4).
    let bad_mode = fattr(&[0, ATTR_MODE_WORD1], &[UNDEFINED_MODE_BITS])?;
    let bad = create_of(NF4DIR, None, "sc-bad", &bad_mode)?;
    w.go("sc-create-badmode", &[NA12], &[&in_sc, &bad])?;

    // A server that refuses the mode (as the RFC requires) made nothing; one that took it made a directory.
    w.go("sc-remove-bad", &[], &[&in_sc, &remove("sc-bad")?])?;
    make_file(
        w,
        client,
        &in_sc,
        ("sc-open-f1", "sc-close-f1"),
        &[NC32],
        "f1",
    )?;
    make_file(w, client, &in_sc, ("sc-open-f2", "sc-close-f2"), &[], "f2")?;
    let sent = w.go("sc-lookup-f2", &[], &[&in_sc, &lookup("f2")?, &getfh])?;
    let in_second = putfh(&handle_after(&sent, &[22, OP_LOOKUP])?)?;
    let mode = [0, ATTR_MODE_WORD1];
    w.go(
        "sc-setattr-badmode",
        &[NA12],
        &[&in_second, &setattr(&mode, &[UNDEFINED_MODE_BITS])?],
    )?;
    // The all-zero stateid is allowed when size is not set (§18.30.3).
    w.go(
        "sc-setattr-anon",
        &[NA28],
        &[&in_second, &setattr(&mode, &[MODE_RW_OWNER])?],
    )?;

    // RENAME over a file: the target is replaced, the source name is gone, the handle is the source's (§18.26.3).
    let over = rename_of("f1", "f2")?;
    w.go(
        "sc-rename-over",
        &[NC32],
        &[&in_sc, &savefh, &in_sc, &over, &getfh],
    )?;
    w.go("sc-lookup-old", &[NC32], &[&in_sc, &lookup("f1")?])?;
    w.go("sc-lookup-new", &[NC32], &[&in_sc, &lookup("f2")?, &getfh])?;

    // A saved filehandle whose object is removed later in the compound is STALE at its next use (§15.1.2.7).
    make_file(w, client, &in_sc, ("sc-open-f3", "sc-close-f3"), &[], "f3")?;
    w.go(
        "sc-saved-removed",
        &[NF27],
        &[
            &in_sc,
            &lookup("f3")?,
            &savefh,
            &in_sc,
            &remove("f3")?,
            &restorefh,
            &getattr(&[ATTR_TYPE]),
        ],
    )?;

    // READDIR with a verifier that predates a change to the directory (§18.23.3).
    let all = readdir_from(0, NO_VERIFIER, DIR_COUNT, MAX_COUNT);
    let sent = w.go("sc-readdir", &[], &[&in_sc, &all])?;
    let page = page_after(&sent, &[22])?;
    w.go("sc-mkdir-extra", &[], &[&in_sc, &create_dir("sc-extra")?])?;
    let stale = readdir_from(page.first_cookie, page.verifier, DIR_COUNT, MAX_COUNT);
    w.go("sc-readdir-stale", &[NR02], &[&in_sc, &stale])?;

    for (step, name) in [
        ("sc-remove-f2", "f2"),
        ("sc-remove-t", "sc-t"),
        ("sc-remove-extra", "sc-extra"),
    ] {
        w.go(step, &[], &[&in_sc, &remove(name)?])?;
    }
    w.go("sc-rmdir", &[], &[in_dir, &remove(SCRATCH)?])?;
    Ok(())
}
