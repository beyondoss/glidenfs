//! Delegation and layout operations on a server that grants neither (RFC 8881 §15.1.1.4 NFS4ERR_NOTSUPP,
//! §12.1 for the pNFS operations): each is answered without state being created. Rows are in
//! verify/evidence/state.toml.
use super::*;

const OP_DELEGPURGE: u32 = 7;
const OP_DELEGRETURN: u32 = 8;
const OP_GET_DIR_DELEGATION: u32 = 46;
const OP_LAYOUTGET: u32 = 50;
const OP_WANT_DELEGATION: u32 = 56;
/// OPEN4_SHARE_ACCESS_WANT_ANY_DELEG (RFC 8881 §18.16.1) and CLAIM_FH of open_claim_delegation4.
const WANT_ANY_DELEG: u32 = 0x100;
const CLAIM_FH: u32 = 4;
/// GET_DIR_DELEGATION4args: signal flag, two notification bitmaps, two attribute bitmaps, all empty.
const GET_DIR_DELEGATION_ARGS: usize = 10;
/// LAYOUTGET4args of a file layout over the first 4 KiB with the zero stateid.
const LAYOUT_WORDS: [u32; 9] = [0, 1, 1, 0, 0, 0, 4096, 0, 4096];
const LAYOUT_MAXCOUNT: u32 = 4096;

pub(super) fn run(rec: &mut Recorder<'_>, a: &mut Client, handles: &Handles<'_>) -> Result<()> {
    let mut purge = ops(&[OP_DELEGPURGE]);
    purge.quad(a.id);
    send(rec, a, "x03-delegpurge", &[X03], 1, &purge)?;

    let mut give_back = ops(&[OP_DELEGRETURN]);
    give_back.0.extend_from_slice(&bogus(1));
    send(
        rec,
        a,
        "x03-delegreturn",
        &[X03],
        2,
        &at_file(handles, &give_back)?,
    )?;

    let mut words = vec![OP_GET_DIR_DELEGATION];
    words.extend([0; GET_DIR_DELEGATION_ARGS]);
    let call = then(putfh(handles.directory)?, &ops(&words));
    send(rec, a, "x03-get-dir-delegation", &[X03], 2, &call)?;

    let want = ops(&[OP_WANT_DELEGATION, WANT_ANY_DELEG, CLAIM_FH]);
    send(rec, a, "x03-want-delegation", &[X03], 1, &want)?;

    let mut words = vec![OP_LAYOUTGET];
    words.extend(LAYOUT_WORDS);
    let mut layout = ops(&words);
    layout.0.extend_from_slice(&[0; 16]);
    layout.words(&[LAYOUT_MAXCOUNT]);
    send(
        rec,
        a,
        "x03-layoutget",
        &[X03],
        2,
        &at_file(handles, &layout)?,
    )?;
    Ok(())
}
