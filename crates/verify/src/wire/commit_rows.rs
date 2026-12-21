//! COMMIT rows (RFC 8881 §18.3, §2.10.6) that two COMPOUND sequences answer on the wire, recorded
//! against Linux nfsd and GlideNFS. Rows that need a disk cut, a restart or a size grant keep their own
//! recorders; the table (verify/evidence/commit.toml) marks them `legacy`. Outcomes are judged by
//! verify/duvet/rowev.py from the capture.
use super::evidence::{OP_PUTROOTFH, Recorder, Rows, ops, sequence, setup, then};
use super::*;
use std::path::Path;

pub(super) const OP_COMMIT: u32 = 5;
pub(super) const OP_GETFH: u32 = 10;
pub(super) const OP_LOOKUP: u32 = 15;
pub(super) const OP_RECLAIM_COMPLETE: u32 = 58;
pub(super) const SEQUENCE_BODY: usize = 16 + 5 * 4;
const HANDLE_LIMIT: usize = 128;
/// More operations than any session grants (the case offers 16 and no server grants more).
const EXCESS_OPS: u32 = 64;
/// Three words of COMMIT4args (offset4 and count4); a prefix of them is a truncated argument.
const ARGS: [u32; 3] = [0x0102_0304, 0x0506_0708, 0x090a_0b0c];

const ARGS_ROW: (&str, &[u64]) = ("args", &[1_123_092]);
const SUCCESS: (&str, &[u64]) = ("success", &[1_123_244, 1_123_314, 1_124_102, 1_126_457]);
const ERROR: (&str, &[u64]) = ("error", &[1_123_314, 1_126_457]);
const CONTINUE: (&str, &[u64]) = ("continue", &[1_080_503]);
const STOP: (&str, &[u64]) = ("stop", &[1_080_660]);
const STATUS: (&str, &[u64]) = ("status", &[1_082_079]);
const HANDLE: (&str, &[u64]) = ("handle", &[1_124_770]);
const CONTINUOUS: (&str, &[u64]) = ("continuous", &[1_270_984]);
const ADVANCE: (&str, &[u64]) = ("advance", &[135_724]);
const CACHE_SUCCESS: (&str, &[u64]) = ("cache_success", &[149_196]);
const CACHE_ERROR: (&str, &[u64]) = ("cache_error", &[149_538]);
const OPERATIONS: (&str, &[u64]) = ("operations", &[1_335_957]);

pub(super) fn handle_after(reply: &[u8], middle: &[u32]) -> Result<Vec<u8>> {
    let mut res = super::evidence::compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    for op in middle {
        res.op(*op)?;
    }
    res.op(OP_GETFH)?;
    Ok(res.opaque(HANDLE_LIMIT)?.to_vec())
}

pub(super) fn lookup(name: &str) -> Result<Call> {
    let mut call = ops(&[OP_LOOKUP]);
    call.opaque(name.as_bytes())?;
    Ok(call)
}

pub(super) fn commit(offset: u64, count: u32) -> Call {
    let mut call = ops(&[OP_COMMIT]);
    call.quad(offset);
    call.words(&[count]);
    call
}

pub(super) fn putfh(handle: &[u8]) -> Result<Call> {
    let mut call = Call::default();
    call.putfh(handle)?;
    Ok(call)
}

pub(super) fn getfh() -> Call {
    ops(&[OP_GETFH])
}

pub(super) fn step(
    rec: &mut Recorder<'_>,
    name: &'static str,
    rows: Rows<'_>,
    count: u32,
    call: &Call,
) -> Result<()> {
    rec.call(name, rows, count, call).map(|_| ())
}

/// Walk to the fixture's directory (`v000/d000`) and its file (`data`); returns both handles.
pub(super) fn locate(
    rec: &mut Recorder<'_>,
    next: &mut impl FnMut(bool) -> Call,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let walk = [OP_PUTROOTFH, OP_LOOKUP, OP_LOOKUP];
    let mut path = ops(&[OP_PUTROOTFH]);
    path = then(path, &lookup("v000")?);
    path = then(path, &lookup("d000")?);
    let sent = rec.call(
        "lookup-dir",
        &[],
        5,
        &then(then(next(false), &path), &getfh()),
    )?;
    let directory = handle_after(&sent.reply, &walk)?;
    let call = then(
        then(next(false), &putfh(&directory)?),
        &then(lookup("data")?, &getfh()),
    );
    let sent = rec.call("lookup-file", &[], 4, &call)?;
    let file = handle_after(&sent.reply, &[22, OP_LOOKUP])?;
    Ok((directory, file))
}

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), "commit", peer, build);
    let (client, first) = setup(&mut rec, nonce, &[])?;
    let session = super::evidence::open_session(&mut rec, client, first, &[])?;
    let mut seq = 0;
    let mut next = |cache: bool| {
        seq += 1;
        sequence(&session, seq, 0, cache)
    };
    let mut reclaim = ops(&[OP_RECLAIM_COMPLETE]);
    reclaim.words(&[0]);
    step(
        &mut rec,
        "reclaim-complete",
        &[],
        2,
        &then(next(false), &reclaim),
    )?;
    let (directory, file) = locate(&mut rec, &mut next)?;
    let call = then(
        then(next(true), &putfh(&file)?),
        &then(commit(0, 0), &getfh()),
    );
    let original = rec.call(
        "commit-ok",
        &[SUCCESS, CONTINUE, HANDLE, STATUS, ARGS_ROW],
        4,
        &call,
    )?;
    rec.resend("commit-replay", &[CACHE_SUCCESS], &original.request)?;
    let call = then(then(next(false), &putfh(&file)?), &commit(0, 0));
    step(&mut rec, "commit-ok2", &[CONTINUOUS, ADVANCE], 3, &call)?;
    let call = then(
        then(next(true), &putfh(&directory)?),
        &then(commit(0, 0), &getfh()),
    );
    let refused = rec.call("commit-dir", &[ERROR, STOP, STATUS], 4, &call)?;
    rec.resend("commit-dir-replay", &[CACHE_ERROR], &refused.request)?;
    for (name, words) in [("args-0", 0), ("args-4", 1), ("args-8", 2)] {
        let mut partial = ops(&[OP_COMMIT]);
        partial.words(ARGS.get(..words).ok_or("COMMIT argument prefix")?);
        let call = then(then(next(false), &putfh(&file)?), &partial);
        step(&mut rec, name, &[ARGS_ROW], 3, &call)?;
    }
    let mut excess = next(false);
    for _ in 0..EXCESS_OPS {
        excess = then(excess, &ops(&[OP_PUTROOTFH]));
    }
    step(
        &mut rec,
        "operations-over",
        &[OPERATIONS],
        1 + EXCESS_OPS,
        &excess,
    )?;
    rec.finish(dir)
}
