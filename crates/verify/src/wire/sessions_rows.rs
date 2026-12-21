//! Audit rows of verify/audit/sessions.md, recorded against Linux nfsd and GlideNFS (RFC 8881 §2.10.6,
//! §18.34-18.37, §18.46, §18.50). Each step is one COMPOUND. The outcome each row requires lives in
//! verify/evidence/sessions.toml and is decided by verify/duvet/rowev.py from the capture, never here.
use super::evidence::{
    OP_PUTROOTFH, Recorder, Rows, create_session, open_session, ops, sequence, setup, then,
};
use super::*;
use std::path::Path;

const BOGUS_SESSION: Id = [0xee; 16];
const FORE_CHANNEL: u32 = 1;
/// A bctsa_dir value outside channel_dir_from_client4 (1, 2, 3 and 7 are defined; 4 is not).
const UNDEFINED_CHANNEL_DIRECTION: u32 = 4;
/// An eia_flags bit EXCHANGE_ID does not define (RFC 8881 §18.35.3 lists 0x1, 0x2, 0x100, 0x10000-0x40000, 0x40000000).
const UNDEFINED_EXCHANGE_FLAG: u32 = 0x4;

const CL3: (&str, &[u64]) = ("CL3", &[1_297_514]);
const CL8: (&str, &[u64]) = ("CL8", &[827_264]);
const CL32: (&str, &[u64]) = ("CL32", &[1_446_146]);
const CL33: (&str, &[u64]) = ("CL33", &[1_446_236]);
const CL34: (&str, &[u64]) = ("CL34", &[945_663]);
const CS1: (&str, &[u64]) = ("CS1", &[1_328_173]);
const CS3: (&str, &[u64]) = ("CS3", &[1_329_105]);
const CS14: (&str, &[u64]) = ("CS14", &[945_663]);
const DS4: (&str, &[u64]) = ("DS4", &[1_351_812]);
const DS9: (&str, &[u64]) = ("DS9", &[942_021]);
const SL3: (&str, &[u64]) = ("SL3", &[122_289]);
const SL6: (&str, &[u64]) = ("SL6", &[123_671]);
const SL7: (&str, &[u64]) = ("SL7", &[124_254]);
const SL15: (&str, &[u64]) = ("SL15", &[134_656]);
const SQ1: (&str, &[u64]) = ("SQ1", &[1_420_612]);
const SQ2: (&str, &[u64]) = ("SQ2", &[1_420_814]);
const SQ5: (&str, &[u64]) = ("SQ5", &[1_421_515]);
const SQ12: (&str, &[u64]) = ("SQ12", &[942_163]);
const SS11: (&str, &[u64]) = ("SS11", &[1_280_336]);
const SS16: (&str, &[u64]) = ("SS16", &[912_632]);
const SS15: (&str, &[u64]) = ("SS15", &[942_021]);

fn step(
    rec: &mut Recorder<'_>,
    name: &'static str,
    rows: Rows<'_>,
    count: u32,
    call: &Call,
) -> Result<()> {
    rec.call(name, rows, count, call).map(|_| ())
}

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), "sessions", peer, build);
    let (client, first) = setup(&mut rec, nonce, &[CL8])?;
    // RFC 8881 §18.35.3: eia_flags bits outside the defined set are refused with INVAL.
    let mut undefined = ops(&[42]);
    undefined.quad(nonce ^ 1);
    undefined.opaque(format!("rows-{nonce}-flags").as_bytes())?;
    undefined.words(&[UNDEFINED_EXCHANGE_FLAG, 0, 0]);
    step(&mut rec, "exchange-bad-flags", &[CL3], 1, &undefined)?;
    // Before the session exists: operations that must stand alone, and unknown identifiers.
    step(
        &mut rec,
        "create-not-only",
        &[CS1],
        2,
        &then(create_session(client, first), &ops(&[OP_PUTROOTFH])),
    )?;
    step(
        &mut rec,
        "create-session-stale",
        &[CS14],
        1,
        &create_session(client ^ (0x5555 << 48), first),
    )?;
    let session = open_session(&mut rec, client, first, &[CS3])?;
    step(
        &mut rec,
        "no-seq-putrootfh",
        &[SQ2],
        1,
        &ops(&[OP_PUTROOTFH]),
    )?;
    let mut bind = ops(&[41]);
    bind.0.extend_from_slice(&BOGUS_SESSION);
    bind.words(&[FORE_CHANNEL, 0]);
    step(&mut rec, "bind-unknown", &[SS15], 1, &bind)?;
    let mut bad_dir = ops(&[41]);
    bad_dir.0.extend_from_slice(&session);
    bad_dir.words(&[UNDEFINED_CHANNEL_DIRECTION, 0]);
    step(&mut rec, "bind-bad-dir", &[SS16], 1, &bad_dir)?;
    let mut bind = ops(&[41]);
    bind.0.extend_from_slice(&session);
    bind.words(&[FORE_CHANNEL, 0]);
    step(
        &mut rec,
        "bind-not-only",
        &[SS11],
        2,
        &then(bind, &ops(&[OP_PUTROOTFH])),
    )?;
    let mut destroy_client = ops(&[57]);
    destroy_client.quad(client);
    step(
        &mut rec,
        "destroyclient-not-only",
        &[CL33],
        2,
        &then(destroy_client, &ops(&[OP_PUTROOTFH])),
    )?;
    let mut unknown = ops(&[57]);
    unknown.quad(client ^ (0x5555 << 48));
    step(&mut rec, "destroyclient-unknown", &[CL34], 1, &unknown)?;

    // Slot 0 of the new session: RFC 8881 §2.10.6.1 sequence IDs and the reply cache.
    step(
        &mut rec,
        "first-seq-zero",
        &[SL3],
        1,
        &sequence(&session, 0, 0, false),
    )?;
    let root = ops(&[OP_PUTROOTFH]);
    let seq1 = then(sequence(&session, 1, 0, true), &root);
    let original = rec.call("seq-first", &[SQ5], 2, &seq1)?;
    rec.resend("replay", &[SL6], &original.request)?;
    step(
        &mut rec,
        "seq-skip",
        &[SL7],
        1,
        &sequence(&session, 3, 0, false),
    )?;
    rec.resend("replay-after-error", &[SL15], &original.request)?;
    let seq2 = then(sequence(&session, 2, 0, false), &root);
    rec.call("seq-second", &[SL15], 2, &seq2)?;
    step(
        &mut rec,
        "seq-slot-beyond",
        &[SQ12],
        1,
        &sequence(&session, 3, 200, false),
    )?;
    step(
        &mut rec,
        "seq-not-first",
        &[SQ1],
        2,
        &then(
            sequence(&session, 3, 0, false),
            &sequence(&session, 4, 0, false),
        ),
    )?;
    let mut destroy = ops(&[44]);
    destroy.0.extend_from_slice(&session);
    step(
        &mut rec,
        "destroy-session-not-last",
        &[DS4],
        3,
        &then(then(sequence(&session, 4, 0, false), &destroy), &root),
    )?;
    let mut busy = ops(&[57]);
    busy.quad(client);
    step(
        &mut rec,
        "destroyclient-busy",
        &[CL32],
        2,
        &then(sequence(&session, 5, 0, false), &busy),
    )?;
    step(&mut rec, "destroy-session", &[], 1, &destroy)?;
    step(
        &mut rec,
        "seq-destroyed",
        &[DS9],
        1,
        &sequence(&session, 6, 0, false),
    )?;
    let mut last = ops(&[57]);
    last.quad(client);
    step(&mut rec, "destroyclient", &[], 1, &last)?;
    rec.finish(dir)
}
