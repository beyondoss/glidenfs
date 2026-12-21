//! Audit rows of verify/audit/sessions.md, recorded against Linux nfsd and GlideNFS (RFC 8881 §2.10.6,
//! §18.34-18.37, §18.46, §18.50). Each step is one COMPOUND. The outcome each row requires lives in
//! verify/evidence/sessions.toml and is decided by verify/duvet/rowev.py from the capture, never here.
use super::evidence::{
    OP_PUTROOTFH, Recorder, Rows, SLOTS, compound_results, create_session, open_session, ops,
    sequence, setup, then,
};
use super::*;
use std::path::Path;

pub(crate) mod conn;
pub(crate) mod exports;
pub(crate) mod more;
#[cfg(feature = "krb5i")]
pub(crate) mod principals;
pub(crate) mod renew;
pub(crate) mod sizes;

const BOGUS_SESSION: Id = [0xee; 16];
const FORE_CHANNEL: u32 = 1;
/// A bctsa_dir value outside channel_dir_from_client4 (1, 2, 3 and 7 are defined; 4 is not).
const UNDEFINED_CHANNEL_DIRECTION: u32 = 4;
/// An eia_flags bit EXCHANGE_ID does not define (RFC 8881 §18.35.3 lists 0x1, 0x2, 0x100, 0x10000-0x40000, 0x40000000).
const UNDEFINED_EXCHANGE_FLAG: u32 = 0x4;
const UPD_CONFIRMED_REC_A: u32 = 0x4000_0000;
const OP_EXCHANGE_ID: u32 = 42;
const OP_BIND_CONN_TO_SESSION: u32 = 41;
const OP_BACKCHANNEL_CTL: u32 = 40;
const OP_DESTROY_SESSION: u32 = 44;
const SP4_SSV: u32 = 2;
/// ca_maxresponsesize and ca_maxresponsesize_cached too small for any COMPOUND reply (RFC 8881 §18.36.3).
const UNDERSIZED_REPLY: u32 = 16;
/// PUTROOTFH operations after SEQUENCE, so the COMPOUND is longer than any ca_maxoperations a server grants.
const TOO_MANY_OPS_COUNT: u32 = 40;
const DIR_FORE: u32 = 1;
const DIR_BACK: u32 = 2;
/// SETCLIENTID: legal in NFSv4.0, an operation NFSv4.1 MUST NOT support (RFC 8881 §2.10.6.1.3).
const OP_SETCLIENTID: u32 = 35;
const DIR_FORE_OR_BOTH: u32 = 3;

const CL3: (&str, &[u64]) = ("CL3", &[1_297_514]);
const CL4: (&str, &[u64]) = ("CL4", &[1_297_862]);
const CL5: (&str, &[u64]) = ("CL5", &[1_297_862]);
const CL9: (&str, &[u64]) = ("CL9", &[1_303_351]);
const CL11: (&str, &[u64]) = ("CL11", &[1_310_740, 1_309_521]);
const CL12: (&str, &[u64]) = ("CL12", &[1_314_094]);
const CL14: (&str, &[u64]) = ("CL14", &[1_318_534]);
const CL18: (&str, &[u64]) = ("CL18", &[1_321_413]);
const CL15: (&str, &[u64]) = ("CL15", &[1_319_063]);
const CL20: (&str, &[u64]) = ("CL20", &[1_324_468]);
const CL21: (&str, &[u64]) = ("CL21", &[1_324_977]);
const CL22: (&str, &[u64]) = ("CL22", &[1_325_224]);
const BC1: (&str, &[u64]) = ("BC1", &[1_278_708]);
const CS5: (&str, &[u64]) = ("CS5", &[1_330_013]);
const CS6: (&str, &[u64]) = ("CS6", &[1_330_827]);
const CS7: (&str, &[u64]) = ("CS7", &[1_331_476]);
const CS15: (&str, &[u64]) = ("CS15", &[1_344_322]);
const CS16: (&str, &[u64]) = ("CS16", &[1_344_519]);
const DS5: (&str, &[u64]) = ("DS5", &[1_352_279]);
const DS6: (&str, &[u64]) = ("DS6", &[1_352_581]);
const SL17: (&str, &[u64]) = ("SL17", &[135_951]);
const SL18: (&str, &[u64]) = ("SL18", &[136_914]);
const CS9: (&str, &[u64]) = ("CS9", &[1_333_582]);
const CS10: (&str, &[u64]) = ("CS10", &[1_335_795, 1_336_459]);
const CS11: (&str, &[u64]) = ("CS11", &[1_333_985]);
const CS26: (&str, &[u64]) = ("CS26", &[1_332_793]);
const SL5: (&str, &[u64]) = ("SL5", &[123_601]);
const CS22: (&str, &[u64]) = ("CS22", &[1_340_486]);
const SL16: (&str, &[u64]) = ("SL16", &[135_621]);
const SL19: (&str, &[u64]) = ("SL19", &[137_065]);
const SL21: (&str, &[u64]) = ("SL21", &[139_704]);
const SQ4: (&str, &[u64]) = ("SQ4", &[1_420_697]);
const SQ6: (&str, &[u64]) = ("SQ6", &[1_422_606]);
const CL19: (&str, &[u64]) = ("CL19", &[1_323_602, 1_323_912]);
const SS10: (&str, &[u64]) = ("SS10", &[96_807]);
const CL28: (&str, &[u64]) = ("CL28", &[61_130]);
const CL31: (&str, &[u64]) = ("CL31", &[1_445_740]);
const DS1: (&str, &[u64]) = ("DS1", &[1_351_021]);
const SL10: (&str, &[u64]) = ("SL10", &[1_422_033]);
const SQ13: (&str, &[u64]) = ("SQ13", &[942_389]);
const SQ24: (&str, &[u64]) = ("SQ24", &[1_335_996]);
const SS13: (&str, &[u64]) = ("SS13", &[1_281_928, 1_282_078]);
const SS14: (&str, &[u64]) = ("SS14", &[1_282_538]);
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
const SL1: (&str, &[u64]) = ("SL1", &[116_660]);
const SL2: (&str, &[u64]) = ("SL2", &[119_080]);
const SS5: (&str, &[u64]) = ("SS5", &[99_287]);
const SS6: (&str, &[u64]) = ("SS6", &[99_473]);
const DS3: (&str, &[u64]) = ("DS3", &[1_351_153]);
const CS4: (&str, &[u64]) = ("CS4", &[1_332_288]);
const SL28: (&str, &[u64]) = ("SL28", &[148_048]);
const SL29: (&str, &[u64]) = ("SL29", &[148_815]);
const SL30: (&str, &[u64]) = ("SL30", &[149_379]);
const CL2: (&str, &[u64]) = ("CL2", &[1_343_199]);
const SL8: (&str, &[u64]) = ("SL8", &[126_032]);
const SL14: (&str, &[u64]) = ("SL14", &[133_070]);
const SQ14: (&str, &[u64]) = ("SQ14", &[1_422_033]);
const CL1: (&str, &[u64]) = ("CL1", &[1_291_221]);
const CL27: (&str, &[u64]) = ("CL27", &[63_963]);
const CL35: (&str, &[u64]) = ("CL35", &[945_663]);
const BC2: (&str, &[u64]) = ("BC2", &[1_278_230]);
const BC3: (&str, &[u64]) = ("BC3", &[1_278_781]);
const BC5: (&str, &[u64]) = ("BC5", &[119_080]);
const CS2: (&str, &[u64]) = ("CS2", &[1_327_912]);
const CS18: (&str, &[u64]) = ("CS18", &[1_342_855]);
const CS23: (&str, &[u64]) = ("CS23", &[1_328_963]);
const CS13: (&str, &[u64]) = ("CS13", &[1_339_658]);
const CS17: (&str, &[u64]) = ("CS17", &[1_344_750]);
const SS19: (&str, &[u64]) = ("SS19", &[942_021]);
const SQ22: (&str, &[u64]) = ("SQ22", &[1_431_521]);
const SS1: (&str, &[u64]) = ("SS1", &[93_570]);
const SQ23: (&str, &[u64]) = ("SQ23", &[1_091_678]);
const CS12: (&str, &[u64]) = ("CS12", &[1_336_917]);
const SP3: (&str, &[u64]) = ("SP3", &[1_337_736]);
const SQ3: (&str, &[u64]) = ("SQ3", &[1_420_814]);
const SQ26: (&str, &[u64]) = ("SQ26", &[1_430_694]);
const SS9: (&str, &[u64]) = ("SS9", &[96_396]);
const SQ7: (&str, &[u64]) = ("SQ7", &[1_431_315]);
#[cfg(feature = "krb5i")]
const SL22: (&str, &[u64]) = ("SL22", &[140_102]);
#[cfg(feature = "krb5i")]
const SL23: (&str, &[u64]) = ("SL23", &[140_462]);
#[cfg(feature = "krb5i")]
const SS12: (&str, &[u64]) = ("SS12", &[1_280_448]);
#[cfg(feature = "krb5i")]
const SP1: (&str, &[u64]) = ("SP1", &[1_303_351]);
#[cfg(feature = "krb5i")]
const CL16: (&str, &[u64]) = ("CL16", &[1_321_020]);
#[cfg(feature = "krb5i")]
const CL17: (&str, &[u64]) = ("CL17", &[1_320_412]);
#[cfg(feature = "krb5i")]
const CL23: (&str, &[u64]) = ("CL23", &[1_325_767]);
#[cfg(feature = "krb5i")]
const CS20: (&str, &[u64]) = ("CS20", &[1_346_950]);
#[cfg(feature = "krb5i")]
pub(super) const CL10: (&str, &[u64]) = ("CL10", &[1_303_791, 1_306_725]);
#[cfg(feature = "krb5i")]
pub(super) const DS10: (&str, &[u64]) = ("DS10", &[1_351_354]);
#[cfg(feature = "krb5i")]
pub(super) const SS18: (&str, &[u64]) = ("SS18", &[1_306_829]);
#[cfg(feature = "krb5i")]
pub(super) const SP2: (&str, &[u64]) = ("SP2", &[932_210]);
pub(super) const SL35: (&str, &[u64]) = ("SL35", &[199_130]);
pub(super) const SQ20: (&str, &[u64]) = ("SQ20", &[1_428_589]);
pub(super) const CL24: (&str, &[u64]) = ("CL24", &[1_316_379]);
pub(super) const CL26: (&str, &[u64]) = ("CL26", &[61_377]);
pub(super) const CL29: (&str, &[u64]) = ("CL29", &[60_578]);

/// EXCHANGE_ID with SP4_NONE, the given owner, verifier and eia_flags, and no implementation id.
fn exchange(verifier: u64, owner: &str, flags: u32) -> Result<Call> {
    let mut call = ops(&[OP_EXCHANGE_ID]);
    call.quad(verifier);
    call.opaque(owner.as_bytes())?;
    call.words(&[flags, 0, 0]);
    Ok(call)
}

fn bind_to(session: &Id, dir: u32) -> Call {
    let mut call = ops(&[OP_BIND_CONN_TO_SESSION]);
    call.0.extend_from_slice(session);
    call.words(&[dir, 0]);
    call
}

fn destroy_session(session: &Id) -> Call {
    let mut call = ops(&[OP_DESTROY_SESSION]);
    call.0.extend_from_slice(session);
    call
}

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
    let (client, first) = setup(&mut rec, nonce, &[CL8, CL9, CL12])?;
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
    let session = open_session(
        &mut rec,
        client,
        first,
        &[CL2, CS3, CS5, CS6, CS7, CS9, CS10, CS26],
    )?;
    // RFC 8881 §18.36.4 phase 2: the client ID's slot repeats a cached result and refuses a skipped id.
    step(
        &mut rec,
        "create-session-replay",
        &[CS15],
        1,
        &create_session(client, first),
    )?;
    step(
        &mut rec,
        "create-session-skip",
        &[CS16],
        1,
        &create_session(client, first.wrapping_add(5)),
    )?;
    // RFC 8881 §18.36.3: a second client offers a response size no reply can fit in.
    let sent = rec.call(
        "exchange-id-b",
        &[CL14],
        1,
        &exchange(nonce ^ 5, &format!("rows-{nonce}-b"), 0)?,
    )?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    let (client_b, first_b) = (res.quad()?, res.word()?);
    let mut undersized = ops(&[43]);
    undersized.quad(client_b);
    undersized.words(&[
        first_b,
        0,
        0,
        1_048_576,
        UNDERSIZED_REPLY,
        UNDERSIZED_REPLY,
        16,
        SLOTS,
        0,
        0,
        4096,
        4096,
        0,
        2,
        1,
        0,
        0,
        1,
        0,
    ]);
    step(
        &mut rec,
        "create-session-undersized",
        &[CS11],
        1,
        &undersized,
    )?;
    step(
        &mut rec,
        "exchange-id-b-again",
        &[CL18],
        1,
        &exchange(nonce ^ 5, &format!("rows-{nonce}-b"), 0)?,
    )?;
    // RFC 8881 §18.35.4 cases 2, 6, 7, 8 on the now confirmed record, and §18.35.3 SP4_SSV arguments.
    let owner = format!("rows-{nonce}");
    step(
        &mut rec,
        "exchange-retry",
        &[CL5, CL15],
        1,
        &exchange(nonce, &owner, 0)?,
    )?;
    step(
        &mut rec,
        "exchange-update",
        &[CL4, CL20],
        1,
        &exchange(nonce, &owner, UPD_CONFIRMED_REC_A)?,
    )?;
    step(
        &mut rec,
        "exchange-update-verifier",
        &[CL22],
        1,
        &exchange(nonce ^ 2, &owner, UPD_CONFIRMED_REC_A)?,
    )?;
    step(
        &mut rec,
        "exchange-update-unknown",
        &[CL21],
        1,
        &exchange(nonce ^ 3, &format!("{owner}-unknown"), UPD_CONFIRMED_REC_A)?,
    )?;
    let mut ssv = ops(&[OP_EXCHANGE_ID]);
    ssv.quad(nonce ^ 4);
    ssv.opaque(format!("{owner}-ssv").as_bytes())?;
    // eia_flags, SP4_SSV, empty spo_must_enforce and spo_must_allow, empty hash and encryption
    // algorithm lists, ssp_window 0, ssp_num_gss_handles 0, no implementation id.
    ssv.words(&[0, SP4_SSV, 0, 0, 0, 0, 0, 0, 0]);
    step(&mut rec, "exchange-ssv-empty", &[CL11], 1, &ssv)?;
    step(
        &mut rec,
        "no-seq-putrootfh",
        &[SQ2, SQ3],
        1,
        &ops(&[OP_PUTROOTFH]),
    )?;
    let mut backchannel = ops(&[OP_BACKCHANNEL_CTL]);
    backchannel.words(&[0, 1, 0]);
    step(&mut rec, "backchannel-ctl-no-seq", &[BC1], 1, &backchannel)?;
    step(
        &mut rec,
        "destroy-session-not-only",
        &[DS6],
        2,
        &then(destroy_session(&session), &ops(&[OP_PUTROOTFH])),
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
        &[SL3, CS22],
        1,
        &sequence(&session, 0, 0, false),
    )?;
    let root = ops(&[OP_PUTROOTFH]);
    let seq1 = then(sequence(&session, 1, 0, true), &root);
    let original = rec.call("seq-first", &[SQ3, SQ5, SL10, SQ14, CS22], 2, &seq1)?;
    rec.resend("replay", &[SL6, SL8, SQ6], &original.request)?;
    // RFC 8881 §2.10.6.1.3.1: the same slot and sequence id with another argument (sa_cachethis) is a false
    // retry; the server may say so or answer from the cache.
    step(
        &mut rec,
        "false-retry",
        &[SL21],
        2,
        &then(sequence(&session, 1, 0, false), &root),
    )?;
    step(
        &mut rec,
        "seq-skip",
        &[SL7],
        1,
        &sequence(&session, 3, 0, false),
    )?;
    rec.resend("replay-after-error", &[SL15], &original.request)?;
    let seq2 = then(sequence(&session, 2, 0, false), &root);
    rec.call("seq-second", &[SL15, SL5], 2, &seq2)?;
    // RFC 8881 §2.10.6.1.3: a retried request whose reply was not cached (slots 1 and 2 are unused above).
    let uncached = then(sequence(&session, 1, 1, false), &root);
    let first_try = rec.call("uncached-first", &[SL16], 2, &uncached)?;
    rec.resend("uncached-retry", &[SL14, SL17, SQ6], &first_try.request)?;
    // §2.10.6.1.3: whether the reply was cached has no effect on slot processing; the next id is accepted.
    step(
        &mut rec,
        "uncached-next",
        &[SL16],
        1,
        &sequence(&session, 2, 1, false),
    )?;
    let solo = sequence(&session, 1, 2, false);
    let solo_try = rec.call("uncached-solo", &[SQ26], 1, &solo)?;
    rec.resend("uncached-solo-retry", &[SL18, SQ26], &solo_try.request)?;
    // §2.10.6.1.3: a retry whose second operation NFSv4.1 must not support is never RETRY_UNCACHED_REP.
    let prohibited = then(sequence(&session, 2, 2, false), &ops(&[OP_SETCLIENTID]));
    let prohibited_try = rec.call("prohibited-first", &[], 2, &prohibited)?;
    rec.resend("prohibited-retry", &[SL19], &prohibited_try.request)?;
    // RFC 8881 §15.1.11.3: sa_highest_slotid below the slot is not above an enforced highest (none is set).
    let mut below = ops(&[53]);
    below.0.extend_from_slice(&session);
    below.words(&[1, 3, 0, 0]);
    step(&mut rec, "seq-highest-below-slot", &[SQ13], 1, &below)?;
    // RFC 8881 §18.36.3: more operations than ca_maxoperations (16 offered; the fore value may only be lowered by
    // servers we compare, none grants more than the ops below).
    let mut many = sequence(&session, 2, 3, false);
    for _ in 0..TOO_MANY_OPS_COUNT {
        many = then(many, &root);
    }
    step(
        &mut rec,
        "too-many-ops",
        &[SQ24],
        1 + TOO_MANY_OPS_COUNT,
        &many,
    )?;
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
    // RFC 8881 §18.37.3: another session may be destroyed from any position but the first.
    let sent = rec.call(
        "create-session-2",
        &[],
        1,
        &create_session(client, first.wrapping_add(1)),
    )?;
    let mut res = compound_results(&sent.reply)?;
    res.op(43)?;
    let other: Id = res.fixed()?;
    step(
        &mut rec,
        "destroy-other-session",
        &[DS5],
        2,
        &then(sequence(&session, 6, 0, false), &destroy_session(&other)),
    )?;
    // RFC 8881 §18.34.3: the connection CREATE_SESSION associated is already bound to the fore channel.
    step(
        &mut rec,
        "bind-fore",
        &[SS13, SS14],
        1,
        &bind_to(&session, DIR_FORE),
    )?;
    step(
        &mut rec,
        "bind-fore-or-both",
        &[SS13],
        1,
        &bind_to(&session, DIR_FORE_OR_BOTH),
    )?;
    step(
        &mut rec,
        "bind-back-change",
        &[SS14],
        1,
        &bind_to(&session, DIR_BACK),
    )?;
    // §18.46.3: a COMPOUND that starts with an operation that is not a session operation and holds SEQUENCE
    // later has two errors it may take (OP_NOT_IN_SESSION for the first, SEQUENCE_POS for the second).
    step(
        &mut rec,
        "putrootfh-then-sequence",
        &[SQ4],
        2,
        &then(ops(&[OP_PUTROOTFH]), &sequence(&session, 7, 0, false)),
    )?;
    step(&mut rec, "destroy-session", &[], 1, &destroy)?;
    step(
        &mut rec,
        "seq-destroyed",
        &[DS9],
        1,
        &sequence(&session, 7, 0, false),
    )?;
    // §18.37.3: destroying the session leaves the client ID; a new session for it is created.
    let sent = rec.call(
        "create-session-3",
        &[DS1],
        1,
        &create_session(client, first.wrapping_add(2)),
    )?;
    let mut res = compound_results(&sent.reply)?;
    res.op(43)?;
    let third: Id = res.fixed()?;
    // §18.50.3: a client ID with a session is busy.
    let mut busy_alone = ops(&[57]);
    busy_alone.quad(client);
    step(
        &mut rec,
        "destroyclient-with-session",
        &[CL31, CL28],
        1,
        &busy_alone,
    )?;
    step(
        &mut rec,
        "destroy-session-3",
        &[],
        1,
        &destroy_session(&third),
    )?;
    let mut last = ops(&[57]);
    last.quad(client);
    step(&mut rec, "destroyclient", &[], 1, &last)?;
    rec.finish(dir)
}
