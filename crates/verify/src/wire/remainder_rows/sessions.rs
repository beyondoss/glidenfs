//! Session-layer errors the pynfs tests of EXCHANGE_ID, CREATE_SESSION, DESTROY_CLIENTID, DESTROY_SESSION
//! and SEQUENCE look for (RFC 8881 §18.35, §18.36, §18.50, §18.37, §18.46). Every step is refused before it
//! changes state, so the case keeps one client and one session.
use super::super::evidence::{
    OP_PUTROOTFH, Recorder, create_session, exchange_id_as, ops, sequence, then,
};
use super::super::*;
use super::{
    CSESS3, CSESS23, CSESS25, DESCID3, DESCID7, DSESS9004, EID4, EID7, SEQ1, SEQ2, SEQ5, SEQ7,
    SEQ8, SEQ9A, SEQ13, Slot,
};

/// An `eia_flags` bit RFC 8881 §18.35.1 does not define.
const UNDEFINED_EXCHANGE_FLAG: u32 = 0x4;
const OP_EXCHANGE_ID: u32 = 42;
const OP_DESTROY_SESSION: u32 = 44;
const OP_DESTROY_CLIENTID: u32 = 57;
/// `ca_maxresponsesize` too small for any reply (RFC 8881 §18.36.3).
const UNDERSIZED_REPLY: u32 = 16;
/// A client ID the server never issued: the high bits of a real one flipped.
const UNKNOWN_CLIENT_MASK: u64 = 0x5555 << 48;

/// Before the session: operations that must stand alone, and identifiers the server does not know.
pub(super) fn before_session(
    rec: &mut Recorder<'_>,
    (nonce, client, first): (u64, u64, u32),
) -> Result<()> {
    let mut undefined = ops(&[OP_EXCHANGE_ID]);
    undefined.quad(nonce ^ 1);
    undefined.opaque(format!("rows-{nonce}-flags").as_bytes())?;
    undefined.words(&[UNDEFINED_EXCHANGE_FLAG, 0, 0]);
    rec.call("exchange-bad-flags", &[EID4, EID7], 1, &undefined)?;
    rec.call(
        "create-not-only",
        &[CSESS23],
        2,
        &then(create_session(client, first), &ops(&[OP_PUTROOTFH])),
    )?;
    rec.call(
        "create-session-stale",
        &[CSESS3],
        1,
        &create_session(client ^ UNKNOWN_CLIENT_MASK, first),
    )?;
    // RFC 8881 §18.36.3: a second client offers a response size no reply can fit in.
    let sent = rec.call(
        "exchange-id-b",
        &[],
        1,
        &exchange_id_as(nonce ^ 5, nonce ^ 5)?,
    )?;
    let mut res = super::super::evidence::compound_results(&sent.reply)?;
    res.op(OP_EXCHANGE_ID)?;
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
        super::super::evidence::SLOTS,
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
    rec.call("create-session-undersized", &[CSESS25], 1, &undersized)?;
    let mut destroy_client = ops(&[OP_DESTROY_CLIENTID]);
    destroy_client.quad(client);
    rec.call(
        "destroyclient-not-only",
        &[DESCID7],
        2,
        &then(destroy_client, &ops(&[OP_PUTROOTFH])),
    )?;
    let mut unknown = ops(&[OP_DESTROY_CLIENTID]);
    unknown.quad(client ^ UNKNOWN_CLIENT_MASK);
    rec.call("destroyclient-unknown", &[DESCID3], 1, &unknown)?;
    Ok(())
}

/// In the session: DESTROY_SESSION that is not the only operation, and a second SEQUENCE.
pub(super) fn in_session(rec: &mut Recorder<'_>, slot: &mut Slot) -> Result<()> {
    let mut destroy = ops(&[OP_DESTROY_SESSION]);
    destroy.0.extend_from_slice(&slot.session);
    rec.call(
        "destroy-session-not-only",
        &[DSESS9004],
        2,
        &then(destroy, &ops(&[OP_PUTROOTFH])),
    )?;
    // RFC 8881 §18.46.3: SEQUENCE must be the first operation; a second one is SEQUENCE_POS.
    let second = super::super::evidence::sequence(&slot.session, slot.next + 1, slot.slot, false);
    slot.step(rec, "seq-not-first", &[SEQ2], (&second, 1))
}

/// The slot no other step uses: a replayed request, a skipped sequence ID, a slot beyond the table, more
/// operations than the session allows, and a session ID the server never issued.
const REPLAY_SLOT: u32 = 3;
/// A slot ID far above any table size the fixtures grant.
const SLOT_BEYOND: u32 = 200;
/// PUTROOTFH operations after SEQUENCE, more than any `ca_maxoperations` a server grants (16 offered).
const TOO_MANY_OPS_COUNT: u32 = 40;
const BOGUS_SESSION: [u8; 16] = [0xaa; 16];

pub(super) fn slots(rec: &mut Recorder<'_>, session: &[u8; 16]) -> Result<()> {
    let root = ops(&[OP_PUTROOTFH]);
    let first = then(sequence(session, 1, REPLAY_SLOT, true), &root);
    let original = rec.call("r3-seq-cached", &[SEQ1, SEQ9A], 2, &first)?;
    // RFC 8881 §2.10.6.1.3: a retransmission gets the cached reply.
    rec.resend("r3-replay", &[SEQ9A], &original.request)?;
    // A new request that skips a sequence ID is misordered.
    rec.call(
        "r3-seq-skip",
        &[SEQ13],
        1,
        &sequence(session, 3, REPLAY_SLOT, false),
    )?;
    let mut many = sequence(session, 2, REPLAY_SLOT, false);
    for _ in 0..TOO_MANY_OPS_COUNT {
        many = then(many, &root);
    }
    rec.call("r3-too-many-ops", &[SEQ7], 1 + TOO_MANY_OPS_COUNT, &many)?;
    rec.call(
        "r3-slot-beyond",
        &[SEQ8],
        1,
        &sequence(session, 2, SLOT_BEYOND, false),
    )?;
    rec.call(
        "r3-seq-bad-session",
        &[SEQ5],
        1,
        &sequence(&BOGUS_SESSION, 1, 0, false),
    )?;
    Ok(())
}
