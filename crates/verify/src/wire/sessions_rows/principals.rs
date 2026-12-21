//! Sessions rows that need two RPCSEC_GSS principals (RFC 8881 §2.10.6.1.3.1, §18.34.3, §18.35.4, §18.36.4):
//! alice's requests, session and client IDs presented by bob over the same connection, so only the principal
//! differs. Every step that bob has refused runs on a slot, session or client ID alice does not use again, so
//! a refusal a server caches there (verify/audit TI-12) cannot reach the next step. See verify/EVIDENCE.md
//! "Two principals"; `verify/evidence/sessions.toml` decides each row from the capture.
use super::*;
use crate::wire::evidence::exchange_id;
use crate::wire::identity_rows::{
    ALICE_CONTEXT, BOB, BOB_CONTEXT, client_of, session_of,
};
use crate::wire::integrity::PRINCIPAL as ALICE;

/// Salt of the client alice never confirms.
const UNCONFIRMED_SALT: u64 = 0x5e55_1ba5;
/// Slots of the session: alice's first request, her request with a prohibited operation, and her check
/// that no refusal reached a slot she still uses.
const FIRST_SLOT: u32 = 0;
const PROHIBITED_SLOT: u32 = 1;
const UNTOUCHED_SLOT: u32 = 2;

pub(crate) fn check(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build);
    rec.sign(&[ALICE, BOB])?;
    rec.as_principal(ALICE_CONTEXT);
    let sent = rec.call("alice-exchange-id", &[], 1, &exchange_id(nonce)?)?;
    let (client, first) = client_of("alice-exchange-id", &sent.reply)?;
    let sent = rec.call(
        "alice-create-session",
        &[],
        1,
        &create_session(client, first),
    )?;
    let session = session_of("alice-create-session", &sent.reply)?;
    false_retries(&mut rec, &session)?;
    // RFC 8881 §18.34.3: SP4_NONE lets any principal bind a connection.
    rec.as_principal(BOB_CONTEXT);
    step(
        &mut rec,
        "bob-bind-connection",
        &[SS12],
        1,
        &bind_to(&session, DIR_FORE),
    )?;
    collisions(&mut rec, nonce)?;
    unconfirmed(&mut rec, nonce ^ UNCONFIRMED_SALT)?;
    // RFC 8881 §18.35.3: SP4_NONE means no state protection, so bob may destroy alice's session; her client
    // then has no state, and bob's EXCHANGE_ID for the owner is a new client (§18.35.4 case 3).
    rec.as_principal(BOB_CONTEXT);
    step(
        &mut rec,
        "bob-destroy-session",
        &[SP1],
        1,
        &destroy_session(&session),
    )?;
    step(
        &mut rec,
        "bob-exchange-id-stateless",
        &[CL17],
        1,
        &exchange_id(nonce)?,
    )?;
    rec.finish(dir)
}

/// RFC 8881 §2.10.6.1.3.1: bob retries alice's request (same slot, sequence id and bytes); the users differ, so
/// the replier MUST return SEQ_FALSE_RETRY, even for a retry that carries an operation NFSv4.1 does not support.
fn false_retries(rec: &mut Recorder<'_>, session: &Id) -> Result<()> {
    let root = ops(&[OP_PUTROOTFH]);
    let sent = rec.call(
        "alice-first",
        &[],
        2,
        &then(sequence(session, 1, FIRST_SLOT, true), &root),
    )?;
    rec.as_principal(BOB_CONTEXT);
    rec.resend("bob-retry-alices-request", &[SL22], &sent.request)?;
    rec.as_principal(ALICE_CONTEXT);
    let prohibited = then(
        sequence(session, 1, PROHIBITED_SLOT, true),
        &ops(&[OP_SETCLIENTID]),
    );
    let sent = rec.call("alice-prohibited", &[], 2, &prohibited)?;
    rec.as_principal(BOB_CONTEXT);
    rec.resend("bob-retry-prohibited", &[SL23], &sent.request)?;
    rec.as_principal(ALICE_CONTEXT);
    let call = then(sequence(session, 1, UNTOUCHED_SLOT, false), &root);
    step(rec, "alice-still-serving", &[], 2, &call)
}

/// RFC 8881 §18.35.4 cases 3 and 9: alice's client has a session, so bob's EXCHANGE_ID for her owner is
/// CLID_INUSE, and with UPD_CONFIRMED_REC_A it is an update by an unauthorized principal, PERM.
fn collisions(rec: &mut Recorder<'_>, nonce: u64) -> Result<()> {
    rec.as_principal(BOB_CONTEXT);
    step(
        rec,
        "bob-exchange-id-collision",
        &[CL16],
        1,
        &exchange_id(nonce)?,
    )?;
    let update = exchange(nonce, &format!("rows-{nonce}"), UPD_CONFIRMED_REC_A)?;
    step(rec, "bob-exchange-id-update", &[CL23], 1, &update)
}

/// RFC 8881 §18.36.4 phase 3: a CREATE_SESSION by another principal for alice's unconfirmed client is CLID_INUSE
/// and changes no client record. Alice never uses this client again.
fn unconfirmed(rec: &mut Recorder<'_>, owner: u64) -> Result<()> {
    rec.as_principal(ALICE_CONTEXT);
    let sent = rec.call(
        "alice-exchange-id-unconfirmed",
        &[],
        1,
        &exchange_id(owner)?,
    )?;
    let (pending, serial) = client_of("alice-exchange-id-unconfirmed", &sent.reply)?;
    rec.as_principal(BOB_CONTEXT);
    step(
        rec,
        "bob-confirms-alices-client",
        &[CS20],
        1,
        &create_session(pending, serial),
    )
}

