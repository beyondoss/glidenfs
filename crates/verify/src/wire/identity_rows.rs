//! Rows whose outcome needs two RPCSEC_GSS principals (RFC 8881 §2.4.3, §15.1.6.4, §15.1.13.2,
//! §18.35.3, §18.36.4, §18.37.3, §18.50.3; RFC 2203). Alice and bob each have a context on the same
//! connection, so a session or client ID of one is presented by the other over the same transport and
//! only the principal differs. Both peers run krb5i: GlideNFS grants the two principals on each
//! export, Linux nfsd authenticates them through gssproxy (which gives it each principal). The outcome each row requires lives in
//! verify/evidence/locking.toml and sessions.toml and is decided by verify/duvet/rowev.py from the
//! capture, never here. See verify/EVIDENCE.md "Two principals".
use super::commit_rows::{getfh, handle_after, lookup, putfh};
use super::evidence::{
    Export, OP_PUTROOTFH, Recorder, compound_results, create_session, exchange_id, ops, sequence,
    then,
};
use super::integrity::PRINCIPAL as ALICE;
use super::locking_rows::{TI_03, TI_11, TI_12, TI_14};
use super::*;
use std::fs::File;
use std::path::Path;

/// The second principal of the disposable realm (verify/kerberos.sh).
pub(super) const BOB: &str = "bob@GLIDENFS.TEST";
pub(super) const ALICE_CONTEXT: usize = 0;
pub(super) const BOB_CONTEXT: usize = 1;
pub(super) const OP_BIND_CONN_TO_SESSION: u32 = 41;
pub(super) const OP_EXCHANGE_ID: u32 = 42;
pub(super) const OP_CREATE_SESSION: u32 = 43;
pub(super) const OP_DESTROY_SESSION: u32 = 44;
pub(super) const OP_DESTROY_CLIENTID: u32 = 57;
const OP_LOOKUP: u32 = 15;
const EXPORT_B_SALT: u64 = 0x2b2b_a11c;
const UNCONFIRMED_SALT: u64 = 0x7e57_c0de;

pub(super) fn destroy_clientid(client: u64) -> Call {
    let mut call = ops(&[OP_DESTROY_CLIENTID]);
    call.quad(client);
    call
}

/// The client ID and first CREATE_SESSION sequence id an EXCHANGE_ID answered.
pub(super) fn client_of(step: &str, reply: &[u8]) -> Result<(u64, u32)> {
    let mut res = compound_results(reply)?;
    res.op(OP_EXCHANGE_ID).map_err(|e| format!("{step}: {e}"))?;
    Ok((res.quad()?, res.word()?))
}

pub(super) fn session_of(step: &str, reply: &[u8]) -> Result<Id> {
    let mut res = compound_results(reply)?;
    res.op(OP_CREATE_SESSION)
        .map_err(|e| format!("{step}: {e}"))?;
    res.fixed()
}

/// A SEQUENCE on the session's first slot, then PUTROOTFH: proves the session still serves its owner.
pub(super) fn still_serving(session: &Id, seq: u32) -> Call {
    then(sequence(session, seq, 0, false), &ops(&[OP_PUTROOTFH]))
}

/// A client alice has not confirmed: RFC 8881 §18.36.4 refuses a confirmation by another principal and
/// changes no client record, so alice's own CREATE_SESSION afterwards is judged from the capture.
fn unconfirmed_client(rec: &mut Recorder<'_>, nonce: u64) -> Result<()> {
    let sent = rec.call(
        "alice-exchange-id-unconfirmed",
        &[],
        1,
        &exchange_id(nonce ^ UNCONFIRMED_SALT)?,
    )?;
    let (pending, pending_first) = client_of("alice-exchange-id-unconfirmed", &sent.reply)?;
    rec.as_principal(BOB_CONTEXT);
    rec.call(
        "bob-confirms-alices-client",
        &[TI_12],
        1,
        &create_session(pending, pending_first),
    )?;
    rec.as_principal(ALICE_CONTEXT);
    rec.call(
        "alice-create-session-after",
        &[TI_12],
        1,
        &create_session(pending, pending_first),
    )?;
    // Linux counts bob's refused request in the client ID slot (phase 2 precedes phase 3) and caches the
    // refusal there, so only the next csa_sequence reaches phase 3 for alice; GlideNFS never counted it.
    rec.call(
        "alice-create-session-next-sequence",
        &[TI_12],
        1,
        &create_session(pending, pending_first.wrapping_add(1)),
    )?;
    Ok(())
}

/// Cross-tenant: alice is granted on both exports; a file handle of A is not a file handle of B.
fn foreign_handle(rec: &mut Recorder<'_>, nonce: u64, session: &Id) -> Result<()> {
    let walk = then(
        then(
            then(sequence(session, 2, 0, false), &ops(&[OP_PUTROOTFH])),
            &lookup("v000")?,
        ),
        &getfh(),
    );
    let sent = rec.call("alice-walk-a", &[], 4, &walk)?;
    let handle = handle_after(&sent.reply, &[OP_PUTROOTFH, OP_LOOKUP])?;
    rec.to(Export::B)?;
    rec.as_principal(ALICE_CONTEXT);
    let sent = rec.call(
        "alice-exchange-id-b",
        &[],
        1,
        &exchange_id(nonce ^ EXPORT_B_SALT)?,
    )?;
    let (client_b, first_b) = client_of("alice-exchange-id-b", &sent.reply)?;
    let sent = rec.call(
        "alice-create-session-b",
        &[],
        1,
        &create_session(client_b, first_b),
    )?;
    let session_b = session_of("alice-create-session-b", &sent.reply)?;
    let call = then(sequence(&session_b, 1, 0, false), &putfh(&handle)?);
    rec.call("alice-foreign-handle-on-b", &[TI_03], 2, &call)?;
    Ok(())
}

/// One principal's client against another's, on one connection per export (RFC 2203 contexts of alice
/// and bob share it): wrong-principal EXCHANGE_ID, CREATE_SESSION and DESTROY_CLIENTID, and a file
/// handle of export A presented on export B under a granted principal.
pub(crate) fn check(
    [(mut a, mut a_capture), (mut b, mut b_capture)]: [(TcpStream, File); 2],
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut a, &mut a_capture), "identity", peer, build)
        .with_export_b((&mut b, &mut b_capture));
    rec.sign(&[ALICE, BOB])?;
    rec.to(Export::B)?;
    rec.sign(&[ALICE])?;
    rec.to(Export::A)?;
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
    // Alice's client now has a session: RFC 8881 §15.1.13.2, the owner of a client with valid leased
    // state cannot be taken over by another principal.
    rec.as_principal(BOB_CONTEXT);
    rec.call(
        "bob-exchange-id-same-owner",
        &[TI_11],
        1,
        &exchange_id(nonce)?,
    )?;
    rec.call(
        "bob-create-session-confirmed",
        &[TI_14],
        1,
        &create_session(client, first.wrapping_add(1)),
    )?;
    rec.call(
        "bob-destroy-clientid",
        &[TI_14],
        1,
        &destroy_clientid(client),
    )?;
    rec.as_principal(ALICE_CONTEXT);
    rec.call(
        "alice-still-serving",
        &[TI_14, TI_11],
        2,
        &still_serving(&session, 1),
    )?;
    unconfirmed_client(&mut rec, nonce)?;
    foreign_handle(&mut rec, nonce, &session)?;
    rec.finish(dir)
}
