//! SP4_MACH_CRED rows (RFC 8881 §18.35.3, §18.37.3, §18.50.3): the principal that created the client is
//! the only one that may destroy its session, bind a connection to it or destroy its client ID. Alice
//! and bob share one krb5i connection (see identity_rows.rs); the outcome each row requires lives in
//! verify/evidence/sessions.toml and is decided by verify/duvet/rowev.py from the capture, never here.
use super::evidence::{Recorder, Rows, create_session, ops};
use super::identity_rows::{
    ALICE_CONTEXT, BOB, BOB_CONTEXT, OP_BIND_CONN_TO_SESSION, OP_CREATE_SESSION,
    OP_DESTROY_CLIENTID, OP_DESTROY_SESSION, OP_EXCHANGE_ID, client_of, destroy_clientid,
    session_of, still_serving,
};
use super::integrity::PRINCIPAL as ALICE;
use super::sessions_rows::{CL10, DS10, SP2, SS18};
use super::*;
use std::fs::File;
use std::path::Path;

/// SP4_MACH_CRED (RFC 8881 §18.35.3).
const SP4_MACH_CRED: u32 = 1;
/// channel_dir_from_client4 CDFC4_FORE_OR_BOTH.
const DIR_FORE_OR_BOTH: u32 = 3;
/// The operations a machine-credential client asks the server to enforce (RFC 8881 §18.35.3 lists
/// EXCHANGE_ID, CREATE_SESSION, DELEGPURGE, DESTROY_SESSION, BIND_CONN_TO_SESSION, DESTROY_CLIENTID),
/// as the second word of a bitmap4: bit `op - 32`.
const MACHINE_ENFORCED: u32 = (1 << (OP_BIND_CONN_TO_SESSION - 32))
    | (1 << (OP_EXCHANGE_ID - 32))
    | (1 << (OP_CREATE_SESSION - 32))
    | (1 << (OP_DESTROY_SESSION - 32))
    | (1 << (OP_DESTROY_CLIENTID - 32));

fn destroy_session(session: &Id) -> Call {
    let mut call = ops(&[OP_DESTROY_SESSION]);
    call.0.extend_from_slice(session);
    call
}

fn bind_to(session: &Id) -> Call {
    let mut call = ops(&[OP_BIND_CONN_TO_SESSION]);
    call.0.extend_from_slice(session);
    call.words(&[DIR_FORE_OR_BOTH, 0]);
    call
}

/// EXCHANGE_ID asking for SP4_MACH_CRED with `MACHINE_ENFORCED` and no spo_must_allow.
fn machine_exchange_id(nonce: u64) -> Result<Call> {
    let mut call = ops(&[OP_EXCHANGE_ID]);
    call.quad(nonce);
    call.opaque(format!("rows-{nonce}-machine").as_bytes())?;
    call.words(&[0, SP4_MACH_CRED, 2, 0, MACHINE_ENFORCED, 0, 0]);
    Ok(call)
}

/// SP4_MACH_CRED (RFC 8881 §18.35.3): the principal that created the client is the only one that may
/// destroy its session, bind a connection to it or destroy its client ID.
pub(crate) fn check(
    (mut a, mut a_capture): (TcpStream, File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut a, &mut a_capture), "machine", peer, build);
    rec.sign(&[ALICE, BOB])?;
    rec.as_principal(ALICE_CONTEXT);
    let sent = rec.call(
        "alice-machine-exchange-id",
        &[CL10],
        1,
        &machine_exchange_id(nonce)?,
    )?;
    let (client, first) = client_of("alice-machine-exchange-id", &sent.reply)?;
    let sent = rec.call(
        "alice-create-session",
        &[],
        1,
        &create_session(client, first),
    )?;
    let session = session_of("alice-create-session", &sent.reply)?;
    rec.as_principal(BOB_CONTEXT);
    rec.call(
        "bob-destroy-session",
        &[DS10],
        1,
        &destroy_session(&session),
    )?;
    rec.call("bob-bind-connection", &[SS18], 1, &bind_to(&session))?;
    rec.as_principal(ALICE_CONTEXT);
    let rows: Rows<'_> = &[DS10, SS18];
    rec.call("alice-still-serving", rows, 2, &still_serving(&session, 1))?;
    // Linux answers CLIENTID_BUSY while the client has a session, before it checks the principal.
    rec.call("alice-destroy-session", &[], 1, &destroy_session(&session))?;
    rec.as_principal(BOB_CONTEXT);
    rec.call("bob-destroy-clientid", &[SP2], 1, &destroy_clientid(client))?;
    rec.as_principal(ALICE_CONTEXT);
    rec.call(
        "alice-destroy-clientid",
        &[SP2],
        1,
        &destroy_clientid(client),
    )?;
    rec.finish(dir)
}
