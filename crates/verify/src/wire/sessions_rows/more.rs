//! Sessions rows on fresh state (RFC 8881 §2.4.3, §18.33.3, §18.36.3, §18.36.4, §18.50.3): BACKCHANNEL_CTL, a
//! CREATE_SESSION inside another session's COMPOUND, a CREATE_SESSION that fails after phase 2, and a client ID
//! destroyed twice. Every group has a client ID or slot of its own, so one step's sequence state cannot reach the
//! next. `verify/evidence/sessions.toml` decides each row from the capture.
use super::*;
use crate::wire::commit_rows::{locate, putfh};
use crate::wire::evidence::{CB_PROGRAM, exchange_id_as, granted};
use crate::wire::io_recovery_rows::{Claim, close, open_read, opened, reclaim_complete};

const OP_DESTROY_CLIENTID: u32 = 57;

/// callback_sec_flavor AUTH_SYS and RPCSEC_GSS (RFC 8881 §18.33.1, `callback_sec_parms4`).
const AUTH_SYS: u32 = 1;
const RPCSEC_GSS: u32 = 6;
/// RPC_GSS_SVC_INTEGRITY (RFC 2203 §5): the service a back handle asks for.
const GSS_SERVICE_INTEGRITY: u32 = 2;
const CALLBACK_STAMP: u32 = 0x5e55_1011;
const CALLBACK_MACHINE: &str = "sessions-more";
/// RPCSEC_GSS handles no server issued (RFC 8881 §18.33.3: "does not exist on the server").
const UNKNOWN_FORE_HANDLE: [u8; 8] = [0xa5; 8];
const UNKNOWN_BACK_HANDLE: [u8; 8] = [0x5a; 8];
/// Bytes of the last three words `create_session` writes: `csa_cb_program`, one parameter, AUTH_NONE.
const CALLBACK_TAIL: usize = 12;
/// Salts that give each client of the case an owner of its own.
const CREATE_INSIDE_SALT: u64 = 0xd1d1;
const FAILED_CREATE_SALT: u64 = 0xf1f1;
const DESTROYED_SALT: u64 = 0xe1e1;
/// A COMPOUND tag that is not UTF-8 (RFC 8881 §16.2.3, Table 15).
const NOT_UTF8: &[u8] = &[0xff, 0xfe];
/// The slot of the session `backchannel` used that the tag steps leave alone.
const TAG_SLOT: u32 = 3;
/// `CREATE_SESSION4_FLAG_CONN_BACK_CHAN` (RFC 8881 §18.36.3) and where `create_session` writes `csa_flags`: after the
/// operation word, the client ID and `csa_sequence`.
const CONN_BACK_CHAN: u32 = 2;
const CREATE_FLAGS_AT: usize = 16;
const CALLBACK_SALT: u64 = 0xcb0cb0;
const OWNER_SALT: u64 = 0xa0a0;
const FOREIGN_SALT: u64 = 0xb0b0;

/// The callback security parameter a BACKCHANNEL_CTL or CREATE_SESSION carries.
enum Parm {
    AuthSys,
    UnknownGssHandle,
}

impl Parm {
    fn encode(&self, call: &mut Call) -> Result<()> {
        match self {
            Self::AuthSys => {
                call.words(&[AUTH_SYS, CALLBACK_STAMP]);
                call.opaque(CALLBACK_MACHINE.as_bytes())?;
                call.words(&[1000, 1000, 0]);
            }
            Self::UnknownGssHandle => {
                call.words(&[RPCSEC_GSS, GSS_SERVICE_INTEGRITY]);
                call.opaque(&UNKNOWN_FORE_HANDLE)?;
                call.opaque(&UNKNOWN_BACK_HANDLE)?;
            }
        }
        Ok(())
    }
}

/// BACKCHANNEL_CTL with the recorder's callback program and one security parameter.
fn backchannel_ctl(parm: &Parm) -> Result<Call> {
    let mut call = ops(&[OP_BACKCHANNEL_CTL, CB_PROGRAM, 1]);
    parm.encode(&mut call)?;
    Ok(call)
}

/// CREATE_SESSION whose one callback parameter is `parm` instead of AUTH_NONE.
fn create_session_with(client: u64, serial: u32, parm: &Parm) -> Result<Call> {
    let mut call = create_session(client, serial);
    call.0.truncate(call.0.len() - CALLBACK_TAIL);
    call.words(&[CB_PROGRAM, 1]);
    parm.encode(&mut call)?;
    Ok(call)
}

fn destroy_clientid(client: u64) -> Call {
    let mut call = ops(&[OP_DESTROY_CLIENTID]);
    call.quad(client);
    call
}

/// A SEQUENCE on the first slot, then PUTROOTFH: proves the session still serves its client.
fn still_serving(session: &Id, serial: u32) -> Call {
    then(sequence(session, serial, 0, false), &ops(&[OP_PUTROOTFH]))
}

fn exchange(rec: &mut Recorder<'_>, step: &'static str, owner: u64) -> Result<(u64, u32)> {
    let sent = rec.call(step, &[], 1, &exchange_id_as(owner, owner)?)?;
    let mut res = compound_results(&sent.reply)?;
    res.op(OP_EXCHANGE_ID)?;
    Ok((res.quad()?, res.word()?))
}

pub(crate) fn check(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build);
    let (client, first) = setup(&mut rec, nonce, &[])?;
    let session = open_session(&mut rec, client, first, &[])?;
    backchannel(&mut rec, &session)?;
    callback_path(&mut rec, peer, nonce ^ CALLBACK_SALT)?;
    bad_tag(&mut rec, &session)?;
    create_inside_sequence(&mut rec, &session, nonce ^ CREATE_INSIDE_SALT)?;
    failed_create(&mut rec, nonce ^ FAILED_CREATE_SALT)?;
    destroyed_twice(&mut rec, nonce ^ DESTROYED_SALT)?;
    foreign_stateid(&mut rec, nonce ^ OWNER_SALT, nonce ^ FOREIGN_SALT)?;
    rec.finish(dir)
}

/// RFC 8881 §18.33.3: BACKCHANNEL_CTL replaces the callback program, its retry is answered from the slot,
/// and a GSS handle the server never issued is NOENT. Slot 0 of the session carries all three.
fn backchannel(rec: &mut Recorder<'_>, session: &Id) -> Result<()> {
    let control = then(
        sequence(session, 1, 0, true),
        &backchannel_ctl(&Parm::AuthSys)?,
    );
    let sent = rec.call("bc-ctl", &[BC2], 2, &control)?;
    rec.resend("bc-ctl-replay", &[BC5], &sent.request)?;
    let unknown = then(
        sequence(session, 2, 0, false),
        &backchannel_ctl(&Parm::UnknownGssHandle)?,
    );
    step(rec, "bc-ctl-unknown-handle", &[BC3], 2, &unknown)
}

/// RFC 8881 §18.36.3: a CREATE_SESSION after SEQUENCE has no direct relation to that session, though both may
/// belong to one client ID; here the client ID is another one. Its retry (§18.36.4: csa_sequence is the client
/// ID's, apart from the SEQUENCE slot) is answered with the same session.
fn create_inside_sequence(rec: &mut Recorder<'_>, session: &Id, owner: u64) -> Result<()> {
    let (client, first) = exchange(rec, "exchange-id-d", owner)?;
    let create = then(
        sequence(session, 1, 1, false),
        &create_session(client, first),
    );
    rec.call("create-in-sequence", &[CS2], 2, &create)?;
    let retry = then(
        sequence(session, 2, 1, false),
        &create_session(client, first),
    );
    rec.call("create-in-sequence-retry", &[CS18, CS23], 2, &retry)?;
    step(
        rec,
        "destroyclient-d-busy",
        &[CS2],
        1,
        &destroy_clientid(client),
    )
}

/// RFC 8881 §18.36.4 phase 2 sets the client ID's slot before the later phases: a CREATE_SESSION that fails on a
/// GSS handle no server issued (§18.36.3) is replayed as that failure, and the next csa_sequence goes on.
fn failed_create(rec: &mut Recorder<'_>, owner: u64) -> Result<()> {
    let (client, first) = exchange(rec, "exchange-id-f", owner)?;
    let failing = create_session_with(client, first, &Parm::UnknownGssHandle)?;
    let sent = rec.call("create-unknown-gss", &[CS13], 1, &failing)?;
    rec.resend("create-unknown-gss-replay", &[CS17], &sent.request)?;
    step(
        rec,
        "create-after-failed",
        &[CS17],
        1,
        &create_session(client, first.wrapping_add(1)),
    )
}

/// RFC 8881 §2.4.3: a new EXCHANGE_ID with the same verifier never deletes state; §18.50.3: a client ID with no
/// session left is destroyed once and is not recognized afterwards (§15.1.13.5).
fn destroyed_twice(rec: &mut Recorder<'_>, owner: u64) -> Result<()> {
    let (client, first) = exchange(rec, "exchange-id-e", owner)?;
    let sent = rec.call("create-session-e", &[], 1, &create_session(client, first))?;
    let (session, _) = granted(&sent.reply)?;
    rec.call(
        "exchange-id-e-again",
        &[],
        1,
        &exchange_id_as(owner, owner)?,
    )?;
    step(
        rec,
        "e-still-serving",
        &[CL27],
        2,
        &still_serving(&session, 1),
    )?;
    step(rec, "destroy-session-e", &[], 1, &destroy_session(&session))?;
    step(rec, "destroyclient-e", &[], 1, &destroy_clientid(client))?;
    step(
        rec,
        "destroyclient-e-again",
        &[CL35],
        1,
        &destroy_clientid(client),
    )
}

/// RFC 8881 §18.46.4: a stateid names state of the client of the session it arrives on, so another client's
/// session cannot use it (`BAD_STATEID`), and the owner's open is untouched.
fn foreign_stateid(rec: &mut Recorder<'_>, owner: u64, other: u64) -> Result<()> {
    let (client, first) = exchange(rec, "exchange-id-owner", owner)?;
    let sent = rec.call(
        "create-session-owner",
        &[],
        1,
        &create_session(client, first),
    )?;
    let (session, _) = granted(&sent.reply)?;
    let mut serial = 0;
    let mut next = |cache: bool| {
        serial += 1;
        sequence(&session, serial, 0, cache)
    };
    let (directory, file) = locate(rec, &mut next)?;
    step(
        rec,
        "reclaim-complete-owner",
        &[],
        2,
        &then(next(false), &reclaim_complete(false)),
    )?;
    let open = then(
        then(next(false), &putfh(&directory)?),
        &open_read(client, Claim::Null("data"))?,
    );
    let opened_reply = rec.call("open-owner", &[], 3, &open)?;
    let stateid = opened(&opened_reply.reply)?;
    let (other_client, other_first) = exchange(rec, "exchange-id-foreign", other)?;
    let sent = rec.call(
        "create-session-foreign",
        &[],
        1,
        &create_session(other_client, other_first),
    )?;
    let (foreign, _) = granted(&sent.reply)?;
    let closing = then(
        then(sequence(&foreign, 1, 0, false), &putfh(&file)?),
        &close(&stateid),
    );
    step(rec, "foreign-stateid-close", &[SQ22, SS1], 3, &closing)?;
    let closing = then(then(next(false), &putfh(&file)?), &close(&stateid));
    step(rec, "owner-close", &[SQ22], 3, &closing)
}

/// RFC 8881 §16.2.3 Table 15: a COMPOUND whose tag is not UTF-8 is answered INVAL, and it does not execute its
/// SEQUENCE: the same sequence id on the same slot is then a new request that executes.
fn bad_tag(rec: &mut Recorder<'_>, session: &Id) -> Result<()> {
    let call = then(sequence(session, 1, TAG_SLOT, true), &ops(&[OP_PUTROOTFH]));
    rec.call_header("tag-not-utf8-sequence", &[SQ23], (1, NOT_UTF8, 2), &call)?;
    step(rec, "tag-utf8-same-sequence", &[SQ23], 2, &call)
}

/// RFC 8881 §18.36.3: the server uses the callback program the session offered and only the flavor it offered
/// (AUTH_SYS). GlideNFS probes the path with CB_NULL, which the recorder answers; Linux nfsd 6.12 sends none, so
/// only GlideNFS has a callback to decode.
fn callback_path(rec: &mut Recorder<'_>, peer: Peer, owner: u64) -> Result<()> {
    let (client, first) = exchange(rec, "exchange-id-cb", owner)?;
    let mut call = create_session_with(client, first, &Parm::AuthSys)?;
    call.0
        .get_mut(CREATE_FLAGS_AT..CREATE_FLAGS_AT + 4)
        .ok_or("short CREATE_SESSION")?
        .copy_from_slice(&CONN_BACK_CHAN.to_be_bytes());
    let sent = rec.call("create-session-cb", &[], 1, &call)?;
    let (session, _) = granted(&sent.reply)?;
    step(
        rec,
        "seq-after-create-cb",
        &[],
        1,
        &sequence(&session, 1, 0, false),
    )?;
    if peer == Peer::GlideNfs {
        rec.callback("cb-null", &[CS12, SP3])?;
    }
    Ok(())
}
