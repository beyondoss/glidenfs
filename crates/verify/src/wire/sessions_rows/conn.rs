//! Sessions rows that need a second TCP connection to the same export (RFC 8881 §2.10.3.1, §2.10.6.2,
//! §18.37.3). The recorder holds both connections, each with a capture of its own (`client.wire`,
//! `client-c.wire`); `verify/evidence/sessions.toml` decides every row from those bytes.
use super::*;
use crate::wire::commit_rows::{locate, putfh};
use crate::wire::evidence::{Export, exchange_id_as};
use crate::wire::io_recovery_rows::scratch::{create_dir, remove};
use crate::wire::io_recovery_rows::{Claim, close, open_read, opened, reclaim_complete};

/// A directory name the case creates and removes again, so the fixture is unchanged afterwards.
const EOS_DIRECTORY: &str = "sessions-eos";
/// Salt that makes the second client's owner differ from the first's.
const SECOND_CLIENT_SALT: u64 = 0x5e55;
/// Salt of the client owner that restarts (RFC 8881 §18.35.4 case 5).
const RESTART_SALT: u64 = 0x7e57;

pub(crate) fn check(
    case: &'static str,
    [(mut stream, mut capture), (mut second, mut second_capture)]: [(TcpStream, std::fs::File); 2],
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build)
        .with_second_connection((&mut second, &mut second_capture));
    let (client, first) = setup(&mut rec, nonce, &[])?;
    let session = open_session(&mut rec, client, first, &[])?;
    let mut seq = 0;
    let mut next = |cache: bool| {
        seq += 1;
        sequence(&session, seq, 0, cache)
    };
    let (directory, file) = locate(&mut rec, &mut next)?;

    // RFC 8881 §2.10.6: a non-idempotent request is executed exactly once, and §2.10.6.2: its retry may
    // arrive on another connection of the session. A second execution of CREATE would answer EXIST.
    let create = then(
        then(next(true), &putfh(&directory)?),
        &create_dir(EOS_DIRECTORY)?,
    );
    let created = rec.call("eos-create", &[SL1, SL2], 3, &create)?;
    rec.second_connection()?;
    rec.resend("eos-replay-other-conn", &[SL1, SL2], &created.request)?;
    // §2.10.3.1: with SP4_NONE a SEQUENCE on another connection associates it with the fore channel.
    step(&mut rec, "conn2-sequence", &[SS5], 1, &next(false))?;
    rec.to(Export::A)?;
    let removal = then(
        then(next(false), &putfh(&directory)?),
        &remove(EOS_DIRECTORY)?,
    );
    step(&mut rec, "eos-remove", &[], 3, &removal)?;

    // §2.10.2.2: successive operations of one state owner may use different sessions of the same client:
    // OPEN on the first session, CLOSE on a second one that arrives on the second connection.
    rec.second_connection()?;
    let sent = rec.call(
        "create-session-a2",
        &[],
        1,
        &create_session(client, first.wrapping_add(1)),
    )?;
    let mut res = compound_results(&sent.reply)?;
    res.op(43)?;
    let session_2: Id = res.fixed()?;
    rec.to(Export::A)?;
    // A new client owes RECLAIM_COMPLETE before a non-reclaim OPEN is out of grace (§18.51.3).
    step(
        &mut rec,
        "reclaim-complete",
        &[],
        2,
        &then(next(false), &reclaim_complete(false)),
    )?;
    let open = then(
        then(next(false), &putfh(&directory)?),
        &open_read(client, Claim::Null("data"))?,
    );
    let opened_on_1 = rec.call("open-on-session-1", &[SS10], 3, &open)?;
    let stateid = opened(&opened_on_1.reply)?;
    rec.second_connection()?;
    let closing = then(
        then(sequence(&session_2, 1, 0, false), &putfh(&file)?),
        &close(&stateid),
    );
    step(&mut rec, "close-on-session-2", &[SS10], 3, &closing)?;
    step(
        &mut rec,
        "destroy-session-a2",
        &[],
        1,
        &destroy_session(&session_2),
    )?;

    // §2.10.3.1: the second connection also serves a session of another client ID, beside the first.
    let owner = nonce ^ SECOND_CLIENT_SALT;
    let sent = rec.call("exchange-id-b", &[], 1, &exchange_id_as(owner, owner)?)?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    let (client_b, first_b) = (res.quad()?, res.word()?);
    let session_b = open_second(&mut rec, "create-session-b", client_b, first_b)?;
    step(&mut rec, "seq-a-on-conn2", &[SS6], 1, &next(false))?;
    step(
        &mut rec,
        "seq-b-on-conn2",
        &[SS6],
        1,
        &sequence(&session_b, 1, 0, false),
    )?;

    // §18.37.3: DESTROY_SESSION is invoked on a connection associated with the session being destroyed.
    // The first connection never carried session B.
    rec.to(Export::A)?;
    step(
        &mut rec,
        "destroy-unbound",
        &[DS3],
        1,
        &destroy_session(&session_b),
    )?;
    rec.second_connection()?;
    step(
        &mut rec,
        "destroy-bound",
        &[DS3],
        1,
        &destroy_session(&session_b),
    )?;
    let mut gone_b = ops(&[57]);
    gone_b.quad(client_b);
    step(&mut rec, "destroyclient-b", &[], 1, &gone_b)?;
    rec.to(Export::A)?;
    restart_client(&mut rec, nonce ^ RESTART_SALT)?;
    step(
        &mut rec,
        "destroy-session",
        &[],
        1,
        &destroy_session(&session),
    )?;
    let mut gone = ops(&[57]);
    gone.quad(client);
    step(&mut rec, "destroyclient", &[], 1, &gone)?;
    rec.finish(dir)
}

/// CREATE_SESSION for `client` on the connection the recorder is on; returns the session id.
fn open_second(rec: &mut Recorder<'_>, name: &'static str, client: u64, first: u32) -> Result<Id> {
    let sent = rec.call(name, &[], 1, &create_session(client, first))?;
    let mut res = compound_results(&sent.reply)?;
    res.op(43)?;
    res.fixed()
}

/// RFC 8881 §18.35.4 case 5: a confirmed client that sends EXCHANGE_ID with a new verifier gets a new
/// unconfirmed record beside the confirmed one, and the confirming CREATE_SESSION destroys the old record
/// with its sessions.
fn restart_client(rec: &mut Recorder<'_>, owner: u64) -> Result<()> {
    let sent = rec.call("exchange-first", &[CL19], 1, &exchange_id_as(owner, owner)?)?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    let (old, first_old) = (res.quad()?, res.word()?);
    let old_session = open_second(rec, "create-session-old", old, first_old)?;
    let sent = rec.call(
        "exchange-restart",
        &[CL1, CL19],
        1,
        &exchange_id_as(owner, owner ^ 1)?,
    )?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    let (new, first_new) = (res.quad()?, res.word()?);
    step(
        rec,
        "seq-old-unconfirmed",
        &[CL19],
        1,
        &sequence(&old_session, 1, 0, false),
    )?;
    let new_session = open_second(rec, "create-session-new", new, first_new)?;
    step(
        rec,
        "seq-old-confirmed",
        &[CL19],
        1,
        &sequence(&old_session, 2, 0, false),
    )?;
    step(
        rec,
        "destroy-session-new",
        &[],
        1,
        &destroy_session(&new_session),
    )?;
    let mut gone = ops(&[57]);
    gone.quad(new);
    step(rec, "destroyclient-new", &[], 1, &gone)
}
