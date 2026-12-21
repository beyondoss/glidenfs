//! Rows of the pynfs SEQUENCE and trunking tests that use a second TCP connection to the export (RFC 8881
//! §2.10.3.1, §2.10.2, §18.46.3). The recorder holds both connections, each with a capture of its own
//! (`client.wire`, `client-c.wire`).
use super::super::evidence::{Export, Recorder, create_session, granted, ops};
use super::super::*;
use super::clients::{Session, confirm, new_client};
use super::{SEQ4, TRUNK1, TRUNK2};
use std::path::Path;

const OP_DESTROY_SESSION: u32 = 44;

pub(crate) fn check(
    case: &'static str,
    [(mut stream, mut capture), (mut second, mut second_capture)]: [(TcpStream, std::fs::File); 2],
    nonce: u64,
    (peer, build, dir): (Peer, &str, &Path),
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build)
        .with_second_connection((&mut second, &mut second_capture));

    // SEQ4: a SEQUENCE on a connection the session has not seen binds that connection (§2.10.3.1).
    let client = new_client(&mut rec, ("q4-exchange", &[]), (nonce, "q4"))?;
    let mut session = confirm(&mut rec, ("q4-session", &[]), client)?;
    session.call(&mut rec, ("q4-first", &[SEQ4]), (&Call::default(), 0))?;
    rec.second_connection()?;
    session.call(
        &mut rec,
        ("q4-unbound-connection", &[SEQ4]),
        (&Call::default(), 0),
    )?;
    rec.to(Export::A)?;

    // TRUNK1: one client, two sessions (§2.10.2).
    let client = new_client(&mut rec, ("t1-exchange", &[]), (nonce, "t1"))?;
    let mut first = confirm(&mut rec, ("t1-session", &[TRUNK1, TRUNK2]), client)?;
    let sent = rec.call(
        "t1-session-2",
        &[TRUNK1, TRUNK2],
        1,
        &create_session(client.id, client.first + 1),
    )?;
    let mut second_session = Session {
        id: granted(&sent.reply)?.0,
        next: 1,
    };
    // TRUNK2: both sessions work, the first is destroyed, the second still works.
    first.call(&mut rec, ("t2-first", &[TRUNK2]), (&Call::default(), 0))?;
    second_session.call(&mut rec, ("t2-second", &[TRUNK2]), (&Call::default(), 0))?;
    let mut destroy = ops(&[OP_DESTROY_SESSION]);
    destroy.0.extend_from_slice(&first.id);
    rec.call("t2-destroy-first", &[TRUNK2], 1, &destroy)?;
    second_session.call(
        &mut rec,
        ("t2-second-after", &[TRUNK2]),
        (&Call::default(), 0),
    )?;
    rec.finish(dir)
}
