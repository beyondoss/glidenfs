//! A session ID of export A presented on export B (RFC 8881 §2.10.8.3, §15.1.9.2 "The specified session ID is
//! unknown to the server"). GlideNFS gives each export its own sessions, so an ID of A names nothing on B; Linux
//! nfsd has one session space for both exports of its one server and declares the difference in the table.
//! `verify/evidence/sessions.toml` decides the row from the two captures (`client.wire`, `client-b.wire`).
use super::*;
use crate::wire::evidence::Export;

pub(crate) fn check(
    case: &'static str,
    [(mut a, mut a_capture), (mut b, mut b_capture)]: [(TcpStream, std::fs::File); 2],
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut a, &mut a_capture), case, peer, build)
        .with_export_b((&mut b, &mut b_capture));
    let (client, first) = setup(&mut rec, nonce, &[])?;
    let session = open_session(&mut rec, client, first, &[])?;
    rec.to(Export::B)?;
    let call = then(sequence(&session, 1, 0, false), &ops(&[OP_PUTROOTFH]));
    step(&mut rec, "foreign-session-sequence", &[SS19], 2, &call)?;
    step(
        &mut rec,
        "foreign-session-bind",
        &[SS19],
        1,
        &bind_to(&session, DIR_FORE),
    )?;
    rec.to(Export::A)?;
    step(
        &mut rec,
        "own-session-sequence",
        &[],
        2,
        &then(sequence(&session, 1, 0, false), &ops(&[OP_PUTROOTFH])),
    )?;
    rec.finish(dir)
}
