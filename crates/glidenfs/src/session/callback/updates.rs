//! BACKCHANNEL_CTL over COMPOUND (RFC 8881 §18.33) and the reply path of the
//! callback transport. What was negotiated is read from the channel: only a
//! live callback connection would show it on the wire.
use super::{
    credentials::{SessionId, channel, create_again},
    *,
};
use crate::{
    export::Export,
    session::Bindings,
    sync::lock,
    testing::{AsSession, BACK},
    volume::Volume,
};
use glidenfs_state::ClientId;
use std::io;

/// AUTH_NONE followed by an unknown (but correctly encoded) GSS handle.
/// RFC 8881 §18.33.3 requires NOENT even if another option was offered.
const MISSING_GSS: &[u32] = &[2, 0, 6, 3, 4, 1, 4, 2];

/// A session of a new client, its callback program 123 under AUTH_NONE.
fn fixture() -> Result<(Export, ClientId, SessionId)> {
    let export = crate::testing::export(Volume::new(std::path::Path::new("."))?)?;
    let client = super::credentials::new_client(&export, b"client")?;
    let session = create(&export, client, 1, 123, 8192)?;
    Ok((export, client, session))
}

fn create(
    export: &Export,
    client: ClientId,
    seq: u32,
    program: u32,
    cached: u32,
) -> Result<SessionId> {
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[seq, 0]);
    for _ in 0..2 {
        arg.words(&[0, 8192, 8192, cached, 128, 8, 0]);
    }
    arg.words(&[program, 1, 0]);
    let mut reply = Output::default();
    export.create_session(&arg.0, &mut reply, &mut Bindings::default())?;
    Ok(Input(&reply.0).fixed()?)
}

/// SEQUENCE, BACKCHANNEL_CTL and a sentinel PUTROOTFH, which checks both
/// argument consumption and stop-on-first-error.
fn control(
    export: &Export,
    id: SessionId,
    slot: u32,
    program: u32,
    offer: &[u32],
    status: u32,
) -> Result<()> {
    let mut call = Output::default();
    call.words(&[0, 1, 3, 53]);
    call.0.extend_from_slice(&id);
    call.words(&[1, slot, 7, 1, 40, program]);
    call.words(offer);
    call.word(24);
    let mut reply = Output(vec![0; 28]);
    crate::nfs::compound(
        &mut Input(&call.0),
        &mut reply,
        export,
        &mut crate::nfs::Call::new(call.0.len() + 64, &mut Bindings::default()),
    )?;
    let mut result = Input(&reply.0);
    result.take(28)?;
    assert_eq!(result.word()?, status);
    result.opaque(0)?;
    // An offer that does not decode is BACKCHANNEL_CTL's own BADXDR result,
    // after SEQUENCE and before the sentinel (RFC 8881 §15.1.1.1, §16.2.3).
    assert_eq!(result.word()?, if status == 0 { 3 } else { 2 });
    assert_eq!(result.word()?, 53);
    assert_eq!(result.word()?, 0);
    result.take(32)?;
    assert_eq!(result.word()?, 1); // No callback transport, including on replay.
    assert_eq!(result.word()?, 40);
    assert_eq!(result.word()?, status);
    if status == 0 {
        assert_eq!(result.word()?, 24);
        assert_eq!(result.word()?, 0);
    }
    Ok(result.end()?)
}

/// The program and credential stored for `session`.
fn stored(export: &Export, session: SessionId) -> Result<(u32, String)> {
    let channel = channel(export, session)?;
    let routes = lock(&channel.routes)?;
    let security = match &routes.config.security {
        Security::Unavailable => "unavailable".to_owned(),
        Security::AuthNone => "none".to_owned(),
        Security::Gss(_) => "gss".to_owned(),
        Security::AuthSys {
            stamp,
            machine,
            uid,
            gid,
            groups,
        } => format!("sys {stamp} {machine:?} {uid} {gid} {groups:?}"),
    };
    Ok((routes.config.program, security))
}

#[test]
fn callback_update_and_replay() -> Result<()> {
    let (export, client, id) = fixture()?;
    let second = create_again(&export, client, 2, 8)?;
    let offered = &[
        2,
        1,
        99,
        4,
        u32::from_be_bytes(*b"host"),
        1000,
        1001,
        2,
        4,
        6,
        0,
    ];
    let untouched = stored(&export, second)?;
    control(&export, id, 0, 456, offered, 0)?;
    let machine: &[u8] = b"host";
    assert_eq!(
        stored(&export, id)?,
        (456, format!("sys 99 {machine:?} 1000 1001 [4, 6]"))
    );
    control(&export, id, 1, 789, &[0], 0)?;
    control(&export, id, 0, 456, offered, 0)?;
    assert_eq!(stored(&export, id)?, (789, "unavailable".to_owned()));
    control(&export, id, 2, 999, &[1, 0], 0)?;
    assert_eq!(stored(&export, id)?, (999, "none".to_owned()));
    assert_eq!(stored(&export, second)?, untouched);
    Ok(())
}

#[test]
fn callback_update_rejects_missing_gss_and_bad_xdr() -> Result<()> {
    let (export, _, id) = fixture()?;
    control(&export, id, 0, 456, MISSING_GSS, 2)?;
    control(&export, id, 1, 456, &[1, 1, 0], 10036)?;
    control(&export, id, 2, 456, &[1, 2], 10036)?;
    control(&export, id, 3, 456, &[1, 1, 99, 0, 1, 2, 17], 10036)?;
    control(&export, id, 4, 456, &[1, 6, 1, 0, 0], 2)?;
    control(
        &export,
        id,
        5,
        456,
        &[17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        22,
    )?;
    assert_eq!(stored(&export, id)?, (123, "none".to_owned()));
    Ok(())
}

#[test]
fn callback_update_must_fit_before_it_is_published() -> Result<()> {
    let (export, client, _) = fixture()?;
    let session = create(&export, client, 2, 124, 88)?;
    // An 88-byte cache can hold SEQUENCE and the update, with no space
    // left for the following PUTROOTFH result.
    control(&export, session, 0, 456, &[0], 10067)?;
    control(&export, session, 0, 456, &[0], 10067)?;
    assert_eq!(stored(&export, session)?, (124, "none".to_owned()));
    Ok(())
}

#[test]
fn callback_retirement_rejects_a_late_acknowledgement() -> Result<()> {
    let (export, _, id) = fixture()?;
    let mut a = Bindings::default();
    let mut b = Bindings::default();
    for link in [&mut a, &mut b] {
        export.bind(link, id, BACK)?;
        link.back
            .flush(&mut Output::default(), &mut io::sink())
            // discard: test fixture
            .map_err(|_| BAD_XDR)?;
    }
    let in_flight = channel(&export, id)?;
    a.back.reply(1, &[0; 16], &export)?;
    assert_eq!(in_flight.status(), 0);
    export.destroy_session(AsSession::id(id), &mut a)?;
    assert_eq!(in_flight.status(), CB_PATH_DOWN);
    b.back.reply(1, &[0; 16], &export)?;
    assert_eq!(in_flight.status(), CB_PATH_DOWN);
    Ok(())
}

#[test]
fn auth_short_only_confirms_a_well_formed_sys_reply() -> Result<()> {
    let (export, _, id) = fixture()?;
    let session = channel(&export, id)?;
    let mut link = Bindings::default();
    export.bind(&mut link, id, BACK)?;
    let mut short = Output::default();
    short.words(&[0, 2, 12, 2, 4, 42, 0]);
    let mut probe = |xid, payload: &[u8]| -> Result<_> {
        link.back
            .flush(&mut Output::default(), &mut io::sink())
            // discard: test fixture
            .map_err(|_| BAD_XDR)?;
        link.back.reply(xid, payload, &export)?;
        Ok(session.status())
    };
    assert_eq!(probe(1, &short.0)?, CB_PATH_DOWN);
    let sys = &[1, 1, 99, 0, 1000, 1001, 0];
    control(&export, id, 0, 456, sys, 0)?;
    short.patch(16, 20)?;
    assert_eq!(probe(2, &short.0)?, CB_PATH_DOWN);
    control(&export, id, 1, 456, sys, 0)?;
    short.patch(16, 4)?;
    assert_eq!(probe(3, &short.0)?, 0);
    Ok(())
}
