//! RPCSEC_GSS callbacks on the integrity export (RFC 8881 §§2.10.3, 2.10.8.2,
//! 18.33.3, 18.36.3; RFC 2203 §§5.3.1, 5.3.3.2, 5.3.3.4.2). The client side
//! of every frame is written from the RFCs against libgssapi, not from the
//! server's encoder. Run under the disposable realm:
//! `bash verify/kerberos.sh cargo test -p glidenfs --features krb5i callback::gss`.
use super::{
    credentials::{SessionId, channel},
    *,
};
use crate::{
    rpc::krb5i::Acceptor,
    session::Bindings,
    status::{INVAL, NOENT},
    sync::lock,
    testing::AsSession,
    volume::Volume,
};
use glidenfs_state::ClientId;
use libgssapi::{
    context::{ClientCtx, CtxFlags, SecurityContext},
    name::Name,
    oid::{GSS_MECH_KRB5, GSS_NT_KRB5_PRINCIPAL},
};

const SERVICE: &str = "nfs/localhost@GLIDENFS.TEST";
const BACK: &[u8] = b"back-handle";
const CB_PROGRAM: u32 = 0x4000_0000;

// The client asks for integrity and mutual authentication (RFC 2744 §5.1:
// GSS_C_INTEG_FLAG 32, GSS_C_MUTUAL_FLAG 2): two different bits, so the union
// below is the same set whether it is built with `|` or `^`.
const _: () = assert!(CtxFlags::GSS_C_INTEG_FLAG.bits() & CtxFlags::GSS_C_MUTUAL_FLAG.bits() == 0);

pub(crate) struct Fixture {
    pub(crate) export: crate::export::Export,
    pub(crate) client: ClientCtx,
    pub(crate) handle: [u8; 16],
}

pub(crate) fn fixture() -> Result<Fixture> {
    fixture_asking(CtxFlags::GSS_C_INTEG_FLAG | CtxFlags::GSS_C_MUTUAL_FLAG)
}

/// `fixture` with a client context that asks for `want`.
fn fixture_asking(want: CtxFlags) -> Result<Fixture> {
    let acceptor = Acceptor::new(SERVICE, "alice@GLIDENFS.TEST")?;
    // discard: test fixture; the target name is a constant
    let target = Name::new(SERVICE.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL)).map_err(|_| INVAL)?;
    let mut client = ClientCtx::new(None, target, want, Some(GSS_MECH_KRB5));
    let handle = acceptor.adopt_for_test(&mut client)?;
    let mut export = crate::testing::export(Volume::new(std::path::Path::new("."))?)?;
    export.integrity = Some(acceptor);
    Ok(Fixture {
        export,
        client,
        handle,
    })
}

pub(crate) fn gss(service: u32, from_server: &[u8]) -> Result<Output> {
    gss_back(service, from_server, BACK)
}

/// An RPCSEC_GSS alternative whose gcbp_handle_from_client is `back`.
pub(crate) fn gss_back(service: u32, from_server: &[u8], back: &[u8]) -> Result<Output> {
    let mut alt = Output::default();
    alt.words(&[6, service]);
    alt.opaque(from_server)?;
    alt.opaque(back)?;
    Ok(alt)
}

fn sys() -> Result<Output> {
    let mut alt = Output::default();
    alt.words(&[1, 7]);
    alt.opaque(b"host")?;
    alt.words(&[1000, 1000, 0]);
    Ok(alt)
}

fn none() -> Output {
    let mut alt = Output::default();
    alt.word(0);
    alt
}

// csa_cb_program, csa_sec_parms<>.
fn offer(alts: &[Output]) -> Output {
    let mut out = Output::default();
    out.words(&[CB_PROGRAM, u32::try_from(alts.len()).unwrap_or(u32::MAX)]);
    for alt in alts {
        out.0.extend_from_slice(&alt.0);
    }
    out
}

pub(crate) fn create(
    f: &Fixture,
    bindings: &mut Bindings,
    alts: &[Output],
) -> Result<(SessionId, u32)> {
    create_sized(f, bindings, alts, 8192)
}

/// `create` with a back channel whose ca_maxrequestsize is `request`.
pub(crate) fn create_sized(
    f: &Fixture,
    bindings: &mut Bindings,
    alts: &[Output],
    request: u32,
) -> Result<(SessionId, u32)> {
    let mut arg = Output::default();
    let mut x = Output::default();
    // Each call is a new client: the same owner would replay the first session.
    static CLIENTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = CLIENTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    x.quad(1);
    x.opaque(format!("client{n}").as_bytes())?;
    x.words(&[0, 0, 0]);
    let mut reply = Output::default();
    f.export.exchange(&x.0, &mut reply)?;
    let client = ClientId(Input(&reply.0).quad()?);
    arg.quad(client.0);
    arg.words(&[1, 2]); // CREATE_SESSION4_FLAG_CONN_BACK_CHAN
    for max_request in [8192, request] {
        arg.words(&[0, max_request, 8192, 8192, 128, 8, 0]);
    }
    arg.0.extend_from_slice(&offer(alts).0);
    let mut reply = Output::default();
    f.export.create_session(&arg.0, &mut reply, bindings)?;
    let mut x = Input(&reply.0);
    let id = x.fixed()?;
    x.word()?;
    Ok((id, x.word()?))
}

/// BACKCHANNEL_CTL as the request `serial` of slot 0 of `session`.
fn control(f: &Fixture, session: SessionId, serial: u32, alts: &[Output]) -> Result<()> {
    let mut call = Output::default();
    call.words(&[0, 1, 2, 53]);
    call.0.extend_from_slice(&session);
    call.words(&[serial, 0, 0, 0, 40]);
    call.0.extend_from_slice(&offer(alts).0);
    let mut reply = Output::default();
    crate::nfs::compound(
        &mut Input(&call.0),
        &mut reply,
        &f.export,
        &mut crate::nfs::Call::new(call.0.len() + 64, &mut Bindings::default()),
    )?;
    match Input(&reply.0).word()? {
        0 => Ok(()),
        status => Err(crate::xdr::Status(status)),
    }
}

fn security(f: &Fixture, session: SessionId) -> Result<Security> {
    let channel = channel(&f.export, session)?;
    let routes = lock(&channel.routes)?;
    Ok(match &routes.config.security {
        Security::Gss(g) => Security::Gss(Gss {
            handle: g.handle.clone(),
            peer: g.peer.clone(),
        }),
        Security::AuthNone => Security::AuthNone,
        Security::Unavailable => Security::Unavailable,
        Security::AuthSys { .. } => return Err(INVAL),
    })
}

// What a client sees on the wire: one RPC record.
pub(crate) struct Call<'a> {
    pub(crate) xid: u32,
    pub(crate) seq: u32,
    // The arguments, unwrapped and verified.
    pub(crate) args: &'a [u8],
}

fn record(bytes: &[u8]) -> Result<&[u8]> {
    let mut x = Input(bytes);
    let mark = x.word()?;
    assert_eq!(
        mark & 0x7fff_ffff,
        u32::try_from(bytes.len() - 4).unwrap_or(0)
    );
    assert_ne!(mark & 0x8000_0000, 0);
    bytes.get(4..).ok_or(BAD_XDR)
}

// RFC 2203 §5.3.1 from the receiver's side.
pub(crate) fn receive<'a>(f: &mut Fixture, wire: &'a [u8], procedure: u32) -> Result<Call<'a>> {
    receive_for(f, wire, procedure, BACK)
}

/// `receive` for a call made under the client's gcbp_handle `back`.
pub(crate) fn receive_for<'a>(
    f: &mut Fixture,
    wire: &'a [u8],
    procedure: u32,
    back: &[u8],
) -> Result<Call<'a>> {
    let body = record(wire)?;
    let mut x = Input(body);
    let xid = x.word()?;
    assert_eq!(x.word()?, 0, "CALL");
    assert_eq!(x.word()?, 2, "RPC version");
    assert_eq!(x.word()?, CB_PROGRAM);
    assert_eq!(x.word()?, 1);
    assert_eq!(x.word()?, procedure);
    assert_eq!(x.word()?, 6, "RPCSEC_GSS credential");
    let mut cred = Input(x.opaque(400)?);
    let header = body.get(..body.len() - x.0.len()).ok_or(BAD_XDR)?;
    assert_eq!(x.word()?, 6, "RPCSEC_GSS verifier");
    let mic = x.opaque(400)?;
    // discard: test fixture; a failed MIC is the assertion
    f.client.verify_mic(header, mic).map_err(|_| BAD_XDR)?;
    assert_eq!(cred.word()?, 1, "rpc_gss_vers_1");
    assert_eq!(cred.word()?, 0, "RPCSEC_GSS_DATA");
    let seq = cred.word()?;
    assert_eq!(cred.word()?, 2, "rpc_gss_svc_integrity");
    assert_eq!(cred.opaque(400)?, back, "gcbp_handle_from_client");
    cred.end()?;
    let data = x.opaque(usize::MAX)?;
    let tag = x.opaque(usize::MAX)?;
    x.end()?;
    // discard: test fixture; a failed MIC is the assertion
    f.client.verify_mic(data, tag).map_err(|_| BAD_XDR)?;
    let mut data = Input(data);
    assert_eq!(data.word()?, seq, "databody_integ.seq_num");
    Ok(Call {
        xid,
        seq,
        args: data.0,
    })
}

// RFC 2203 §5.3.3.2 and §5.3.3.4.2: the reply to an integrity call.
pub(crate) fn answer(f: &mut Fixture, call: &Call<'_>, results: &[u8]) -> Result<Vec<u8>> {
    let verifier = f
        .client
        .get_mic(&call.seq.to_be_bytes())
        // discard: test fixture; a failed MIC is the assertion
        .map_err(|_| INVAL)?;
    let mut data = call.seq.to_be_bytes().to_vec();
    data.extend_from_slice(results);
    // discard: test fixture; a failed MIC is the assertion
    let tag = f.client.get_mic(&data).map_err(|_| INVAL)?;
    let mut out = Output::default();
    out.words(&[0, 6]);
    out.opaque(&verifier)?;
    out.word(0);
    out.opaque(&data)?;
    out.opaque(&tag)?;
    Ok(out.0)
}

pub(crate) fn flush(bindings: &mut Bindings) -> Result<Vec<u8>> {
    let mut wire = Vec::new();
    bindings
        .back
        .flush(&mut Output::default(), &mut wire)
        // discard: test fixture
        .map_err(|_| INVAL)?;
    Ok(wire)
}

// Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
#[test]
fn an_integrity_offer_is_chosen_over_unprotected_ones() -> Result<()> {
    let f = fixture()?;
    let mut bindings = Bindings::default();
    let (id, flags) = create(&f, &mut bindings, &[sys()?, none(), gss(2, &f.handle)?])?;
    // RFC 8881 §2.10.8.2: the server may use any offered flavor. The
    // protected export uses only the RPCSEC_GSS one.
    assert_eq!(flags & 2, 2);
    assert!(matches!(security(&f, id)?, Security::Gss(_)));
    Ok(())
}

// Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
#[test]
fn an_offer_with_no_usable_credential_claims_no_backchannel() -> Result<()> {
    let f = fixture()?;
    for alts in [
        vec![sys()?],
        vec![none()],
        vec![gss(3, &f.handle)?],
        vec![gss(1, &f.handle)?],
    ] {
        let mut bindings = Bindings::default();
        let (id, flags) = create(&f, &mut bindings, &alts)?;
        // §18.36.3: csr_flags must not claim a channel the server will not use.
        assert_eq!(flags & 2, 0);
        assert!(matches!(security(&f, id)?, Security::Unavailable));
        assert!(flush(&mut bindings)?.is_empty());
        // BACKCHANNEL_CTL succeeds and leaves no usable path.
        control(&f, id, 1, &alts)?;
        assert!(matches!(security(&f, id)?, Security::Unavailable));
    }
    Ok(())
}

// Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
#[test]
fn an_unknown_fore_handle_is_noent_even_beside_a_good_offer() -> Result<()> {
    let f = fixture()?;
    let mut bindings = Bindings::default();
    let (id, _) = create(&f, &mut bindings, &[gss(2, &f.handle)?])?;
    for (serial, alts) in (1..).zip([
        vec![gss(2, &[9; 16])?],
        vec![gss(2, &f.handle)?, gss(2, &[9; 16])?],
        vec![gss(2, &[9; 16])?, gss(2, &f.handle)?],
        vec![none(), gss(2, b"")?],
    ]) {
        assert_eq!(control(&f, id, serial, &alts), Err(NOENT));
    }
    // The failed updates changed nothing (§18.33.3).
    assert!(matches!(security(&f, id)?, Security::Gss(_)));
    control(&f, id, 5, &[gss(2, &f.handle)?])?;
    Ok(())
}

// One back-bound session, with its CB_NULL probe on the wire and unanswered.
#[allow(clippy::type_complexity)]
fn probed() -> Result<(Fixture, Bindings, Arc<Backchannel>, SessionId, Vec<u8>)> {
    probed_on(fixture()?)
}

type Probed = (Fixture, Bindings, Arc<Backchannel>, SessionId, Vec<u8>);

fn probed_on(mut f: Fixture) -> Result<Probed> {
    let mut bindings = Bindings::default();
    let (id, _) = create(&f, &mut bindings, &[gss(2, &f.handle)?])?;
    let session = channel(&f.export, id)?;
    assert_eq!(session.status(), 1, "path down until probed");
    let wire = flush(&mut bindings)?;
    // CB_NULL: header MIC, integrity-wrapped empty body.
    let probe = receive(&mut f, &wire, 0)?;
    assert_eq!(probe.args, b"");
    assert_eq!(probe.seq, 0);
    Ok((f, bindings, session, id, wire))
}

// A stock rpc.gssd asks for no mutual authentication (RFC 2203 asks for none
// either): the server's callbacks under such a context still verify.
// Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
#[test]
fn a_context_without_mutual_authentication_carries_callbacks() -> Result<()> {
    let one_way = fixture_asking(CtxFlags::GSS_C_INTEG_FLAG | CtxFlags::GSS_C_CONF_FLAG)?;
    let (mut f, mut bindings, session, _, wire) = probed_on(one_way)?;
    let probe = receive(&mut f, &wire, 0)?;
    let reply = answer(&mut f, &probe, b"")?;
    bindings.back.reply(probe.xid, &reply, &f.export)?;
    assert_eq!(session.status(), 0, "a verified reply confirms the path");
    Ok(())
}

// Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
#[test]
fn a_probe_reply_the_client_did_not_sign_for_this_call_leaves_the_path_down() -> Result<()> {
    for variant in 0..4 {
        let (mut f, mut bindings, session, _, wire) = probed()?;
        let probe = receive(&mut f, &wire, 0)?;
        let mut reply = match variant {
            // The verifier signs a different sequence number (§5.3.3.2).
            0 => answer(
                &mut f,
                &Call {
                    seq: probe.seq + 1,
                    ..probe
                },
                b"",
            )?,
            _ => answer(&mut f, &probe, b"")?,
        };
        match variant {
            // A corrupt verifier.
            1 => *reply.get_mut(16).ok_or(BAD_XDR)? ^= 1,
            // A corrupt body checksum (§5.3.3.4.2).
            2 => *reply.last_mut().ok_or(BAD_XDR)? ^= 1,
            // AUTH_NONE verifier: an unauthenticated reply.
            3 => {
                let mut out = Output::default();
                out.words(&[0, 0, 0, 0]);
                reply = out.0;
            }
            _ => {}
        }
        let _ = bindings.back.reply(probe.xid, &reply, &f.export);
        assert_eq!(session.status(), 1, "variant {variant}");
    }
    Ok(())
}

// Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
#[test]
fn probe_and_slot_recall_use_rpcsec_gss_integrity_and_a_forward_sequence() -> Result<()> {
    let (mut f, mut bindings, session, id, wire) = probed()?;
    let probe = receive(&mut f, &wire, 0)?;
    let reply = answer(&mut f, &probe, b"")?;
    bindings.back.reply(probe.xid, &reply, &f.export)?;
    assert_eq!(session.status(), 0, "a verified reply confirms the path");

    {
        let mut routes = lock(&session.routes)?;
        routes.recall.stage = recall::Stage::Ready;
        routes.notify();
    }
    let wire = flush(&mut bindings)?;
    let call = receive(&mut f, &wire, 1)?;
    // RFC 2203 §5.3.1: each call carries a larger sequence number.
    assert_eq!(call.seq, probe.seq + 1);
    let mut head = Output::default();
    head.words(&[0, 1, 0, 2, 11]);
    assert_eq!(
        call.args.get(..20),
        Some(head.0.as_slice()),
        "CB_COMPOUND, CB_SEQUENCE first"
    );
    let mut results = Output::default();
    results.words(&[0, 0, 2, 11, 0]);
    results.0.extend_from_slice(&id);
    results.words(&[1, 0, 0, 0, 10, 0]);
    let reply = answer(&mut f, &call, &results.0)?;
    bindings.back.reply(call.xid, &reply, &f.export)?;
    assert!(lock(&session.routes)?.recall.stage == recall::Stage::Accepted);
    Ok(())
}

// Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
#[test]
fn revoking_the_export_ends_its_callbacks() -> Result<()> {
    let (mut f, mut bindings, session, _, wire) = probed()?;
    let probe = receive(&mut f, &wire, 0)?;
    let reply = answer(&mut f, &probe, b"")?;
    bindings.back.reply(probe.xid, &reply, &f.export)?;
    f.export.integrity.as_ref().ok_or(INVAL)?.clear()?;
    {
        let mut routes = lock(&session.routes)?;
        routes.recall.stage = recall::Stage::Ready;
        routes.notify();
    }
    // The session still holds the context. It must not sign for a revoked grant.
    assert!(flush(&mut bindings)?.is_empty());
    Ok(())
}

// Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
#[test]
fn bind_conn_to_session_accepts_a_back_direction_on_the_integrity_export() -> Result<()> {
    let f = fixture()?;
    let (id, _) = create(&f, &mut Bindings::default(), &[gss(2, &f.handle)?])?;
    for direction in [2, 7] {
        let mut call = Output::default();
        call.words(&[0, 1, 1, 41]);
        call.0.extend_from_slice(&id);
        call.words(&[direction, 0]);
        let mut reply = Output(vec![0; 28]);
        let mut bindings = Bindings::default();
        crate::nfs::compound(
            &mut Input(&call.0),
            &mut reply,
            &f.export,
            &mut crate::nfs::Call::new(call.0.len() + 64, &mut bindings),
        )?;
        let mut result = Input(&reply.0);
        result.take(28)?;
        assert_eq!(result.word()?, 0, "direction {direction}");
        assert!(bindings.back.contains(AsSession::id(id)));
    }
    Ok(())
}
