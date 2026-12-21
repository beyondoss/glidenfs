//! The substitute client for the pynfs callback-credential cases. GlideNFS
//! grants no delegations, so pynfs DELEG5, DELEG6, DELEG7, DSESS9002 and
//! DSESS9003 cannot run as written; the callback they wait for, CB_RECALL,
//! travels the same path as the one GlideNFS does send, CB_RECALL_SLOT. This
//! client sits on a bound back connection of an in-process server, reads the
//! RPC call the server writes (credential, program, CB_SEQUENCE, operation)
//! and answers it. Every expectation comes from the RFC 8881 text quoted at
//! the test, never from the server's encoder.
use super::*;
use crate::server::Export;
use crate::session::lifecycle::exchange;
use crate::volume::Volume;

const PROGRAM: u32 = 0x4000_0001;
/// RFC 5531 §8.2 flavors.
const AUTH_NONE: u32 = 0;
const AUTH_SYS: u32 = 1;
/// RFC 8881 §20: CB_COMPOUND is procedure 1, CB_NULL procedure 0.
pub(crate) const CB_NULL: u32 = 0;
pub(crate) const CB_COMPOUND: u32 = 1;
/// RFC 8881 §20.8 and §20.9.
pub(crate) const OP_CB_SEQUENCE: u32 = 11;
pub(crate) const OP_CB_RECALL_SLOT: u32 = 10;
/// The pynfs uid/gid pairs of testCBSecParms and testCBSecParmsChange.
pub(crate) const FIRST: (u32, u32) = (17, 19);
pub(crate) const SECOND: (u32, u32) = (29, 31);
/// An accepted reply with an empty verifier and SUCCESS, past xid and
/// message type (RFC 5531 §9): what a client answers CB_NULL with.
const NULL_REPLY: [u32; 4] = [0, 0, 0, 0];

/// The credential of a call, as the receiver decodes it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Cred {
    None,
    Sys { uid: u32, gid: u32 },
}

pub(crate) struct Call {
    pub(crate) xid: u32,
    pub(crate) procedure: u32,
    pub(crate) cred: Cred,
    pub(crate) args: Vec<u8>,
}

/// RFC 5531 §8.2 from the receiver's side: record mark, then the call.
fn parse(wire: &[u8]) -> Result<Call> {
    let mut x = Input(wire.get(4..).ok_or(BAD_XDR)?);
    let xid = x.word()?;
    assert_eq!(x.word()?, 0, "CALL");
    assert_eq!(x.word()?, 2, "RPC version");
    assert_eq!(x.word()?, PROGRAM, "callback program");
    assert_eq!(x.word()?, 1, "NFS_CB version");
    let procedure = x.word()?;
    let cred = match x.word()? {
        AUTH_NONE => {
            assert_eq!(x.opaque(400)?, b"", "AUTH_NONE body is empty");
            Cred::None
        }
        AUTH_SYS => {
            let mut body = Input(x.opaque(400)?);
            body.word()?;
            body.opaque(255)?;
            let (uid, gid) = (body.word()?, body.word()?);
            for _ in 0..body.word()? {
                body.word()?;
            }
            body.end()?;
            Cred::Sys { uid, gid }
        }
        _ => return Err(INVAL),
    };
    assert_eq!(x.word()?, AUTH_NONE, "verifier flavor");
    assert_eq!(x.opaque(400)?, b"", "verifier body");
    Ok(Call {
        xid,
        procedure,
        cred,
        args: x.0.to_vec(),
    })
}

fn export() -> Result<Export> {
    Ok(Export {
        sessions: Sessions::new()?,
        volume: Volume::new(std::path::Path::new("."))?,
    })
}

/// An AUTH_SYS alternative of a callback offer (RFC 5531 §8.2 authsys_parms).
pub(crate) fn sys(uid_gid: (u32, u32)) -> Result<Vec<u8>> {
    let mut alt = Output::default();
    alt.words(&[AUTH_SYS, 13]);
    alt.opaque(b"fake name")?;
    alt.words(&[uid_gid.0, uid_gid.1, 0]);
    Ok(alt.0)
}

/// An AUTH_SYS alternative with the given machine name and group list.
pub(crate) fn sys_named(machine: &[u8], groups: &[u32]) -> Result<Vec<u8>> {
    let mut alt = Output::default();
    // authsys_parms: stamp, machine name, uid, gid, gids (RFC 5531 §8.2).
    alt.words(&[AUTH_SYS, 13]);
    alt.opaque(machine)?;
    // discard: TryFromIntError carries no information; the size is the caller's
    alt.words(&[1, 2, u32::try_from(groups.len()).map_err(|_| BAD_XDR)?]);
    alt.words(groups);
    Ok(alt.0)
}

pub(crate) fn none() -> Vec<u8> {
    AUTH_NONE.to_be_bytes().to_vec()
}

/// A callback offer: count, then the alternatives.
pub(crate) fn offer(alts: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut out = Output::default();
    // discard: TryFromIntError carries no information; the size is the caller's
    out.word(u32::try_from(alts.len()).map_err(|_| BAD_XDR)?);
    for alt in alts {
        out.0.extend_from_slice(alt);
    }
    Ok(out.0)
}

/// SEQUENCE on slot 0 (serial 1), BACKCHANNEL_CTL (RFC 8881 §18.33) and
/// PUTROOTFH, which must all succeed.
pub(crate) fn backchannel_ctl(export: &Export, session: SessionId, offer: &[u8]) -> Result<()> {
    assert_eq!(
        backchannel_ctl_status(export, session, offer)?,
        0,
        "COMPOUND status"
    );
    Ok(())
}

/// BACKCHANNEL_CTL as `backchannel_ctl`, returning the COMPOUND status.
pub(crate) fn backchannel_ctl_status(
    export: &Export,
    session: SessionId,
    offer: &[u8],
) -> Result<u32> {
    const OP_SEQUENCE: u32 = 53;
    const OP_BACKCHANNEL_CTL: u32 = 40;
    const OP_PUTROOTFH: u32 = 24;
    let mut call = Output::default();
    call.words(&[0, 1, 3, OP_SEQUENCE]);
    call.0.extend_from_slice(&session);
    call.words(&[1, 0, 7, 1, OP_BACKCHANNEL_CTL, PROGRAM]);
    call.0.extend_from_slice(offer);
    call.word(OP_PUTROOTFH);
    let mut reply = Output(vec![0; 28]);
    crate::nfs::compound(
        &mut Input(&call.0),
        &mut reply,
        export,
        &mut crate::nfs::Call::new(call.0.len() + 64, &mut Bindings::default()),
    )?;
    let mut result = Input(reply.0.get(28..).ok_or(BAD_XDR)?);
    result.word()
}

/// The back channel's `ca_maxrequestsize` of every session the helpers create.
const BACK_REQUEST: u32 = 8192;

fn create(export: &Export, client: ClientId, serial: u32, offer: &[u8]) -> Result<SessionId> {
    create_sized(export, client, serial, offer, BACK_REQUEST)
}

/// CREATE_SESSION whose back channel offers `back_request` as
/// `ca_maxrequestsize` (RFC 8881 §18.36.3).
fn create_sized(
    export: &Export,
    client: ClientId,
    serial: u32,
    offer: &[u8],
    back_request: u32,
) -> Result<SessionId> {
    create_with(export, client, serial, offer, back_request, 8)
}

fn create_with(
    export: &Export,
    client: ClientId,
    serial: u32,
    offer: &[u8],
    back_request: u32,
    slots: u32,
) -> Result<SessionId> {
    create_back(
        export,
        client,
        serial,
        offer,
        slots,
        [back_request, 8192, 128],
    )
}

/// CREATE_SESSION whose back channel takes `back` = request size, response
/// size and operation count.
fn create_back(
    export: &Export,
    client: ClientId,
    serial: u32,
    offer: &[u8],
    slots: u32,
    back: [u32; 3],
) -> Result<SessionId> {
    create_full(export, client, serial, offer, [slots, 8192, 8192], back)
}

/// CREATE_SESSION asking for `fore` = slots, request size and cached reply
/// size on the forechannel, and `back` as above.
fn create_full(
    export: &Export,
    client: ClientId,
    serial: u32,
    offer: &[u8],
    fore: [u32; 3],
    back: [u32; 3],
) -> Result<SessionId> {
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[serial, 0]);
    arg.words(&[0, fore[1], 8192, fore[2], 128, fore[0], 0]);
    arg.words(&[0, back[0], back[1], 8192, back[2], 8, 0]);
    arg.word(PROGRAM);
    arg.0.extend_from_slice(offer);
    let mut reply = Output::default();
    export.sessions.create(
        &mut Input(&arg.0),
        &mut reply,
        &export.volume,
        Budget::UNLIMITED,
        &mut Bindings::default(),
    )?;
    Input(&reply.0).fixed()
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

/// The server's next call on the back connection, if it wrote one.
pub(crate) fn next_call(bindings: &mut Bindings) -> Result<Option<Call>> {
    let wire = flush(bindings)?;
    if wire.is_empty() {
        return Ok(None);
    }
    parse(&wire).map(Some)
}

/// What a client answers an executed CB_RECALL_SLOT with: CB_COMPOUND status
/// OK, CB_SEQUENCE OK for `session` and `serial`, CB_RECALL_SLOT OK.
fn recall_reply(session: SessionId, serial: u32) -> Vec<u8> {
    let mut out = Output::default();
    out.words(&[0, 0, 0, 0, 0, 0, 2, OP_CB_SEQUENCE, 0]);
    out.0.extend_from_slice(&session);
    out.words(&[serial, 0, 0, 0, OP_CB_RECALL_SLOT, 0]);
    out.0
}

/// Bind a back connection, answer the CB_NULL probe, and return its call.
pub(crate) fn bring_up(
    export: &Export,
    session: SessionId,
    bindings: &mut Bindings,
) -> Result<Call> {
    bindings.bind(&export.sessions.find(session)?, 2)?;
    let probe = next_call(bindings)?.ok_or(INVAL)?;
    assert_eq!(probe.procedure, CB_NULL);
    let reply: Vec<u8> = NULL_REPLY.iter().flat_map(|w| w.to_be_bytes()).collect();
    bindings.back.reply(probe.xid, &reply, export)?;
    Ok(probe)
}

/// Make the server want to recall slots on `session` again.
pub(crate) fn restage(export: &Export, session: SessionId) -> Result<()> {
    let session = export.sessions.find(session)?;
    let mut routes = lock(&session.callback.routes)?;
    routes.recall.stage = recall::Stage::Ready;
    routes.notify();
    Ok(())
}

/// `started` on an export whose replay space holds exactly `slots` fore-channel
/// slots of the requests `create` makes: a second session cannot be granted
/// any until the first gives slots back. Also the first session's client.
pub(crate) fn started_scarce(
    alts: &[Vec<u8>],
    slots: u32,
) -> Result<(Export, SessionId, Bindings)> {
    let export = scarce_export(slots)?;
    let (client, ..) = exchange(&export.sessions, 1, 0)?;
    let session = create_with(&export, client, 1, &offer(alts)?, BACK_REQUEST, slots)?;
    Ok((export, session, Bindings::default()))
}

/// An export whose replay space holds exactly `slots` fore-channel slots.
pub(crate) fn scarce_export(slots: u32) -> Result<Export> {
    // Request, cached reply (CREATE_SESSION caps it at 2128) and the slot.
    space_export(slot_bytes(8192, 2128) * usize::try_from(slots).unwrap_or(usize::MAX))
}

/// The replay space one fore-channel slot of `request` bytes and `cached`
/// reply bytes takes.
pub(crate) fn slot_bytes(request: u32, cached: u32) -> usize {
    let each = |n: u32| usize::try_from(n).unwrap_or(usize::MAX);
    each(request) + each(cached) + std::mem::size_of::<Mutex<crate::session::Slot>>()
}

/// An export whose replay space is `bytes`.
pub(crate) fn space_export(bytes: usize) -> Result<Export> {
    Ok(Export {
        sessions: Sessions::with_space(bytes)?,
        volume: Volume::new(std::path::Path::new("."))?,
    })
}

/// A new session of `client` with `slots` fore slots and a back channel taking
/// `ops` operations and `response` bytes per reply.
pub(crate) fn create_shaped(
    export: &Export,
    client: ClientId,
    slots: u32,
    response: u32,
    ops: u32,
) -> Result<SessionId> {
    create_back(
        export,
        client,
        1,
        &offer(&[none()])?,
        slots,
        [BACK_REQUEST, response, ops],
    )
}

/// A new session of `client` whose forechannel takes `slots` slots of
/// `request` bytes with `cached` bytes of cached reply.
pub(crate) fn create_fore(
    export: &Export,
    client: ClientId,
    slots: u32,
    request: u32,
    cached: u32,
) -> Result<SessionId> {
    create_full(
        export,
        client,
        1,
        &offer(&[none()])?,
        [slots, request, cached],
        [BACK_REQUEST, 8192, 128],
    )
}

/// The instant the lease of `session`'s client was last renewed, after
/// moving it `back` into the past when that is given.
pub(crate) fn lease_renewed(
    export: &Export,
    session: SessionId,
    back: Option<std::time::Duration>,
) -> Result<Instant> {
    let client = export.sessions.find(session)?.client;
    let table = lock(&export.sessions.table)?;
    let record = table.clients.get(&client).ok_or(INVAL)?;
    let mut last = lock(&record.last_renewal)?;
    if let Some(back) = back {
        *last = Instant::now() - back;
    }
    Ok(*last)
}

/// A new client of the export.
pub(crate) fn new_client(export: &Export, owner: &[u8]) -> Result<ClientId> {
    let mut arg = Output::default();
    arg.quad(7);
    arg.opaque(owner)?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    export
        .sessions
        .exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
    Ok(ClientId(Input(&reply.0).quad()?))
}

/// Another CREATE_SESSION of an existing client.
pub(crate) fn create_again(
    export: &Export,
    client: ClientId,
    serial: u32,
    slots: u32,
) -> Result<SessionId> {
    create_with(
        export,
        client,
        serial,
        &offer(&[none()])?,
        BACK_REQUEST,
        slots,
    )
}

/// Wake the session's workers without asking for a recall.
pub(crate) fn wake(export: &Export, session: SessionId) -> Result<()> {
    lock(&export.sessions.find(session)?.callback.routes)?.notify();
    Ok(())
}

/// As [`wake`], from a detached thread after `delay`. The receiver gets the
/// result when the wake call returns. A caller bounds its wait for it, so a
/// wake call that never returns fails that test where joining the thread
/// would hold it for ever.
pub(crate) fn wake_after(
    export: &Export,
    session: SessionId,
    delay: std::time::Duration,
) -> Result<std::sync::mpsc::Receiver<Result<()>>> {
    let channel = Arc::clone(&export.sessions.find(session)?.callback);
    let (done, returned) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        let _ = done.send(lock(&channel.routes).map(|routes| routes.notify()));
    });
    Ok(returned)
}

/// Bindings whose back connection has no wakeup descriptor, as under
/// descriptor pressure.
pub(crate) fn without_eventfd() -> Bindings {
    Bindings {
        back: Links::without_eventfd(),
        ..Bindings::default()
    }
}

/// Run `work` on another thread while `session`'s callback routes mutex is
/// held here, and say whether it finished within two seconds of that (the
/// lock is released afterwards either way, and `work` is waited for).
pub(crate) fn run_while_routes_held<T: Send>(
    export: &Export,
    session: SessionId,
    work: impl FnOnce() -> T + Send,
) -> Result<(bool, T)> {
    let channel = Arc::clone(&export.sessions.find(session)?.callback);
    let held = lock(&channel.routes)?;
    std::thread::scope(|scope| {
        let (done, wait) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let _ = done.send(work());
        });
        let early = wait.recv_timeout(std::time::Duration::from_secs(2));
        drop(held);
        match early {
            Ok(value) => Ok((true, value)),
            Err(_) => wait.recv().ok().map(|value| (false, value)).ok_or(INVAL),
        }
    })
}

/// Make the server want to recall slots on `session` and collect the call.
pub(crate) fn recall(export: &Export, session: SessionId, bindings: &mut Bindings) -> Result<Call> {
    restage(export, session)?;
    let call = next_call(bindings)?.ok_or(INVAL)?;
    assert_eq!(call.procedure, CB_COMPOUND);
    let mut head = Output::default();
    head.words(&[0, 1, 0, 2, OP_CB_SEQUENCE]);
    assert_eq!(
        call.args.get(..20),
        Some(head.0.as_slice()),
        "CB_COMPOUND starts with CB_SEQUENCE"
    );
    Ok(call)
}

/// The client's raw RPC reply to the call `xid`, as the server receives it.
pub(crate) fn deliver(
    export: &Export,
    bindings: &mut Bindings,
    xid: u32,
    reply: &[u8],
) -> Result<()> {
    bindings.back.reply(xid, reply, export)
}

pub(crate) fn answer(
    export: &Export,
    session: SessionId,
    bindings: &mut Bindings,
    call: &Call,
    serial: u32,
) -> Result<()> {
    bindings
        .back
        .reply(call.xid, &recall_reply(session, serial), export)
}

pub(crate) fn started(alts: &[Vec<u8>]) -> Result<(Export, SessionId, Bindings)> {
    started_sized(alts, BACK_REQUEST)
}

/// `started` with a back channel that accepts requests up to `back_request`.
pub(crate) fn started_sized(
    alts: &[Vec<u8>],
    back_request: u32,
) -> Result<(Export, SessionId, Bindings)> {
    let export = export()?;
    let (client, ..) = exchange(&export.sessions, 1, 0)?;
    let session = create_sized(&export, client, 1, &offer(alts)?, back_request)?;
    Ok((export, session, Bindings::default()))
}

// RFC 8881 §18.36.3: "csa_sec_parms ... If AUTH_SYS is specified, then the
// client is authorizing the server to use AUTH_SYS on all callbacks, using the
// credential specified cbsp_sys_cred." (pynfs DELEG5, testCBSecParms: uid 17,
// gid 19.) The CB_NULL probe and the slot recall both carry that credential.
#[test]
fn callbacks_carry_the_auth_sys_credential_of_create_session() -> Result<()> {
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    let want = Cred::Sys {
        uid: FIRST.0,
        gid: FIRST.1,
    };
    assert_eq!(bring_up(&export, id, &mut bindings)?.cred, want, "CB_NULL");
    let call = recall(&export, id, &mut bindings)?;
    assert_eq!(call.cred, want, "CB_COMPOUND");
    answer(&export, id, &mut bindings, &call, 1)
}

// RFC 8881 §18.36.3: "If AUTH_NONE is specified for a credential, then this
// says the client is authorizing the server to use AUTH_NONE on all callbacks
// for the session." (pynfs DELEG6, testCBSecParmsNull.)
#[test]
fn callbacks_carry_auth_none_when_the_client_offers_it() -> Result<()> {
    let (export, id, mut bindings) = started(&[none()])?;
    assert_eq!(bring_up(&export, id, &mut bindings)?.cred, Cred::None);
    let call = recall(&export, id, &mut bindings)?;
    assert_eq!(call.cred, Cred::None);
    answer(&export, id, &mut bindings, &call, 1)
}

// RFC 8881 §18.33.3: "In the arguments of BACKCHANNEL_CTL, the bca_cb_program
// field and bca_sec_parms fields correspond respectively to the csa_cb_program
// and csa_sec_parms fields of the arguments of CREATE_SESSION", whose AUTH_SYS
// is "authorizing the server to use AUTH_SYS on all callbacks, using the
// credential specified" (§18.36.3). After BACKCHANNEL_CTL replaces the
// parameters, the next callback carries the new credential. (pynfs DELEG7,
// testCBSecParmsChange: uid 17/gid 19, then uid 29/gid 31.)
// Also: RFC 5531 §8.2 bounds a credential body at 400 bytes, so a 257-byte
// GSS back handle is unusable; the offer is refused (NFS4ERR_INVAL, §15.1.1.2
// "invalid argument") and counted, because the peer caused it.
#[test]
fn backchannel_ctl_changes_the_credential_of_the_next_callback() -> Result<()> {
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut bindings)?;
    let call = recall(&export, id, &mut bindings)?;
    assert_eq!(
        call.cred,
        Cred::Sys {
            uid: FIRST.0,
            gid: FIRST.1
        }
    );
    answer(&export, id, &mut bindings, &call, 1)?;
    backchannel_ctl(&export, id, &offer(&[sys(SECOND)?])?)?;
    let want = Cred::Sys {
        uid: SECOND.0,
        gid: SECOND.1,
    };
    // The new parameters are probed again before they carry a recall.
    let probe = next_call(&mut bindings)?.ok_or(INVAL)?;
    assert_eq!((probe.procedure, probe.cred), (CB_NULL, want));
    let reply: Vec<u8> = NULL_REPLY.iter().flat_map(|w| w.to_be_bytes()).collect();
    bindings.back.reply(probe.xid, &reply, &export)?;
    let call = recall(&export, id, &mut bindings)?;
    assert_eq!(
        call.cred,
        Cred::Sys {
            uid: SECOND.0,
            gid: SECOND.1
        }
    );
    answer(&export, id, &mut bindings, &call, 2)?;
    let mut gss = Output::default();
    gss.words(&[1, 6, 1]);
    gss.opaque(&[0; 8])?;
    gss.opaque(&[0; 257])?;
    let before = MALFORMED_HANDLES.get();
    assert_ne!(backchannel_ctl_status(&export, id, &gss.0)?, 0, "refused");
    assert!(MALFORMED_HANDLES.get() > before, "malformed handle counted");
    Ok(())
}

// RFC 8881 §2.10.11 (the server "requires a backchannel in order to gracefully
// recall recallable state") and §18.37.3 (a session is destroyed, a client
// keeps its other sessions). pynfs DSESS9002, testDestroy2: a client creates a
// session, destroys it, creates a new one, and a later callback arrives on the
// new session with the same credential.
#[test]
fn a_callback_after_destroy_session_arrives_on_the_new_session() -> Result<()> {
    let (export, first, mut old) = started(&[sys(FIRST)?])?;
    let client = export.sessions.find(first)?.client;
    old.bind(&export.sessions.find(first)?, 2)?;
    export.sessions.destroy_session(
        first,
        None,
        true,
        Budget::UNLIMITED,
        &old,
        old.principal.as_deref(),
    )?;
    let second = create(&export, client, 2, &offer(&[sys(FIRST)?])?)?;
    let mut bindings = Bindings::default();
    bring_up(&export, second, &mut bindings)?;
    let call = recall(&export, second, &mut bindings)?;
    let mut sequence = Input(call.args.get(20..).ok_or(BAD_XDR)?);
    assert_eq!(sequence.fixed::<16>()?, second, "CB_SEQUENCE sessionid");
    assert_eq!(
        call.cred,
        Cred::Sys {
            uid: FIRST.0,
            gid: FIRST.1
        }
    );
    answer(&export, second, &mut bindings, &call, 1)
}

// RFC 8881 §18.37.3: "If there is a backchannel on the session and the server
// has outstanding CB_COMPOUND operations for the session which have not been
// replied to, then the server MAY refuse to destroy the session and return an
// error. ... The client SHOULD reply to all outstanding CB_COMPOUNDs before
// re-sending DESTROY_SESSION." pynfs DSESS9003, testDestroy3: a callback is
// sent and not answered, the session is destroyed, a new session is created
// and a new callback is sent over it. Either the destroy is refused (and
// succeeds once the callback is answered) or it succeeds, and in both cases the
// new session carries a callback.
#[test]
fn an_unanswered_callback_does_not_stop_the_new_session_from_getting_one() -> Result<()> {
    let (export, first, mut old) = started(&[sys(FIRST)?])?;
    let client = export.sessions.find(first)?.client;
    bring_up(&export, first, &mut old)?;
    let unanswered = recall(&export, first, &mut old)?;
    let destroy = |export: &Export, bindings: &Bindings| {
        export.sessions.destroy_session(
            first,
            None,
            true,
            Budget::UNLIMITED,
            bindings,
            bindings.principal.as_deref(),
        )
    };
    if let Err(refused) = destroy(&export, &old) {
        assert!(
            [CB_PATH_DOWN_STATUS, CB_BACK_CHAN_BUSY].contains(&refused.0),
            "refusal {refused:?}"
        );
        answer(&export, first, &mut old, &unanswered, 1)?;
        destroy(&export, &old)?;
    }
    let second = create(&export, client, 2, &offer(&[sys(FIRST)?])?)?;
    let mut bindings = Bindings::default();
    bring_up(&export, second, &mut bindings)?;
    let call = recall(&export, second, &mut bindings)?;
    assert_eq!(
        Input(call.args.get(20..).ok_or(BAD_XDR)?).fixed::<16>()?,
        second
    );
    answer(&export, second, &mut bindings, &call, 1)
}

/// RFC 8881 §15.1.12: NFS4ERR_CB_PATH_DOWN and NFS4ERR_BACK_CHAN_BUSY.
const CB_PATH_DOWN_STATUS: u32 = 10048;
const CB_BACK_CHAN_BUSY: u32 = 10057;
