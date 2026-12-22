#![allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]
use super::*;
use crate::rpc::stream::{Memory, ReplyStream, Transport};

/// Workers that only count what they are offered.
#[derive(Default)]
struct Counting(std::sync::atomic::AtomicUsize);

impl<T: Transport> crate::rpc::Hands<T> for Counting {
    fn offer(
        &self,
        job: Box<crate::rpc::Job<T>>,
    ) -> std::result::Result<(), Box<crate::rpc::Job<T>>> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Err(job)
    }
}

fn negotiating(source: Option<IpAddr>) -> Arc<Mutex<Context>> {
    let now = Instant::now();
    Arc::new(Mutex::new(Context {
        source,
        principal: None,
        gss: ServerCtx::new(None),
        phase: Phase::Negotiating,
        until: now + Duration::from_secs(30),
        last_use: now,
        back_seq: 0,
        conf: false,
        established: None,
    }))
}

fn established(source: Option<IpAddr>) -> Arc<Mutex<Context>> {
    let ctx = negotiating(source);
    if let Ok(mut c) = ctx.lock() {
        c.phase = Phase::Active(Window::default());
    }
    ctx
}

/// M4 / T2.2: one source stops at 4 negotiating contexts, the export at
/// 16, and established contexts neither count nor are displaced.
// Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
#[test]
fn negotiation_is_capped_per_source_and_per_export_not_by_established() -> io::Result<()> {
    let ip = |n: u8| Some(IpAddr::from([10, 0, 0, n]));
    let mut table: HashMap<Handle, Arc<Mutex<Context>>> = HashMap::new();
    let mut next = 0u8;
    let mut add = |table: &mut HashMap<Handle, Arc<Mutex<Context>>>, ctx| {
        next += 1;
        table.insert([next; 16], ctx);
    };
    for _ in 0..(MAX_CONTEXTS - 20) {
        add(&mut table, established(ip(200)));
    }
    for _ in 0..4 {
        assert!(negotiation_room(&table, ip(1)));
        add(&mut table, negotiating(ip(1)));
    }
    assert!(
        !negotiation_room(&table, ip(1)),
        "fifth INIT from one source"
    );
    assert!(
        negotiation_room(&table, ip(2)),
        "another source is unaffected"
    );
    assert!(negotiation_room(&table, None));
    for n in 2..=4 {
        for _ in 0..4 {
            add(&mut table, negotiating(ip(n)));
        }
    }
    assert!(!negotiation_room(&table, ip(5)), "export cap of 16");

    // A context whose lock is held is mid-step: it counts against the
    // export and against no source, so sixteen close the export to all.
    {
        let mut table: HashMap<Handle, Arc<Mutex<Context>>> = HashMap::new();
        let contexts: Vec<_> = (0..16u8)
            .map(|n| negotiating(Some(IpAddr::from([10, 0, 1, n]))))
            .collect();
        let mut held = Vec::new();
        for (n, ctx) in (0u8..).zip(&contexts) {
            assert!(negotiation_room(&table, None), "{n} mid-step contexts");
            table.insert([n; 16], Arc::clone(ctx));
            held.extend(ctx.lock());
        }
        assert!(!negotiation_room(&table, None), "the export cap of 16");
    }

    // A new context recycles dead handles nobody holds, and keeps a
    // closed one a request still owns (the Arc a request retains through
    // reply signing) and a live negotiation.
    let acceptor = Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")?;
    let make = || match acceptor.create(None) {
        Ok(created) => Ok(created),
        Err(_) => Err(io::Error::other("create")),
    };
    let (unused, context) = make()?;
    crate::sync::lock_io(&context)?.close();
    drop(context);
    let (owned, owned_context) = make()?;
    crate::sync::lock_io(&owned_context)?.close();
    let (live, _) = make()?;
    let (fresh, _) = make()?;
    let table = crate::sync::lock_io(&acceptor.contexts)?;
    assert!(
        !table.contains_key(&unused),
        "an unused closed context was kept"
    );
    assert!(
        table.contains_key(&owned),
        "a closed context in use was recycled"
    );
    assert!(table.contains_key(&live) && table.contains_key(&fresh));
    drop(table);

    // The table never holds more than MAX_CONTEXTS: established contexts
    // do not count toward negotiation room, but they fill the table, so
    // a context is refused at the cap whoever holds the places.
    let full = Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")?;
    {
        let mut table = crate::sync::lock_io(&full.contexts)?;
        for n in 0..MAX_CONTEXTS - 1 {
            table.insert([n as u8 + 1; 16], established(None));
        }
    }
    assert!(full.create(None).is_ok(), "the last place");
    assert!(
        matches!(full.create(None), Err(Failure::Rejected)),
        "past the cap"
    );
    Ok(())
}

/// Attack: a peer that did not begin a negotiation presents the handle
/// in a CONTINUE (it learned or guessed it). Guarantee (ARCHITECTURE.md
/// "Who can access a volume?"): a negotiation belongs to the address
/// that began it. Anyone else's CONTINUE is rejected like an unknown
/// handle and does not end the owner's negotiation. (A krb5 handshake
/// completes in one INIT, so only a unit test can hold a context open.)
// Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
#[test]
fn a_continue_from_another_source_is_an_unknown_handle() -> io::Result<()> {
    let acceptor = Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")?;
    let owner = Some(IpAddr::from([10, 0, 0, 1]));
    let other = Some(IpAddr::from([10, 0, 0, 2]));
    let (id, context) = acceptor
        .create(owner)
        .map_err(|_| io::Error::other("create"))?;
    let mut out = Output::default();
    let result = acceptor.establish(CONTINUE, &id, b"token", other, &mut out);
    assert!(matches!(result, Err(Failure::Credential)));
    assert!(out.0.is_empty(), "the foreign peer got a GSS reply");
    let ctx = crate::sync::lock_io(&context)?;
    assert!(
        matches!(ctx.phase, Phase::Negotiating),
        "the foreign CONTINUE ended the owner's negotiation"
    );
    Ok(())
}

#[test]
fn only_explicit_realms_are_accepted() {
    assert!(principal("alice").is_err());
    assert!(principal(r"alice\@REALM").is_err());
    assert!(principal("alice@ONE@TWO").is_err());
    assert!(principal("alice@").is_err());
    assert!(principal("@GLIDENFS.TEST").is_err());
    assert!(principal("alice@GLIDENFS.TEST").is_ok());
}

// The client half is written from RFC 2203 §5.3 against libgssapi. It
// shares no encoder with the server.
use crate::session::Bindings;
use libgssapi::{
    context::{ClientCtx, CtxInfo, SecurityContext},
    name::Name,
    oid::{GSS_MECH_KRB5, GSS_MECH_SPNEGO, GSS_NT_KRB5_PRINCIPAL},
};

const SERVICE_NAME: &str = "nfs/localhost@GLIDENFS.TEST";

struct Peer2 {
    acceptor: Acceptor,
    client: ClientCtx,
    handle: Handle,
    export: Export,
}

fn peer() -> io::Result<Peer2> {
    let acceptor = Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")?;
    let target = Name::new(SERVICE_NAME.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL))
        .map_err(io::Error::other)?;
    let mut client = ClientCtx::new(
        None,
        target,
        CtxFlags::GSS_C_INTEG_FLAG | CtxFlags::GSS_C_MUTUAL_FLAG | CtxFlags::GSS_C_CONF_FLAG,
        Some(GSS_MECH_KRB5),
    );
    let handle = acceptor.adopt_for_test(&mut client)?;
    let export = crate::testing::export(crate::volume::Volume::new(std::path::Path::new("."))?)
        .map_err(|status| io::Error::other(format!("{status:?}")))?;
    Ok(Peer2 {
        acceptor,
        client,
        handle,
        export,
    })
}

fn put(out: &mut Vec<u8>, words: &[u32]) {
    for w in words {
        out.extend_from_slice(&w.to_be_bytes());
    }
}
fn put_opaque(out: &mut Vec<u8>, bytes: &[u8]) {
    put(out, &[bytes.len() as u32]);
    out.extend_from_slice(bytes);
    out.extend(std::iter::repeat_n(0, bytes.len().wrapping_neg() & 3));
}

/// The record of one RPCSEC_GSS DATA call.
fn data_call(p: &mut Peer2, seq: u32, service: u32, proc: u32, args: &[u8]) -> io::Result<Vec<u8>> {
    let mut request = Vec::new();
    put(&mut request, &[7, 0, 2, 100003, 4, proc, GSS]);
    let mut cred = Vec::new();
    put(&mut cred, &[1, DATA, seq, service]);
    put_opaque(&mut cred, &p.handle);
    put_opaque(&mut request, &cred);
    let mic = p.client.get_mic(&request).map_err(io::Error::other)?;
    put(&mut request, &[GSS]);
    put_opaque(&mut request, &mic);
    let mut body = seq.to_be_bytes().to_vec();
    body.extend_from_slice(args);
    match service {
        1 => request.extend_from_slice(args),
        2 => {
            put_opaque(&mut request, &body);
            let tag = p.client.get_mic(&body).map_err(io::Error::other)?;
            put_opaque(&mut request, &tag);
        }
        _ => {
            let wrapped = p.client.wrap(true, &body).map_err(io::Error::other)?;
            put_opaque(&mut request, &wrapped);
        }
    }
    Ok(request)
}

/// One RPCSEC_GSS DATA call. Returns the decoded results (after the
/// service's own protection is removed and checked) or the raw reply.
fn call(p: &mut Peer2, seq: u32, service: u32, proc: u32, args: &[u8]) -> io::Result<Vec<u8>> {
    let request = data_call(p, seq, service, proc, args)?;
    let mut out = crate::rpc::ReplyFrame::default();
    out.words(&[0, 7, 1]);
    let mut bindings = Bindings::default();
    let mut call = Call::new(request.len(), &mut bindings);
    assert!(
        (p.acceptor
            .dispatch(&request, &mut out, &p.export, &mut call)
            && out.seal())
    );
    let mut x = Input(&out.0);
    x.take(12).map_err(|_| io::Error::other("short"))?;
    let bad = |_| io::Error::other("decode");
    if x.word().map_err(bad)? != 0 {
        return Err(io::Error::other(format!(
            "not accepted: {:?}",
            &out.0[12..]
        )));
    }
    assert_eq!(x.word().map_err(bad)?, GSS);
    let verifier = x.opaque(400).map_err(bad)?;
    p.client
        .verify_mic(&seq.to_be_bytes(), verifier)
        .map_err(io::Error::other)?;
    let stat = x.word().map_err(bad)?;
    if stat != 0 {
        return Err(io::Error::other(format!("accept_stat {stat}")));
    }
    Ok(match service {
        1 => x.0.to_vec(),
        2 => {
            let data = x.opaque(1 << 20).map_err(bad)?;
            let tag = x.opaque(400).map_err(bad)?;
            x.end().map_err(bad)?;
            p.client.verify_mic(data, tag).map_err(io::Error::other)?;
            assert_eq!(data.get(..4), Some(&seq.to_be_bytes()[..]));
            data[4..].to_vec()
        }
        _ => {
            let wrapped = x.opaque(1 << 20).map_err(bad)?;
            x.end().map_err(bad)?;
            let plain = p.client.unwrap(wrapped).map_err(io::Error::other)?;
            assert_eq!(plain.get(..4), Some(&seq.to_be_bytes()[..]));
            // RFC 4121 §4.2.2: the Sealed flag shows the data was encrypted.
            assert_eq!(wrapped.get(..2), Some(&[5, 4][..]));
            assert_ne!(wrapped.get(2).map(|f| f & 2), Some(0));
            plain[4..].to_vec()
        }
    })
}

// RFC 2203 §5.3.2: the three services. NULL and an empty COMPOUND (tag,
// minorversion 1, no operations) under each, with replies protected as the
// call's service says (§5.3.3.4).
// Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
#[test]
fn krb5_krb5i_and_krb5p_calls_are_answered_under_their_own_service() -> io::Result<()> {
    let mut p = peer()?;
    let mut empty = Vec::new();
    put(&mut empty, &[0, 1, 0]);
    let mut expected = Vec::new();
    put(&mut expected, &[0, 0, 0]);
    for (i, service) in [1, 2, 3, 3, 2, 1].into_iter().enumerate() {
        let seq = 2 * i as u32;
        assert_eq!(
            call(&mut p, seq, service, 0, &[])?,
            b"",
            "NULL, service {service}"
        );
        let seq = seq + 1;
        assert_eq!(
            call(&mut p, seq, service, 1, &empty)?,
            expected,
            "COMPOUND, service {service}"
        );
    }
    refusals_follow_rfc_5531(&mut p)?;
    dead_contexts_are_refused()?;
    a_connection_that_cannot_leave_pre_authentication_limits_ends()
}

/// RFC 2203 §5.3.3.3: a call on a context that is closed or idle finds no
/// context (RPCSEC_GSS_CREDPROBLEM, 13); one past its lifetime is
/// RPCSEC_GSS_CTXPROBLEM (14). The auth_stat follows MSG_DENIED and
/// AUTH_ERROR (RFC 5531 §9).
fn dead_contexts_are_refused() -> io::Result<()> {
    contexts_are_recycled_at_the_instant_they_end()?;
    an_expired_context_leaves_the_table_whoever_holds_it()?;
    a_principal_at_its_context_cap_is_reported_as_that()?;
    let idle = IDLE_CONTEXT + Duration::from_secs(1);
    type Age = fn(&mut Context, Duration);
    let cases: [(Age, u32); 3] = [
        (|c, _| c.phase = Phase::Closed, 13),
        (|c, idle| c.last_use = Instant::now() - idle, 13),
        (|c, _| c.until = Instant::now() - Duration::from_secs(1), 14),
    ];
    for (n, (age, reason)) in cases.into_iter().enumerate() {
        let mut p = peer()?;
        let context = crate::sync::lock_io(&p.acceptor.contexts)?
            .get(&p.handle)
            .cloned()
            .ok_or_else(|| io::Error::other("no context"))?;
        age(&mut *crate::sync::lock_io(&context)?, idle);
        let mut cred = Vec::new();
        put(&mut cred, &[1, DATA, 5, INTEGRITY]);
        put_opaque(&mut cred, &p.handle);
        let fields = Fields {
            program: NFS_PROGRAM,
            version: NFS_VERSION,
            procedure: 0,
            flavor: GSS,
            cred: &cred,
            verifier: GSS,
            mic: &[],
            body: &[],
            signed: true,
        };
        assert_eq!(answer(&mut p, &fields)?, vec![1, 1, reason], "case {n}");
    }
    Ok(())
}

/// The reply words after the RPC header (record mark, xid, REPLY) of a
/// call with the given header fields. `mic` signs the call up to its
/// verifier when `signed`.
fn answer(p: &mut Peer2, f: &Fields<'_>) -> io::Result<Vec<u32>> {
    let mut request = Vec::new();
    put(
        &mut request,
        &[7, 0, 2, f.program, f.version, f.procedure, f.flavor],
    );
    put_opaque(&mut request, f.cred);
    let mic = if f.signed {
        let signature = p.client.get_mic(&request).map_err(io::Error::other)?;
        signature.to_vec()
    } else {
        f.mic.to_vec()
    };
    put(&mut request, &[f.verifier]);
    put_opaque(&mut request, &mic);
    request.extend_from_slice(f.body);
    let mut out = crate::rpc::ReplyFrame::default();
    out.words(&[0, 7, 1]);
    let mut bindings = Bindings::default();
    let mut call = Call::new(request.len(), &mut bindings);
    if !(p
        .acceptor
        .dispatch(&request, &mut out, &p.export, &mut call)
        && out.seal())
    {
        return Ok(vec![u32::MAX]);
    }
    let mut x = Input(&out.0);
    x.take(12).map_err(|_| io::Error::other("short"))?;
    let mut words = Vec::new();
    while let Ok(word) = x.word() {
        words.push(word);
    }
    Ok(words)
}

struct Fields<'a> {
    program: u32,
    version: u32,
    procedure: u32,
    flavor: u32,
    cred: &'a [u8],
    verifier: u32,
    mic: &'a [u8],
    body: &'a [u8],
    signed: bool,
}

// RFC 2203 §5.2.3.1 and RFC 2744 §5.19: a server completes only a context the
// mechanism reports open, initiated by the peer (not locally) and of the krb5
// mechanism. Each report is refused alone and in every pair, so no refusal
// is cancelled by another one holding at the same time. The mechanism reports
// none of them for a context it accepts, so the seam reports them.
#[test]
fn a_context_that_is_not_open_remote_and_krb5_is_not_completed() -> io::Result<()> {
    type Change = fn(&mut CtxInfo);
    let closed: Change = |info| info.open = false;
    let local: Change = |info| info.local = true;
    let other: Change = |info| info.mechanism = GSS_MECH_SPNEGO;
    let cases: [(&str, Change); 7] = [
        ("closed", closed),
        ("local", local),
        ("other mechanism", other),
        ("closed and local", |info| {
            info.open = false;
            info.local = true;
        }),
        ("local and other mechanism", |info| {
            info.local = true;
            info.mechanism = GSS_MECH_SPNEGO;
        }),
        ("closed and other mechanism", |info| {
            info.open = false;
            info.mechanism = GSS_MECH_SPNEGO;
        }),
        ("all three", |info| {
            info.open = false;
            info.local = true;
            info.mechanism = GSS_MECH_SPNEGO;
        }),
    ];
    let first_token = || -> io::Result<Vec<u8>> {
        let target = Name::new(SERVICE_NAME.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL))
            .map_err(io::Error::other)?;
        let mut client = ClientCtx::new(
            None,
            target,
            CtxFlags::GSS_C_INTEG_FLAG | CtxFlags::GSS_C_MUTUAL_FLAG,
            Some(GSS_MECH_KRB5),
        );
        client
            .step(None, None)
            .map_err(io::Error::other)?
            .map(|token| token.to_vec())
            .ok_or_else(|| io::Error::other("no first token"))
    };
    let acceptor = Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")?;
    acceptor.negotiate_for_test(&first_token()?)?;
    for (what, change) in cases {
        seam::arm_info(change);
        let refused = acceptor.negotiate_for_test(&first_token()?);
        assert_eq!(
            refused.err().map(|e| e.to_string()).as_deref(),
            Some("bad credential"),
            "{what}"
        );
    }
    Ok(())
}

/// AUTH_BADCRED and AUTH_BADVERF (RFC 5531 §9), as the denial words
/// MSG_DENIED, AUTH_ERROR, auth_stat.
const DENIED_BADCRED: [u32; 3] = [1, 1, 1];
const DENIED_BADVERF: [u32; 3] = [1, 1, 3];

/// An RPCSEC_GSS INIT call with the given header fields.
fn init_answer(
    p: &mut Peer2,
    (program, version, procedure): (u32, u32, u32),
    (verifier, mic): (u32, &[u8]),
) -> io::Result<Vec<u32>> {
    let mut cred = Vec::new();
    put(&mut cred, &[1, INIT, 0, 0]);
    put_opaque(&mut cred, &[]);
    // A well-formed argument, so a call let through by a missing refusal is
    // refused for its token instead, with another auth_stat.
    let mut body = Vec::new();
    put_opaque(&mut body, &[0; 8]);
    answer(
        p,
        &Fields {
            program,
            version,
            procedure,
            flavor: GSS,
            cred: &cred,
            verifier,
            mic,
            body: &body,
            signed: false,
        },
    )
}

// RFC 2203 §5.2.2: INIT and CONTINUE are calls "to procedure NULL" of the
// service's own program and version, and §5.2.3.1 their verifier is NULL
// (flavor AUTH_NONE, empty body). A call off in the procedure, the program or
// the version is refused with AUTH_BADCRED however many of the three are off
// at once; a verifier that is not NULL in its flavor or in its body is
// AUTH_BADVERF however many of the two are off at once.
#[test]
fn a_negotiation_call_is_refused_for_every_combination_of_wrong_fields() -> io::Result<()> {
    const OTHER_PROGRAM: u32 = 100_004;
    const OTHER_VERSION: u32 = 3;
    const OTHER_PROCEDURE: u32 = 1;
    let mut p = peer()?;
    let right = (NFS_PROGRAM, NFS_VERSION, 0);
    for off in 1..8u32 {
        let fields = (
            if off & 1 != 0 { OTHER_PROGRAM } else { right.0 },
            if off & 2 != 0 { OTHER_VERSION } else { right.1 },
            if off & 4 != 0 {
                OTHER_PROCEDURE
            } else {
                right.2
            },
        );
        assert_eq!(
            init_answer(&mut p, fields, (0, &[]))?,
            DENIED_BADCRED,
            "{fields:?}"
        );
    }
    for (verifier, mic) in [(1, &[][..]), (0, &[1, 2, 3, 4][..]), (1, &[1, 2, 3, 4][..])] {
        assert_eq!(
            init_answer(&mut p, right, (verifier, mic))?,
            DENIED_BADVERF,
            "verifier {verifier} mic {mic:?}"
        );
    }
    Ok(())
}

/// RFC 5531 §7.2.1 and §9 for what a Kerberos-only export answers before
/// authentication; RFC 2203 §5.2.2 and §5.3.3 for malformed RPCSEC_GSS
/// calls. The reply is MSG_DENIED(1), AUTH_ERROR(1), the auth_stat:
/// AUTH_BADCRED 1, AUTH_BADVERF 3, AUTH_TOOWEAK 5 (RFC 5531 §9).
fn refusals_follow_rfc_5531(p: &mut Peer2) -> io::Result<()> {
    const OTHER_PROGRAM: u32 = 100_004;
    let none = Fields {
        program: NFS_PROGRAM,
        version: NFS_VERSION,
        procedure: 0,
        flavor: 0,
        cred: &[],
        verifier: 0,
        mic: &[],
        body: &[],
        signed: false,
    };
    // The NULL probe: accepted (0, empty verifier), then the accept_stat.
    let probes = [
        (Fields { ..none }, vec![0, 0, 0, 0]),
        (
            Fields {
                program: OTHER_PROGRAM,
                ..none
            },
            vec![0, 0, 0, 1],
        ),
        (Fields { version: 3, ..none }, vec![0, 0, 0, 2, 4, 4]),
    ];
    for (fields, expected) in probes {
        assert_eq!(answer(p, &fields)?, expected, "NULL probe");
    }
    // One field off from the NULL probe is not a probe: AUTH_TOOWEAK.
    let tweak = [
        Fields {
            procedure: 1,
            ..none
        },
        Fields {
            cred: &[1, 2, 3, 4],
            ..none
        },
        Fields {
            verifier: 1,
            ..none
        },
        Fields {
            mic: &[1, 2, 3, 4],
            ..none
        },
        Fields {
            body: &[0, 0, 0, 0],
            ..none
        },
    ];
    for fields in tweak {
        assert_eq!(answer(p, &fields)?, vec![1, 1, 5]);
    }
    // RPCSEC_GSS credential: version 1, control, seq, service, handle.
    let cred = |control: u32, service: u32, seq: u32| {
        let mut cred = Vec::new();
        put(&mut cred, &[1, control, seq, service]);
        put_opaque(&mut cred, &p.handle);
        cred
    };
    let gss = Fields {
        flavor: GSS,
        verifier: GSS,
        signed: true,
        ..none
    };
    // BADCRED: an unknown control, DESTROY as a procedure other than NULL,
    // an unknown service; BADVERF: a data verifier that is not RPCSEC_GSS.
    let (unknown, destroy, service) = (cred(5, 1, 100), cred(DESTROY, 1, 100), cred(DATA, 4, 100));
    let (data, init) = (cred(DATA, 1, 100), cred(INIT, 1, 100));
    let later = cred(DATA, 1, 101);
    let bad = [
        (
            Fields {
                cred: &unknown,
                ..gss
            },
            1,
        ),
        (
            Fields {
                cred: &destroy,
                procedure: 1,
                ..gss
            },
            1,
        ),
        (
            Fields {
                cred: &service,
                ..gss
            },
            1,
        ),
        (
            Fields {
                cred: &data,
                verifier: 0,
                signed: false,
                ..gss
            },
            3,
        ),
        // INIT is a NULL call to the NFS program with an empty verifier.
        (
            Fields {
                cred: &init,
                procedure: 1,
                ..gss
            },
            1,
        ),
        (
            Fields {
                cred: &init,
                program: OTHER_PROGRAM,
                ..gss
            },
            1,
        ),
        (
            Fields {
                cred: &init,
                version: 3,
                ..gss
            },
            1,
        ),
        (
            Fields {
                cred: &init,
                verifier: GSS,
                signed: false,
                ..none
            },
            3,
        ),
        (
            Fields {
                cred: &init,
                mic: &[1, 2, 3, 4],
                ..none
            },
            3,
        ),
    ];
    // Each of these is a peer's credential failure and is counted, whether
    // or not a release build's log is read (fail loud).
    let (counted, refused) = (p.acceptor.credential_failures.get(), bad.len() as u64);
    for (n, (fields, reason)) in bad.into_iter().enumerate() {
        let fields = Fields {
            flavor: GSS,
            ..fields
        };
        assert_eq!(
            answer(p, &fields)?,
            vec![1, 1, reason],
            "malformed call {n}"
        );
    }
    assert_eq!(
        p.acceptor.credential_failures.get() - counted,
        refused,
        "every refused credential is counted"
    );
    // An authenticated call to another program or version is answered
    // under the context (RFC 2203 §5.3.3): accepted with the GSS verifier,
    // then PROG_UNAVAIL, or PROG_MISMATCH with the supported range.
    for (fields, tail) in [
        (
            Fields {
                cred: &data,
                program: OTHER_PROGRAM,
                ..gss
            },
            vec![1],
        ),
        (
            Fields {
                cred: &later,
                version: 3,
                ..gss
            },
            vec![2, 4, 4],
        ),
    ] {
        let words = answer(p, &fields)?;
        // accepted, verifier flavor, verifier length, its words, accept_stat.
        let mic = words.get(2).map_or(0, |n| (*n as usize).div_ceil(4));
        assert_eq!(words.get(..2), Some(&[0, GSS][..]));
        assert_eq!(words.get(3 + mic..), Some(&tail[..]));
    }
    Ok(())
}

// Result bodies of every padded size round-trip under privacy, so the
// reply token's overhead is exactly what the size accounting reserved.
// Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
#[test]
fn reply_sizes_match_the_reserved_trailer_for_every_tag_length() -> io::Result<()> {
    privacy_replies_of_the_wrong_shape_are_not_sent()?;
    verifiers_are_sent_up_to_400_bytes()?;
    let mut p = peer()?;
    for (i, len) in (0..=41_usize).enumerate() {
        let tag = vec![b't'; len];
        let mut args = Vec::new();
        put_opaque(&mut args, &tag);
        put(&mut args, &[1, 0]);
        let mut expected = Vec::new();
        put(&mut expected, &[0]);
        put_opaque(&mut expected, &tag);
        put(&mut expected, &[0]);
        for (k, service) in [1, 2, 3].into_iter().enumerate() {
            let seq = (3 * i + k) as u32;
            assert_eq!(call(&mut p, seq, service, 1, &args)?, expected, "tag {len}");
        }
    }
    Ok(())
}

// RFC 2203 §5.3.2.3 and RFC 4121 §4.2.2: privacy data must be encrypted.
// A wrap token that only signs, and a token that is not a wrap token, are
// not privacy and are refused with GARBAGE_ARGS (§5.3.3.4.3).
// Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
#[test]
fn privacy_arguments_that_are_not_encrypted_are_refused() -> io::Result<()> {
    let mut p = peer()?;
    let mut args = Vec::new();
    put(&mut args, &[0, 1, 0]);
    for (seq, confidential) in [(1_u32, false), (2, true)] {
        let mut request = Vec::new();
        put(&mut request, &[7, 0, 2, 100003, 4, 1, GSS]);
        let mut cred = Vec::new();
        put(&mut cred, &[1, DATA, seq, PRIVACY]);
        put_opaque(&mut cred, &p.handle);
        put_opaque(&mut request, &cred);
        let mic = p.client.get_mic(&request).map_err(io::Error::other)?;
        put(&mut request, &[GSS]);
        put_opaque(&mut request, &mic);
        let mut body = seq.to_be_bytes().to_vec();
        body.extend_from_slice(&args);
        let wrapped = p
            .client
            .wrap(confidential, &body)
            .map_err(io::Error::other)?;
        put_opaque(&mut request, &wrapped);
        let mut out = crate::rpc::ReplyFrame::default();
        out.words(&[0, 7, 1]);
        let mut bindings = Bindings::default();
        let mut call = Call::new(request.len(), &mut bindings);
        let counted = p.acceptor.credential_failures.get();
        assert!(
            (p.acceptor
                .dispatch(&request, &mut out, &p.export, &mut call)
                && out.seal())
        );
        // A refused argument body is the peer's doing: counted, not silent.
        assert_eq!(
            p.acceptor.credential_failures.get() - counted,
            u64::from(!confidential),
            "refusal counted, sealed {confidential}"
        );
        // GARBAGE_ARGS ends the reply; a protected result does not.
        let garbage = out.0.last_chunk::<4>().map(|w| u32::from_be_bytes(*w)) == Some(4);
        assert_eq!(garbage, !confidential, "sealed {confidential}");
    }
    Ok(())
}

// A context that was not established with confidentiality cannot carry
// privacy: AUTH_TOOWEAK (RFC 2203 §5.3.3.3), while integrity still works.
// Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
#[test]
fn privacy_needs_a_confidential_context() -> io::Result<()> {
    let mut p = peer()?;
    {
        let table = p
            .acceptor
            .contexts
            .lock()
            .map_err(|_| io::Error::other("lock"))?;
        let entry = table
            .get(&p.handle)
            .ok_or_else(|| io::Error::other("handle"))?;
        entry.lock().map_err(|_| io::Error::other("lock"))?.conf = false;
    }
    assert_eq!(call(&mut p, 1, 2, 0, &[])?, b"");
    let error = call(&mut p, 2, 3, 0, &[]).err().map(|e| e.to_string());
    assert!(error.is_some_and(|e| e.ends_with("0, 0, 0, 5]")));
    Ok(())
}

#[test]
fn service_names_parse_and_the_default_excludes_authentication_only() {
    let default = Services::standard();
    assert!(!default.accepts(NONE) && default.accepts(INTEGRITY) && default.accepts(PRIVACY));
    let all = Services {
        none: true,
        integrity: true,
        privacy: true,
    };
    assert!(
        Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")
            .and_then(|a| a.accept(all))
            .is_ok_and(|a| a.services().is_some_and(|s| s.accepts(NONE)))
    );
    let none = Services {
        none: false,
        integrity: false,
        privacy: false,
    };
    assert!(
        Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")
            .and_then(|a| a.accept(none))
            .is_err()
    );
}

#[test]
fn rpc_window_accepts_each_unseen_serial_in_range_once() {
    let mut w = Window::default();
    for seq in [0, 1, 4, 2, 3, 100, 37, 51, 0x7fff_ffff] {
        assert!(w.record(seq).is_ok());
        assert!(matches!(w.record(seq), Err(Failure::Silent)));
        // RFC 2203 §5.3.3.1: a serial seen before the window moved on is
        // still refused after it moved.
        if seq == 4 {
            assert!(matches!(w.record(1), Err(Failure::Silent)));
            assert!(matches!(w.record(0), Err(Failure::Silent)));
        }
        if seq == 100 {
            assert!(matches!(w.record(36), Err(Failure::Silent)));
        }
    }
    assert!(matches!(w.record(0x8000_0000), Err(Failure::Context)));
}

// Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
#[test]
fn clear_closes_every_context_even_past_a_poisoned_one() {
    let poisoned = Arc::new(Mutex::new(false));
    let p = poisoned.clone();
    let _ = std::thread::spawn(move || {
        let _g = p.lock();
        panic!("poison");
    })
    .join();
    let healthy: Vec<_> = (0..8).map(|_| Arc::new(Mutex::new(false))).collect();
    let mut table: HashMap<Handle, Arc<Mutex<bool>>> = HashMap::new();
    table.insert([0; 16], poisoned);
    for (i, h) in healthy.iter().enumerate() {
        table.insert([i as u8 + 1; 16], h.clone());
    }
    assert!(close_all(&mut table, |c| *c = true).is_err());
    assert!(table.is_empty());
    assert!(healthy.iter().all(|h| *h.lock().unwrap()));
}

/// Serve `request` and say whether a reply was sent, with the reply.
fn serve(p: &mut Peer2, request: &[u8]) -> (bool, crate::rpc::ReplyFrame) {
    let mut out = crate::rpc::ReplyFrame::default();
    out.words(&[0, 7, 1]);
    let mut bindings = Bindings::default();
    let mut call = Call::new(request.len(), &mut bindings);
    let replied = p.acceptor.dispatch(request, &mut out, &p.export, &mut call) && out.seal();
    (replied, out)
}

// RFC 2203 §5.3.3.4.3: "databody_priv" is the wrapped sequence number and
// results, and (RFC 4121 §4.2.2) only a token with the Sealed flag is
// privacy. A reply that cannot be protected exactly as the size
// accounting reserved (§5.3.2.3 overhead from the call's own token) is not
// sent: never in clear, never over the record limit. The mechanism never
// produces such a token, so the seam changes the one it produced.
fn privacy_replies_of_the_wrong_shape_are_not_sent() -> io::Result<()> {
    type Change = fn(&mut Vec<u8>);
    let cases: [(&str, Change); 3] = [
        ("unsealed", |t| t[2] &= !2),
        ("four bytes too long", |t| t.extend_from_slice(&[0; 4])),
        ("four bytes too short", |t| t.truncate(t.len() - 4)),
    ];
    let mut p = peer()?;
    let request = data_call(&mut p, 0, PRIVACY, 0, &[])?;
    assert!(serve(&mut p, &request).0, "untouched token is sent");
    for (seq, (name, change)) in (1..).zip(cases) {
        let request = data_call(&mut p, seq, PRIVACY, 0, &[])?;
        seam::arm(seam::Token::Wrap, change);
        assert!(!serve(&mut p, &request).0, "{name}");
    }
    Ok(())
}

// RFC 5531 §8.2: an opaque_auth body is at most 400 bytes, so a reply
// verifier of 400 bytes is the largest that can be sent and one of 401
// is refused (RPCSEC_GSS_CTXPROBLEM, 14). The mechanism's own MIC is 28
// bytes, so the seam resizes the one it produced.
fn verifiers_are_sent_up_to_400_bytes() -> io::Result<()> {
    type Change = fn(&mut Vec<u8>);
    let cases: [(u32, Change, u32); 2] =
        [(0, |t| t.resize(400, 0), 0), (1, |t| t.resize(401, 0), 14)];
    for (seq, change, reason) in cases {
        let mut p = peer()?;
        let request = data_call(&mut p, seq, NONE, 0, &[])?;
        seam::arm(seam::Token::Verifier, change);
        let (replied, out) = serve(&mut p, &request);
        assert!(replied);
        let mut x = Input(&out.0);
        x.take(12).map_err(|_| io::Error::other("short"))?;
        let words: Vec<u32> = std::iter::from_fn(|| x.word().ok()).collect();
        if reason == 0 {
            assert_eq!(words.first(), Some(&0), "accepted");
        } else {
            assert_eq!(words, vec![1, 1, reason], "denied");
        }
    }
    Ok(())
}

// A context is usable while `now < until` and idle for less than
// IDLE_CONTEXT (`check_usable` closes it at `now >= until` and at an idle
// time `>= IDLE_CONTEXT`); creating a context recycles exactly the ones
// that are no longer usable, so a context is recycled at the instant it
// stops being usable, not one instant later. Instants cannot be made to
// meet over the wire, so `create_at` takes the instant.
fn contexts_are_recycled_at_the_instant_they_end() -> io::Result<()> {
    let base = Instant::now();
    let epsilon = Duration::from_nanos(1);
    type Age = fn(&mut Context, Instant);
    let cases: [(&str, Age, Instant); 2] = [
        (
            "lifetime",
            |c, at| (c.until, c.last_use) = (at, at),
            base + Duration::from_secs(5),
        ),
        (
            "idle",
            |c, at| (c.until, c.last_use) = (at + IDLE_CONTEXT * 2, at),
            base + IDLE_CONTEXT,
        ),
    ];
    for (name, age, end) in cases {
        for (now, kept) in [(end - epsilon, true), (end, false)] {
            let p = peer()?;
            let handle = p.handle;
            {
                let table = crate::sync::lock_io(&p.acceptor.contexts)?;
                let context = table
                    .get(&handle)
                    .ok_or_else(|| io::Error::other("no context"))?;
                let start = if name == "idle" { base } else { end };
                age(&mut *crate::sync::lock_io(context)?, start);
            }
            p.acceptor
                .create_at(None, now)
                .map_err(|_| io::Error::other("create"))?;
            let present = crate::sync::lock_io(&p.acceptor.contexts)?.contains_key(&handle);
            assert_eq!(
                present,
                kept,
                "{name}, {} ns before the end",
                (end - now).as_nanos()
            );
        }
    }
    Ok(())
}

// Unit: expiry is a ticket's lifetime, which no wire test can wait for. RFC
// 2203 §5.3.3.3: an expired context is finished. A session's callback holds its
// context for the session's life; expiry must still take it out of the table
// and give its principal's place back (audit 7b3490ae finding 12). An idle one
// that is held stays.
fn an_expired_context_leaves_the_table_whoever_holds_it() -> io::Result<()> {
    let base = Instant::now();
    for (expired, kept) in [(true, false), (false, true)] {
        let p = peer()?;
        let held = crate::sync::lock_io(&p.acceptor.contexts)?
            .get(&p.handle)
            .cloned()
            .ok_or_else(|| io::Error::other("no context"))?;
        let now = base + IDLE_CONTEXT * 2;
        crate::sync::lock_io(&held)?.until = if expired { now } else { now + IDLE_CONTEXT };
        p.acceptor
            .create_at(None, now)
            .map_err(|_| io::Error::other("create"))?;
        let present = crate::sync::lock_io(&p.acceptor.contexts)?.contains_key(&p.handle);
        assert_eq!(present, kept, "expired {expired}");
        let ctx = crate::sync::lock_io(&held)?;
        assert_eq!(ctx.established.is_some(), kept, "expired {expired}");
    }
    Ok(())
}

// The refusal of a principal's ninth context names that limit, not the
// connection cap (audit 7b3490ae finding 18).
fn a_principal_at_its_context_cap_is_reported_as_that() -> io::Result<()> {
    let p = peer()?;
    let name = b"mallory".to_vec();
    let held: Vec<_> = std::iter::from_fn(|| p.acceptor.established.acquire(&name))
        .take(64)
        .collect();
    let before = crate::report::reported();
    assert!(p.acceptor.established.acquire(&name).is_none());
    let said = crate::report::reports_since(before);
    assert!(
        said.iter()
            .all(|line| line.starts_with("principal_contexts_refused=")),
        "{said:?} after {} held",
        held.len()
    );
    Ok(())
}

// Unit: no wire client can make `set_read_timeout` fail, so the seam is the
// `on_auth` hook `tcp_connection` installs.
//
// RFC 2203 §5.3.3.1: an authenticated call is one whose context is valid; the
// server then moves the connection off its pre-authentication limits. Fail
// loud: if that move fails the connection ends, with the hook's error, before
// that call is answered or the next record is read, so it never stays on
// the pre-authentication limits.
fn a_connection_that_cannot_leave_pre_authentication_limits_ends() -> io::Result<()> {
    let mut p = peer()?;
    let request = data_call(&mut p, 0, 1, 0, &[])?;
    let mut input = Vec::new();
    for _ in 0..2 {
        put(&mut input, &[crate::rpc::LAST | request.len() as u32]);
        input.extend_from_slice(&request);
    }
    p.export.integrity = Some(p.acceptor);
    let mut sent = Vec::new();
    let mut hooks = 0;
    let mut on_auth = || -> io::Result<()> {
        hooks += 1;
        Err(io::Error::other("cannot set the idle timeout"))
    };
    // There are workers: the integrity branch must still never offer a call
    // to them, whatever it is (RFC 2203 §5.3.3.1: the sequence window and the
    // MIC are per context and ordered, so verification and sealing stay on
    // the reader).
    let hands = Counting::default();
    let replies = Arc::new(ReplyStream::new(Memory(std::sync::Mutex::new(&mut sent))));
    let buffers = Arc::default();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let result = crate::rpc::drive(
        input.as_slice(),
        &crate::rpc::Serving {
            export: &p.export,
            stop: &stop,
            replies: &replies,
            buffers: &buffers,
            workers: Some(&hands),
        },
        &mut Bindings::default(),
        &mut crate::rpc::Link {
            source: None,
            principal: None,
            on_auth: &mut on_auth,
        },
    );
    let submitted = hands.0.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(submitted, 0, "an integrity call was handed to a worker");
    drop(replies);
    let error = result.err().map(|e| e.to_string());
    assert_eq!(error.as_deref(), Some("cannot set the idle timeout"));
    assert_eq!(hooks, 1, "the second record was read after the failure");
    assert!(sent.is_empty(), "a call answered on a connection that ends");
    Ok(())
}
