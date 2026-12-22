//! RFC 8881 §§18.35–37. Use the actual operation XDR and state tables.
use super::*;
use crate::status::{
    BAD_SESSION, DELAY, FALSE_RETRY, INVAL, IO, MISORDERED, NO_SPACE, NOTSUPP, STALE_CLIENT,
};

pub(in crate::session) fn exchange(
    s: &Sessions,
    verifier: u64,
    flags: u32,
) -> Result<(ClientId, u32, u32)> {
    let mut arg = Output::default();
    arg.quad(verifier);
    arg.opaque(b"client")?;
    arg.words(&[flags, 0, 0]);
    let mut reply = Output::default();
    s.exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
    let mut x = Input(&reply.0);
    Ok((ClientId(x.quad()?), x.word()?, x.word()?))
}

// Kept: its NOTSUPP arm needs an integrity-protected (krb5i) connection, which the in-process harness lacks; the INVAL arm is nfs::tests::lifecycle_wire::cl_ssv_requires_both_algorithm_lists_and_a_window.
#[test]
fn ssv_requires_both_algorithm_lists_and_a_window_even_with_integrity() -> Result<()> {
    for (hashes, ciphers, window) in [(0, 1, 4), (1, 0, 4), (1, 1, 0), (1, 1, 4)] {
        let mut args = Output::default();
        args.words(&[2, 0, 0]);
        for count in [hashes, ciphers] {
            args.word(count);
            if count == 1 {
                args.opaque(&[6, 1, 42])?;
            }
        }
        args.words(&[window, 0]); // zero requested handles is legal
        let mut x = Input(&args.0);
        let offer = StateProtection::read(&mut x)?;
        x.end()?;
        if hashes == 0 || ciphers == 0 || window == 0 {
            assert_eq!(offer.validate(true), Err(INVAL));
        } else {
            // Structural validation succeeded. Negotiation remains unsupported.
            assert_eq!(offer.validate(true), Err(NOTSUPP));
        }
    }
    Ok(())
}

fn create(
    s: &Sessions,
    volume: &crate::volume::Volume,
    client: ClientId,
    seq: u32,
    prog: u32,
) -> Result<SessionId> {
    create_with_cache(s, volume, client, seq, prog, 8192)
}

fn create_with_cache(
    s: &Sessions,
    volume: &Volume,
    client: ClientId,
    seq: u32,
    prog: u32,
    cached: u32,
) -> Result<SessionId> {
    create_on(
        s,
        volume,
        client,
        seq,
        prog,
        cached,
        &mut Bindings::default(),
    )
}

fn create_on(
    s: &Sessions,
    volume: &Volume,
    client: ClientId,
    seq: u32,
    prog: u32,
    cached: u32,
    bindings: &mut Bindings,
) -> Result<SessionId> {
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[seq, 0]);
    for _ in 0..2 {
        arg.words(&[0, 8192, 8192, cached, 128, 8, 0]);
    }
    arg.words(&[prog, 1, 0]);
    let mut reply = Output::default();
    s.create(
        &mut Input(&arg.0),
        &mut reply,
        volume,
        Budget::UNLIMITED,
        bindings,
    )?;
    Input(&reply.0).fixed()
}

// Kept: its //= type=test annotation is the Duvet grant link verify/duvet/test_audit.py and evidence.py GRANT_TESTS pin by name; its wire twin is nfs::tests::lifecycle_wire::cs_a_session_declines_persistence_even_when_requested.
#[test]
fn create_session_declines_persistence_even_when_requested() -> Result<()> {
    let s = Sessions::new()?;
    let volume = Volume::new(std::path::Path::new("."))?;
    let (client, ..) = exchange(&s, 1, 0)?;
    let offer = |seq, flags| -> Result<u32> {
        let mut arg = Output::default();
        arg.quad(client.0);
        arg.words(&[seq, flags]);
        for _ in 0..2 {
            arg.words(&[0, 8192, 8192, 8192, 16, 1, 0]);
        }
        arg.words(&[123, 1, 0]);
        let mut reply = Output::default();
        s.create(
            &mut Input(&arg.0),
            &mut reply,
            &volume,
            Budget::UNLIMITED,
            &mut Bindings::default(),
        )?;
        let mut result = Input(&reply.0);
        result.take(16)?;
        assert_eq!(result.word()?, seq);
        result.word()
    };
    //= rfc8881.txt#section-18.36.3
    //= type=test
    //# If the server does not or cannot
    //# provide a persistent reply cache, the server MUST NOT set
    //# CREATE_SESSION4_FLAG_PERSIST in the field csr_flags.
    assert_eq!(offer(1, 1)?, 0);
    assert_eq!(offer(2, 7)?, 2);
    assert_eq!(offer(3, 8), Err(INVAL));
    Ok(())
}

// Kept: inspects the registry and the connection bindings' weak references, internal state with no wire path.
#[test]
fn reconnect_and_churn_do_not_retain_destroyed_sessions() -> Result<()> {
    let s = Sessions::new()?;
    let volume = Volume::new(std::path::Path::new("."))?;
    let (client, ..) = exchange(&s, 1, 0)?;
    let mut original = Bindings::default();
    let mut reconnected = Bindings::default();
    // Refill the registry to capacity four times. CREATE_SESSION replay
    // must associate the other stream only while its result is still live.
    for batch in 0..4 {
        let mut ids = Vec::new();
        for i in 1..=256 {
            let seq = batch * 256 + i;
            let id = create_on(&s, &volume, client, seq, 1, 256, &mut original)?;
            assert_eq!(
                create_on(&s, &volume, client, seq, 1, 256, &mut reconnected)?,
                id
            );
            assert_eq!(
                create_on(&s, &volume, client, seq, 1, 256, &mut original)?,
                id
            );
            ids.push(id);
            assert_eq!(original.fore.len(), ids.len());
            assert_eq!(reconnected.fore.len(), ids.len());
        }
        for (i, id) in ids.iter().enumerate() {
            let transport = if i.is_multiple_of(2) {
                &original
            } else {
                &reconnected
            };
            s.destroy_session(
                Input(id).fixed()?,
                None,
                true,
                Budget::UNLIMITED,
                transport,
                transport.principal.as_deref(),
            )?;
        }
        assert!(lock(&s.table)?.sessions.is_empty());
        assert!(
            original
                .fore
                .iter()
                .chain(&reconnected.fore)
                .all(|s| s.upgrade().is_none())
        );
        let mut fresh = Bindings::default();
        let stale = create_on(&s, &volume, client, (batch + 1) * 256, 1, 256, &mut fresh)?;
        assert_eq!(Some(&stale), ids.last());
        assert!(fresh.fore.is_empty());
    }
    Ok(())
}

// Kept: needs a request held in flight on the old session, which no COMPOUND from a client can arrange.
#[test]
fn delayed_replacement_preserves_old_session_and_replays_error() -> Result<()> {
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let (old, ..) = exchange(&s, 1, 0)?;
    let first = create(&s, &vol, old, 1, 123)?;
    let admitted = s.find(first)?;
    let (next, ..) = exchange(&s, 2, 0)?;
    assert_eq!(create(&s, &vol, next, 1, 123), Err(DELAY));
    assert_eq!(s.find(first)?.client, old);
    drop(admitted);
    // RFC 8881 §15.1.1.3: DELAY asks the requester to retry the same request.
    // The condition was transient and nothing was created, so the retry with
    // the same csa_sequenceid runs again instead of replaying DELAY.
    let second = create(&s, &vol, next, 1, 123)?;
    assert_eq!(s.find(second)?.client, next);
    assert_eq!(s.find(first).err(), Some(BAD_SESSION));
    // Once a session exists, a replay of that sequence returns it (§18.36.4).
    assert_eq!(create(&s, &vol, next, 1, 123)?, second);
    Ok(())
}

// Kept: needs a request held in flight or a callback reply, which no COMPOUND from a client can arrange.
#[test]
fn a_delayed_create_session_does_not_consume_its_sequence() -> Result<()> {
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let (old, ..) = exchange(&s, 1, 0)?;
    let first = create(&s, &vol, old, 1, 123)?;
    let admitted = s.find(first)?;
    let (next, ..) = exchange(&s, 2, 0)?;
    assert_eq!(create(&s, &vol, next, 1, 123), Err(DELAY));
    // The slot is unchanged, so skipping ahead is still misordered.
    assert_eq!(create(&s, &vol, next, 2, 123), Err(MISORDERED));
    drop(admitted);
    create(&s, &vol, next, 1, 123)?;
    Ok(())
}

fn solo_session() -> Result<Arc<Session>> {
    let chan = Channel {
        request: 8192,
        response: 8192,
        cached: 4096,
        ops: 16,
        slots: 1,
    };
    Ok(Arc::new(Session {
        client: ClientId(1),
        callback: Arc::default(),
        fore: chan,
        slots: vec![Mutex::new(Slot::New)].into(),
        charge: space::Space::new(8192).charge(8192)?,
    }))
}

fn serial(serial: u32, cache: bool) -> Sequence {
    Sequence {
        caller: Caller::default(),
        id: [1; 16],
        serial,
        slot: 0,
        highest: 0,
        cache,
        next_error: 0,
        reclaim_needed: false,
        revoked: false,
    }
}

// Kept: needs a request held in flight or a callback reply, which no COMPOUND from a client can arrange.
#[test]
fn an_execution_that_never_finishes_leaves_an_uncached_retryable_slot() -> Result<()> {
    // RFC 8881 §2.10.6.2: a retry gets DELAY only while the original runs.
    let s = solo_session()?;
    let first = serial(1, true);
    let out = &mut Output::default();
    let Action::Execute(running) = s.begin(&first, b"req", 2, 80, 0, out)? else {
        return Err(MISORDERED);
    };
    assert_eq!(
        s.begin(&first, b"req", 2, 80, 0, &mut Output::default())
            .err(),
        Some(DELAY)
    );
    // The error path of the caller drops the reservation unfinished.
    drop(running);
    assert!(matches!(
        s.begin(&first, b"req", 2, 80, 0, &mut Output::default())?,
        Action::Uncached
    ));
    assert_eq!(
        s.begin(&first, b"other", 2, 80, 0, &mut Output::default())
            .err(),
        Some(FALSE_RETRY)
    );
    assert!(matches!(
        s.begin(&serial(2, false), b"next", 2, 80, 0, &mut Output::default())?,
        Action::Execute(_)
    ));
    Ok(())
}

// AUTH_NONE followed by an unknown (but correctly encoded) GSS handle.
// RFC 8881 §18.33.3 requires NOENT even if another option was offered.
const MISSING_GSS: &[u32] = &[2, 0, 6, 3, 4, 1, 4, 2];

fn callback_fixture() -> Result<(crate::server::Export, SessionId)> {
    let export = crate::server::Export {
        sessions: Sessions::new()?,
        volume: Volume::new(std::path::Path::new("."))?,
    };
    let (id, ..) = exchange(&export.sessions, 1, 0)?;
    let first = create(&export.sessions, &export.volume, id, 1, 123)?;
    Ok((export, first))
}

// Kept: races two admissions of one slot through begin() with a barrier, which COMPOUND serialises.
#[test]
fn concurrent_slots_admit_one_execution_each_then_replay_their_own_error() -> Result<()> {
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    let requests: Vec<_> = (0..8)
        .map(|slot| Sequence {
            caller: Caller::default(),
            id,
            serial: 1,
            slot,
            highest: 7,
            cache: true,
            next_error: 8,
            reclaim_needed: false,
            revoked: false,
        })
        .collect();
    let pending = std::sync::Barrier::new(16);
    std::thread::scope(|scope| -> Result<()> {
        let mut jobs = Vec::new();
        for sequence in &requests {
            let session = &session;
            let pending = &pending;
            for _ in 0..2 {
                jobs.push(scope.spawn(move || -> Result<bool> {
                    let request = sequence.slot.to_be_bytes();
                    let decision =
                        session.begin(sequence, &request, 2, 128, 0, &mut Output::default());
                    // No winner can complete until both contenders for
                    // every slot have been through the real admission path.
                    pending.wait();
                    match decision {
                        Ok(Action::Execute(reservation)) => {
                            reservation.finish(2, 2, &request)?;
                            Ok(true)
                        }
                        Err(DELAY) => Ok(false),
                        _ => Err(MISORDERED),
                    }
                }));
            }
        }
        let mut jobs = jobs.into_iter();
        while let Some(first) = jobs.next() {
            let second = jobs.next().ok_or(MISORDERED)?;
            assert_ne!(
                // discard: a panicked job's payload is not an error value
                first.join().map_err(|_| MISORDERED)??,
                // discard: a panicked job's payload is not an error value
                second.join().map_err(|_| MISORDERED)??
            );
        }
        Ok(())
    })?;
    for sequence in &requests {
        let request = sequence.slot.to_be_bytes();
        let mut out = Output::default();
        assert!(matches!(
            session.begin(sequence, &request, 2, 128, 0, &mut out)?,
            Action::Cached {
                status: 2,
                count: 2
            }
        ));
        assert_eq!(out.0.get(36..), Some(request.as_slice()));
    }
    Ok(())
}

// Exercise the real COMPOUND dispatcher. A sentinel PUTROOTFH after the
// update checks both argument consumption and stop-on-first-error.
pub(in crate::session) fn control(
    export: &crate::server::Export,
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
    result.end()
}

// Kept: asserts the stored callback configuration, which only a live callback connection could observe.
#[test]
fn callback_update_and_replay() -> Result<()> {
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    let second = create(&export.sessions, &export.volume, session.client, 2, 124)?;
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
    control(&export, id, 0, 456, offered, 0)?;
    assert_eq!(
        lock(&session.callback.routes)?.config,
        Callback {
            program: 456,
            security: callback::Security::AuthSys {
                stamp: 99,
                machine: b"host".as_slice().into(),
                uid: 1000,
                gid: 1001,
                groups: vec![4, 6],
            }
        }
    );
    control(&export, id, 1, 789, &[0], 0)?;
    control(&export, id, 0, 456, offered, 0)?;
    assert_eq!(
        lock(&session.callback.routes)?.config,
        Callback {
            program: 789,
            security: callback::Security::Unavailable
        }
    );
    control(&export, id, 2, 999, &[1, 0], 0)?;
    assert_eq!(
        lock(&session.callback.routes)?.config,
        Callback {
            program: 999,
            security: callback::Security::AuthNone
        }
    );
    assert_eq!(
        lock(&export.sessions.find(second)?.callback.routes)?
            .config
            .program,
        124
    );
    Ok(())
}

// Kept: asserts the stored callback configuration is unchanged, which only a live callback connection could observe.
#[test]
fn callback_update_rejects_missing_gss_and_bad_xdr() -> Result<()> {
    let (export, id) = callback_fixture()?;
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
    assert_eq!(
        lock(&export.sessions.find(id)?.callback.routes)?.config,
        Callback {
            program: 123,
            security: callback::Security::AuthNone
        }
    );
    Ok(())
}

// Kept: asserts the stored callback configuration is unchanged, which only a live callback connection could observe.
#[test]
fn callback_update_must_fit_before_it_is_published() -> Result<()> {
    let (export, first) = callback_fixture()?;
    let client = export.sessions.find(first)?.client;
    let session = create_with_cache(&export.sessions, &export.volume, client, 2, 124, 88)?;
    // An 88-byte cache can hold SEQUENCE and the update, with no space
    // left for the following PUTROOTFH result.
    control(&export, session, 0, 456, &[0], 10067)?;
    control(&export, session, 0, 456, &[0], 10067)?;
    assert_eq!(
        lock(&export.sessions.find(session)?.callback.routes)?.config,
        Callback {
            program: 124,
            security: callback::Security::AuthNone
        }
    );
    Ok(())
}

// Kept: drives the callback transport's reply path directly, which needs a callback peer.
#[test]
fn callback_retirement_rejects_a_late_acknowledgement() -> Result<()> {
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    let mut a = Bindings::default();
    let mut b = Bindings::default();
    for link in [&mut a, &mut b] {
        link.bind(&session, 2)?;
        link.back
            .flush(&mut Output::default(), &mut io::sink())
            // discard: test fixture
            .map_err(|_| BAD_XDR)?;
    }
    let in_flight = Arc::clone(&session.callback);
    drop(session);
    a.back.reply(1, &[0; 16], &export)?;
    assert_eq!(in_flight.status(), 0);
    export.sessions.destroy_session(
        Input(&id).fixed()?,
        None,
        true,
        Budget::UNLIMITED,
        &a,
        a.principal.as_deref(),
    )?;
    assert_eq!(in_flight.status(), CB_PATH_DOWN);
    b.back.reply(1, &[0; 16], &export)?;
    assert_eq!(in_flight.status(), CB_PATH_DOWN);
    Ok(())
}

// Kept: drives the callback transport's reply path directly, which needs a callback peer.
#[test]
fn auth_short_only_confirms_a_well_formed_sys_reply() -> Result<()> {
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    let mut link = Bindings::default();
    link.bind(&session, 2)?;
    let mut short = Output::default();
    short.words(&[0, 2, 12, 2, 4, 42, 0]);
    let mut probe = |xid, payload: &[u8]| -> Result<_> {
        link.back
            .flush(&mut Output::default(), &mut io::sink())
            // discard: test fixture
            .map_err(|_| BAD_XDR)?;
        link.back.reply(xid, payload, &export)?;
        Ok(session.callback.status())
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

// Kept: counts Arc weak references, internal state with no wire path.
#[test]
fn callback_work_cannot_pin_a_sessions_replay_reservation() -> Result<()> {
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    let before = Arc::weak_count(&session);
    let mut link = Bindings::default();
    assert_eq!(link.bind(&session, 2)?, 2);
    // After the registry checks strong_count during client replacement,
    // no callback thread may upgrade a weak reference to the Session.
    assert_eq!(Arc::weak_count(&session), before);
    Ok(())
}

impl Sessions {
    /// When the periodic scan is next due.
    pub(crate) fn next_expiry_for_test(&self) -> Result<Option<Instant>> {
        Ok(lock(&self.table)?.next_expiry)
    }

    pub(crate) fn swap_renewal_for_test(&self, id: SessionId, at: Instant) -> Result<Instant> {
        let table = lock(&self.table)?;
        let session = table.sessions.get(&id).ok_or(BAD_SESSION)?;
        let client = table.clients.get(&session.client).ok_or(STALE_CLIENT)?;
        let mut last = lock(&client.last_renewal)?;
        Ok(std::mem::replace(&mut *last, at))
    }
}

// Kept: holds admitted requests and injects the clock, which no COMPOUND can arrange.
#[test]
fn expiry_retires_the_whole_client_only_after_the_last_reply() -> Result<()> {
    use std::time::{Duration, Instant};
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let (id, ..) = exchange(&s, 1, 0)?;
    let a = create(&s, &vol, id, 1, 123)?;
    let b = create(&s, &vol, id, 2, 123)?;
    let (_, mut pending) = s.admit(a, &vol)?;
    let (_, mut replay) = s.admit(b, &vol)?;
    pending.accept();
    replay.accept();
    let lease = Duration::from_secs(90);
    let start = Instant::now();
    s.expire(&vol, start + lease)?;
    assert!(s.find(b).is_ok());
    replay.finish(start + lease);
    s.expire(&vol, start + lease * 2)?;
    assert!(s.find(a).is_ok());
    pending.finish(start + lease * 2);
    s.expire(&vol, start + lease * 3 - Duration::from_nanos(1))?;
    assert!(s.find(b).is_ok());
    s.expire(&vol, start + lease * 3)?;
    assert_eq!(s.find(a).err(), Some(BAD_SESSION));
    assert_eq!(s.find(b).err(), Some(BAD_SESSION));
    assert_eq!(create(&s, &vol, id, 3, 123), Err(STALE_CLIENT));
    Ok(())
}

// Kept: holds admitted requests and injects the clock, which no COMPOUND can arrange.
#[test]
fn failed_sequence_and_unconfirmed_clients_do_not_pin_capacity() -> Result<()> {
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let (id, ..) = exchange(&s, 1, 0)?;
    let a = create(&s, &vol, id, 1, 123)?;
    let (pending, ..) = exchange(&s, 2, 0)?;
    let now = std::time::Instant::now();
    let (_, rejected) = s.admit(a, &vol)?;
    rejected.finish(now + std::time::Duration::from_secs(89));
    s.expire(&vol, now + std::time::Duration::from_secs(90))?;
    assert_eq!(s.find(a).err(), Some(BAD_SESSION));
    assert_eq!(create(&s, &vol, pending, 1, 123), Err(STALE_CLIENT));
    Ok(())
}

// Kept: ignored release-mode timing experiment, not a behaviour test.
#[test]
#[ignore = "release-mode timing experiment"]
fn overdue_pin_sweep_cost() -> Result<()> {
    use std::time::{Duration, Instant};
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let (id, ..) = exchange(&s, 1, 0)?;
    let a = create(&s, &vol, id, 1, 123)?;
    let (_, _waiting_for_reply) = s.admit(a, &vol)?;
    let due = Instant::now() + Duration::from_secs(90);
    let mut registry = lock(&s.table)?;
    for n in 0..1023u32 {
        registry.exchange(&n.to_be_bytes(), 1, false, &test_principal(), None)?;
    }
    registry.expire(&vol, due)?;
    assert_eq!(registry.clients.len(), 1024);
    for _ in 0..5 {
        let start = Instant::now();
        for _ in 0..10000 {
            registry.expire(&vol, std::hint::black_box(due))?;
        }
        eprintln!("ns per expiry check {}", start.elapsed().as_nanos() / 10000);
    }
    Ok(())
}

// Kept: fails the socket write from inside it and inspects the lease pin, internal state with no wire path.
//
// The last pass is RFC 8881 §18.50.3: "If there are sessions (both idle and
// non-idle), opens, locks, delegations, layouts, and/or wants (Section 18.49)
// associated with the unexpired lease of the client ID, the server MUST return
// NFS4ERR_CLIENTID_BUSY." A reply still being written is none of these: once
// its session is destroyed, so can the client ID be.
#[test]
fn failed_writes_and_cached_replies_renew_through_the_socket_write() -> Result<()> {
    use std::time::{Duration, Instant};

    struct Broken<'a> {
        export: &'a crate::server::Export,
        id: SessionId,
        attempted: bool,
        /// The client to destroy, with its session, under the write.
        leaving: Option<ClientId>,
    }
    impl Broken<'_> {
        fn leave(&self, client: ClientId) -> Result<()> {
            let s = &self.export.sessions;
            let mut bindings = Bindings::default();
            // The binding is weak: the reference found here is gone again.
            bindings.attach(&s.find(self.id)?);
            let who = crate::session::test_principal();
            s.destroy_session(
                self.id,
                None,
                true,
                Budget::UNLIMITED,
                &bindings,
                Some(&who),
            )?;
            s.destroy_client_for(client, &self.export.volume, Budget::UNLIMITED, &who)
        }
    }
    impl io::Write for Broken<'_> {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            self.attempted = true;
            let s = &self.export.sessions;
            // Even a reply blocked for more than one lease cannot expire.
            assert!(
                s.expire(
                    &self.export.volume,
                    Instant::now() + Duration::from_secs(180)
                )
                .is_ok()
            );
            assert!(s.find(self.id).is_ok());
            if let Some(client) = self.leaving {
                assert_eq!(self.leave(client), Ok(()));
            }
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let export = crate::server::Export {
        sessions: Sessions::new()?,
        volume: Volume::new(std::path::Path::new("."))?,
    };
    let s = &export.sessions;
    let (client, ..) = exchange(s, 1, 0)?;
    let id = create(s, &export.volume, client, 1, 123)?;
    // AUTH_SYS, empty machine and group list. LOOKUPP has no filehandle,
    // so successful SEQUENCE is followed by an operation error.
    let mut req = Output::default();
    req.words(&[
        0, 1, 0, 2, 100003, 4, 1, 1, 20, 0, 0, 1000, 1000, 0, 0, 0, 0, 1, 2, 53,
    ]);
    req.0.extend_from_slice(&id);
    req.words(&[1, 0, 7, 1, 16]);
    req.patch(
        0,
        // discard: TryFromIntError carries no information; the size is the caller's
        0x8000_0000 | u32::try_from(req.0.len() - 4).map_err(|_| BAD_XDR)?,
    )?;
    for leaving in [None, None, Some(client)] {
        let mut broken = Broken {
            export: &export,
            id,
            attempted: false,
            leaving,
        };
        let before = Instant::now();
        let result = crate::rpc::connection(
            req.0.as_slice(),
            &mut broken,
            &export,
            &AtomicBool::new(false),
        );
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::BrokenPipe)
        );
        assert!(broken.attempted);
        if leaving.is_some() {
            assert_eq!(s.census()?, (0, 0));
            continue;
        }
        let table = lock(&s.table)?;
        let state = table.clients.get(&client).ok_or(STALE_CLIENT)?;
        assert!(!state.pinned());
        assert!(*lock(&state.last_renewal)? >= before);
    }
    Ok(())
}

// A single export may commit at most 64 MiB. Confirm the negotiated
// channel, including the backchannel's independently offered slot count.
fn offered_session(
    s: &Sessions,
    volume: &Volume,
    client: ClientId,
    seq: u32,
    bindings: &mut Bindings,
) -> Result<(SessionId, u32, u32)> {
    let mut args = Output::default();
    args.quad(client.0);
    args.words(&[seq, 0]);
    for slots in [16, 47] {
        args.words(&[0, 69632, 69632, 2128, 35, slots, 0]);
    }
    args.words(&[123, 1, 0]);
    let mut response = Output::default();
    s.create(
        &mut Input(&args.0),
        &mut response,
        volume,
        Budget::UNLIMITED,
        bindings,
    )?;
    let mut r = Input(&response.0);
    let id = r.fixed()?;
    r.take(8 + 16)?;
    assert_eq!(r.word()?, 16);
    let fore = r.word()?;
    r.take(4 + 16)?;
    assert_eq!(r.word()?, 35);
    let back = r.word()?;
    r.take(4)?;
    r.end()?;
    Ok((id, fore, back))
}

// Kept: sizes the 64 MiB replay pool from size_of::<Mutex<Slot>>, an internal constant.
#[test]
fn replay_space_is_reserved_only_once_and_cached_failure_survives_reuse() -> Result<()> {
    let s = Sessions::new()?;
    let volume = Volume::new(std::path::Path::new("."))?;
    let (client, ..) = exchange(&s, 1, 0)?;
    let mut link = Bindings::default();
    let mut granted = 0;
    let mut ids = Vec::new();
    let per_slot = 69632 + 2128 + size_of::<Mutex<Slot>>();
    let capacity = (64 << 20) / per_slot;
    let mut seq = 1;
    while granted < capacity {
        let result = offered_session(&s, &volume, client, seq, &mut link)?;
        assert_eq!(result.1 as usize, 16.min(capacity - granted));
        assert_eq!(
            offered_session(&s, &volume, client, seq, &mut link)?,
            result
        );
        ids.push(result.0);
        granted += result.1 as usize;
        seq += 1;
    }
    assert_eq!(
        offered_session(&s, &volume, client, seq, &mut link),
        Err(NO_SPACE)
    );
    let id = ids.first().ok_or(BAD_SESSION)?;
    s.destroy_session(
        Input(id).fixed()?,
        None,
        true,
        Budget::UNLIMITED,
        &link,
        link.principal.as_deref(),
    )?;
    assert_eq!(
        offered_session(&s, &volume, client, seq, &mut link),
        Err(NO_SPACE)
    );
    assert_eq!(
        offered_session(&s, &volume, client, seq + 1, &mut link)?.1,
        16
    );
    Ok(())
}

// Kept: ignored release-mode timing experiment, not a behaviour test.
#[test]
#[ignore = "local release timing, not a network benchmark"]
fn replay_slot_request_cost() -> Result<()> {
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    let mut seq = Sequence {
        caller: Caller::default(),
        id,
        serial: 0,
        slot: 0,
        highest: 7,
        cache: true,
        next_error: 8,
        reclaim_needed: false,
        revoked: false,
    };
    let mut out = Output::default();
    for (n, cache) in [(96, true), (4096, true), (4096, false)] {
        let request = vec![19; n];
        seq.cache = cache;
        for _ in 0..5 {
            let start = Instant::now();
            for _ in 0..100000 {
                seq.serial += 1;
                out.0.clear();
                let Action::Execute(r) =
                    session.begin(&seq, std::hint::black_box(&request), 2, n + 80, 0, &mut out)?
                else {
                    return Err(MISORDERED);
                };
                r.finish(0, 2, std::hint::black_box(&[7; 64]))?;
            }
            eprintln!(
                "request={n} cache={cache} ns/cycle={}",
                start.elapsed().as_nanos() / 100000
            );
        }
    }
    Ok(())
}

// Kept: needs a request held in flight on the old session and the exact internal replay budget.
#[test]
fn replacement_waits_for_a_live_session_then_reuses_the_exact_budget() -> Result<()> {
    let s = Sessions::with_space(69632 + 2128 + size_of::<Mutex<Slot>>())?;
    let volume = Volume::new(std::path::Path::new("."))?;
    let mut link = Bindings::default();
    let (first, ..) = exchange(&s, 1, 0)?;
    let (id, 1, _) = offered_session(&s, &volume, first, 1, &mut link)? else {
        return Err(NO_SPACE);
    };
    let active = s.find(id)?;
    let (next, ..) = exchange(&s, 2, 0)?;
    assert_eq!(offered_session(&s, &volume, next, 1, &mut link), Err(DELAY));
    assert!(Arc::ptr_eq(&s.find(id)?, &active));
    drop(active);
    // DELAY did not consume csa_sequenceid 1 (RFC 8881 §15.1.1.3).
    assert_eq!(offered_session(&s, &volume, next, 1, &mut link)?.1, 1);
    assert_eq!(s.find(id).err(), Some(BAD_SESSION));
    Ok(())
}

// Kept: needs a request held in flight on the old session and the exact internal replay budget.
#[test]
fn failed_larger_replacement_keeps_incumbent_and_expiry_waits_for_drop() -> Result<()> {
    let s = Sessions::with_space(8192 + 256 + size_of::<Mutex<Slot>>())?;
    let volume = Volume::new(std::path::Path::new("."))?;
    let (first, ..) = exchange(&s, 1, 0)?;
    let id = create_with_cache(&s, &volume, first, 1, 123, 256)?;
    let (next, ..) = exchange(&s, 2, 0)?;
    assert_eq!(
        offered_session(&s, &volume, next, 1, &mut Bindings::default()),
        Err(NO_SPACE)
    );
    let active = s.find(id)?;
    assert_eq!(active.client, first);
    s.expire(&volume, Instant::now() + std::time::Duration::from_secs(91))?;
    assert_eq!(s.find(id).err(), Some(BAD_SESSION));
    let (last, ..) = exchange(&s, 3, 0)?;
    assert_eq!(
        create_with_cache(&s, &volume, last, 1, 123, 256),
        Err(NO_SPACE)
    );
    drop(active);
    create_with_cache(&s, &volume, last, 2, 123, 256)?;
    Ok(())
}

// Kept: asserts buffer reuse inside one slot, internal state with no wire path.
#[test]
fn replay_buffer_survives_failed_growth_and_reuses_storage() -> Result<()> {
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    let mut seq = Sequence {
        caller: Caller::default(),
        id,
        serial: 1,
        slot: 0,
        highest: 7,
        cache: true,
        next_error: 8,
        reclaim_needed: false,
        revoked: false,
    };
    let mut address = None;
    for cache in [true, false, true] {
        seq.cache = cache;
        let request = seq.serial.to_be_bytes();
        let mut out = Output::default();
        let Action::Execute(r) = session.begin(&seq, &request, 2, 80, 0, &mut out)? else {
            return Err(MISORDERED);
        };
        let ptr = r.buffer_for_test().as_ptr();
        assert_eq!(*address.get_or_insert(ptr), ptr);
        r.finish(2, 2, b"previous error")?;
        let slot = session.slots.first().ok_or(BAD_SESSION)?;
        let before = crate::report::reported();
        assert_eq!(lock(slot)?.prepare(usize::MAX), Err(DELAY));
        assert_eq!(crate::report::reported(), before + 1, "refusal reported");
        let mut out = Output::default();
        let replay = session.begin(&seq, &request, 2, 80, 0, &mut out)?;
        if cache {
            assert!(matches!(
                replay,
                Action::Cached {
                    status: 2,
                    count: 2
                }
            ));
            assert!(out.0.ends_with(b"previous error"));
        } else {
            assert!(matches!(replay, Action::Uncached));
        }
        drop(replay);
        seq.serial += 1;
    }
    Ok(())
}

// Kept: sizes the replay pool from internal constants, no wire view.
#[test]
fn crowded_export_can_reconnect_without_exceeding_replay_space() -> Result<()> {
    let s = Sessions::new()?;
    let volume = Volume::new(std::path::Path::new("."))?;
    let mut clients = Vec::new();
    let mut links = Bindings::default();
    for owner in 0_u32..1001 {
        let client =
            lock(&s.table)?.exchange(&owner.to_be_bytes(), 1, false, &test_principal(), None)?;
        create_on(&s, &volume, client, 1, 1, 2128, &mut links)?;
        clients.push(client);
    }
    for client in clients.iter().take(501) {
        let id = create_on(&s, &volume, *client, 2, 1, 2128, &mut links)?;
        assert_eq!(id, create_on(&s, &volume, *client, 2, 1, 2128, &mut links)?);
    }
    let table = lock(&s.table)?;
    assert_eq!(table.sessions.len(), 1502);
    assert_eq!(table.clients.len(), 1001);
    let mut bytes = 0;
    for session in table.sessions.values() {
        assert!((1..=8).contains(&session.slots.len()));
        let charged = session.slots.len() * (8192 + 2128 + size_of::<Mutex<Slot>>());
        assert_eq!(session.charge.bytes(), charged);
        bytes += charged;
    }
    assert!(bytes <= 64 << 20);
    Ok(())
}

// Kept: asserts registry positions and the internal object limit, no wire view.
#[test]
fn small_offers_cannot_exceed_object_limit_and_replacement_reuses_positions() -> Result<()> {
    let s = Sessions::with_space(2 << 20)?;
    let volume = Volume::new(std::path::Path::new("."))?;
    let mut link = Bindings::default();
    let (first, ..) = exchange(&s, 1, 0)?;
    let small = |client: ClientId, seq, link: &mut Bindings| -> Result<SessionId> {
        let mut arg = Output::default();
        arg.quad(client.0);
        arg.words(&[seq, 0]);
        for _ in 0..2 {
            arg.words(&[0, 512, 512, 256, 4, 1, 0]);
        }
        arg.words(&[1, 1, 0]);
        let mut reply = Output::default();
        s.create(
            &mut Input(&arg.0),
            &mut reply,
            &volume,
            Budget::UNLIMITED,
            link,
        )?;
        Input(&reply.0).fixed()
    };
    let first_id = small(first, 1, &mut link)?;
    for seq in 2..=256 {
        small(first, seq, &mut link)?;
    }
    assert_eq!(small(first, 257, &mut link), Err(NO_SPACE));
    assert_eq!(small(first, 257, &mut link), Err(NO_SPACE));
    let (replacement, ..) = exchange(&s, 2, 0)?;
    let active = s.find(first_id)?;
    assert_eq!(small(replacement, 1, &mut link), Err(DELAY));
    drop(active);
    let new = small(replacement, 1, &mut link)?;
    assert_eq!(s.find(first_id).err(), Some(BAD_SESSION));
    assert_eq!(s.find(new)?.client, replacement);
    assert_eq!(lock(&s.table)?.sessions.len(), 1);
    Ok(())
}

// Kept: injects the clock and a storage failure in the recovery book's directory, internal state with no wire path.
#[test]
fn failed_withdrawal_keeps_expired_sessions_out_of_admission() -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "glidenfs-expire-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&path)?;
    let result = (|| {
        let s = Sessions::new()?;
        let mut volume = Volume::new(std::path::Path::new("."))?;
        volume.test_grace(&path)?;
        let (client, ..) = exchange(&s, 1, 0)?;
        let id = create(&s, &volume, client, 1, 123)?;
        volume.complete(client)?;
        std::fs::create_dir(path.join(".glidenfs-clients.tmp"))?;
        let now = Instant::now();
        {
            let mut table = lock(&s.table)?;
            *lock(&table.clients.get(&client).ok_or(STALE_CLIENT)?.last_renewal)? =
                now - std::time::Duration::from_secs(91);
            table.next_expiry = Some(now);
        }
        assert_eq!(s.expire(&volume, now), Err(IO));
        assert!(s.admit(id, &volume).is_err());
        assert!(s.expire(&volume, Instant::now()).is_err());
        Ok(())
    })();
    std::fs::remove_dir_all(path)?;
    result
}

// ---- Independent RFC 8881 tests for the remaining sessions gap rows ----
// Expectations come from the RFC text quoted per test, not from the code.

pub(super) struct Seq {
    pub(super) id: SessionId,
    pub(super) serial: u32,
    pub(super) slot: u32,
    pub(super) highest: u32,
    pub(super) cache: bool,
}

pub(super) struct Answer {
    pub(super) status: u32,
    // sr_sequenceid, sr_slotid, sr_highest_slotid, sr_target_highest_slotid, flags.
    pub(super) sequence: Option<[u32; 5]>,
}

// COMPOUND with SEQUENCE first, then `count` more operations given as XDR words.
pub(super) fn run(
    export: &crate::server::Export,
    seq: &Seq,
    count: u32,
    ops: &[u8],
    bindings: &mut Bindings,
) -> Result<Answer> {
    let mut call = Output::default();
    call.words(&[0, 1, 1 + count, 53]);
    call.0.extend_from_slice(&seq.id);
    call.words(&[seq.serial, seq.slot, seq.highest, u32::from(seq.cache)]);
    call.0.extend_from_slice(ops);
    let mut reply = Output(vec![0; 28]);
    crate::nfs::compound(
        &mut Input(&call.0),
        &mut reply,
        export,
        &mut crate::nfs::Call::new(call.0.len() + 64, bindings),
    )?;
    let mut x = Input(&reply.0);
    x.take(28)?;
    let status = x.word()?;
    x.opaque(0)?;
    let count = x.word()?;
    let mut sequence = None;
    if count > 0 && x.word()? == 53 && x.word()? == 0 {
        x.fixed::<16>()?;
        sequence = Some([x.word()?, x.word()?, x.word()?, x.word()?, x.word()?]);
    }
    Ok(Answer { status, sequence })
}

fn flags_at(export: &crate::server::Export, id: SessionId, serial: u32) -> Result<u32> {
    let seq = Seq {
        id,
        serial,
        slot: 0,
        highest: 0,
        cache: false,
    };
    let answer = run(export, &seq, 0, &[], &mut Bindings::default())?;
    assert_eq!(answer.status, 0);
    Ok(answer.sequence.ok_or(BAD_XDR)?[4])
}

// SQ16, SL26, CB27. RFC 8881 2.10.6.2: with no connection bound to the
// session's backchannel "the server MUST indicate that the session has no
// backchannel by setting the SEQ4_STATUS_CB_PATH_DOWN_SESSION flag bit in the
// response to the next SEQUENCE" (18.46.3: it "remains set on all SEQUENCE
// responses of the session until a connection is associated with the
// session's a backchannel"). The client-wide CB_PATH_DOWN (0x1) is set too,
// since the client then has no operational path at all.
// Kept: needs a request held in flight or a callback reply, which no COMPOUND from a client can arrange.
#[test]
fn losing_the_only_back_connection_sets_cb_path_down_session_until_one_is_bound() -> Result<()> {
    const CB_PATH_DOWN_SESSION: u32 = 0x200;
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    assert_eq!(
        flags_at(&export, id, 1)? & CB_PATH_DOWN_SESSION,
        0,
        "never bound"
    );
    let mut first = Bindings::default();
    first.bind(&session, 2)?;
    first
        .back
        .flush(&mut Output::default(), &mut io::sink())
        // discard: test fixture
        .map_err(|_| BAD_XDR)?;
    drop(first);
    for serial in 2..5 {
        let flags = flags_at(&export, id, serial)?;
        assert_eq!(
            flags & CB_PATH_DOWN_SESSION,
            CB_PATH_DOWN_SESSION,
            "SEQUENCE {serial}"
        );
        assert_eq!(
            flags & CB_PATH_DOWN,
            CB_PATH_DOWN,
            "client-wide, SEQUENCE {serial}"
        );
    }
    let mut second = Bindings::default();
    second.bind(&session, 2)?;
    assert_eq!(
        flags_at(&export, id, 5)? & CB_PATH_DOWN_SESSION,
        0,
        "rebound"
    );
    Ok(())
}

// CB16. RFC 8881 20.9.3: "when the server receives the CB_SEQUENCE reply,
// renew the lease of state related to the client ID."
// Kept: needs a request held in flight or a callback reply, which no COMPOUND from a client can arrange.
#[test]
fn a_callback_reply_renews_the_clients_lease() -> Result<()> {
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    let last = |client| -> Result<Instant> {
        let table = lock(&export.sessions.table)?;
        let record = table.clients.get(&client).ok_or(STALE_CLIENT)?;
        Ok(*lock(&record.last_renewal)?)
    };
    let aged = Instant::now() - std::time::Duration::from_secs(30);
    {
        let table = lock(&export.sessions.table)?;
        let record = table.clients.get(&session.client).ok_or(STALE_CLIENT)?;
        *lock(&record.last_renewal)? = aged;
    }
    export
        .sessions
        .renew_callback(&session.callback, &export.volume)?;
    assert!(last(session.client)? > aged);
    Ok(())
}
