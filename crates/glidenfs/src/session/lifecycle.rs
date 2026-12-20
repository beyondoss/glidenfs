//! RFC 8881 §§18.35–37. Use the actual operation XDR and state tables.
use super::*;
use crate::status::{
    BAD_SESSION, BADSLOT, CLIENTID_BUSY, COMPLETE_ALREADY, DELAY, FALSE_RETRY, INVAL, IO,
    MISORDERED, NO_SPACE, NOENT, NOT_ONLY_OP, NOT_SAME, NOTSUPP, REP_TOO_BIG_TO_CACHE,
    STALE_CLIENT, TOOSMALL,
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

#[test]
fn exchange_rejects_invalid_offers_before_replacing_the_pending_client() -> Result<()> {
    let s = Sessions::new()?;
    let (pending, first, _) = exchange(&s, 1, 0)?;
    for (tail, error) in [
        (&[0, 0, 99][..], BAD_XDR), // complete SP4_NONE followed by trailing data
        (&[3, 0], BAD_XDR),         // unknown union arm
        (&[1, 2, 1], BAD_XDR),      // short enforcement bitmap
        (&[2, 0, 0, 1, 12, 0], BAD_XDR), // short OID
        (&[1, 0, 0, 0], INVAL),     // machine credential over AUTH_SYS
        (&[2, 0, 0, 0, 0, 0, 0, 0], INVAL),
        (&[0, 1, 0, 0, 0, 0, 1_000_000_000], INVAL),
        (&[0, 1, 0, 1, 0xff00_0000, 0, 0, 0], INVAL),
    ] {
        let mut arg = Output::default();
        arg.quad(2);
        arg.opaque(b"client")?;
        arg.word(0);
        arg.words(tail);
        let mut reply = Output::default();
        assert_eq!(
            s.exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED),
            Err(error),
            "{tail:?}"
        );
        assert!(reply.0.is_empty());
        let table = lock(&s.table)?;
        assert_eq!(table.clients.len(), 1);
        assert!(table.clients.contains_key(&pending));
    }
    let volume = Volume::new(std::path::Path::new("."))?;
    create(&s, &volume, pending, first, 1)?;
    Ok(())
}

#[test]
fn update_requires_confirmation_and_retry_supersedes_pending_id() -> Result<()> {
    let s = Sessions::new()?;
    assert_eq!(exchange(&s, 1, 0x4000_0000), Err(NOENT));
    let (pending, n, flags) = exchange(&s, 1, 0)?;
    assert_eq!((n, flags), (1, 0x1_0000));
    assert_eq!(exchange(&s, 1, 0x4000_0000), Err(NOENT));
    assert!(lock(&s.table)?.clients.contains_key(&pending));
    let (new, ..) = exchange(&s, 1, 0)?;
    assert_ne!(new, pending);
    assert!(!lock(&s.table)?.clients.contains_key(&pending));
    Ok(())
}

#[test]
fn solo_sequence_exceeding_cache_does_not_advance_slot() -> Result<()> {
    let chan = Channel {
        request: 8192,
        response: 8192,
        cached: 10,
        ops: 16,
        slots: 1,
    };
    let s = Session {
        client: ClientId(1),
        callback: Arc::default(),
        fore: chan,
        slots: vec![Mutex::new(Slot::New)].into(),
        charge: space::Space::new(8192).charge(8192)?,
    };
    let mut seq = Sequence {
        id: [1; 16],
        serial: 1,
        slot: 0,
        highest: 0,
        cache: true,
        next_error: 0,
        reclaim_needed: false,
        revoked: false,
    };
    assert_eq!(
        s.begin(&seq, b"x", 1, 80, 0, &mut Output::default()).err(),
        Some(REP_TOO_BIG_TO_CACHE)
    );
    seq.cache = false;
    assert!(matches!(
        s.begin(&seq, b"y", 1, 80, 0, &mut Output::default())?,
        Action::Execute(_)
    ));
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

#[test]
fn undersized_callback_offer_is_replayed_until_the_next_create_sequence() -> Result<()> {
    let s = Sessions::new()?;
    let volume = Volume::new(std::path::Path::new("."))?;
    let (client, ..) = exchange(&s, 1, 0)?;
    let original = create(&s, &volume, client, 1, 1)?;
    // Channel offers are (max request, max response, max operations).
    let offer_both = |seq, fore: [u32; 3], back: [u32; 3]| -> Result<SessionId> {
        let mut arg = Output::default();
        arg.quad(client.0);
        arg.words(&[seq, 0, 0, fore[0], fore[1], fore[1], fore[2], 8, 0]);
        arg.words(&[0, back[0], back[1], 0, back[2], 1, 0, 123, 0]);
        let mut reply = Output::default();
        s.create(
            &mut Input(&arg.0),
            &mut reply,
            &volume,
            Budget::UNLIMITED,
            &mut Bindings::default(),
        )?;
        Input(&reply.0).fixed()
    };
    let offer =
        |seq, request, response, ops| offer_both(seq, [8192, 8192, 128], [request, response, ops]);
    let fore_offer =
        |seq, request, response, ops| offer_both(seq, [request, response, ops], [96, 76, 1]);
    let too_small = Err(TOOSMALL);
    assert_eq!(offer(2, 10, 8192, 128), too_small);
    assert_eq!(offer(2, 8192, 8192, 128), too_small);
    assert_eq!(offer(3, 95, 76, 1), too_small);
    assert_eq!(offer(4, 96, 75, 1), too_small);
    assert_eq!(offer(5, 96, 76, 0), too_small);
    // §18.36.3 on the fore channel: a SEQUENCE-only reply is 24 (RPC) + 12
    // (COMPOUND) + 44 (SEQUENCE) = 80 bytes and its call is at least 88, so
    // smaller limits can never carry a request or response; 0 operations
    // cannot carry the SEQUENCE itself.
    assert_eq!(fore_offer(6, 10, 8192, 128), too_small);
    assert_eq!(fore_offer(7, 8192, 79, 128), too_small);
    assert_eq!(fore_offer(8, 8192, 8192, 0), too_small);
    assert_eq!(lock(&s.table)?.sessions.len(), 1);
    assert!(lock(&s.table)?.sessions.contains_key(&original));
    let second = offer(9, 96, 76, 1)?;
    assert_ne!(second, original);
    assert_eq!(offer(9, 10, 8192, 128)?, second);
    assert_eq!(lock(&s.table)?.sessions.len(), 2);
    Ok(())
}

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
            s.destroy_session(&mut Input(id), None, true, Budget::UNLIMITED, transport)?;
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

#[test]
fn replacement_commits_only_on_confirmation() -> Result<()> {
    let s = Sessions::new()?;
    let vol = crate::volume::Volume::new(std::path::Path::new("."))?;
    let (old, ..) = exchange(&s, 1, 0)?;
    let first = create(&s, &vol, old, 1, 123)?;
    assert_eq!(exchange(&s, 1, 0x4000_0000)?, (old, 2, 0x8001_0000));
    assert_eq!(exchange(&s, 2, 0x4000_0000), Err(NOT_SAME));
    let (new, ..) = exchange(&s, 2, 0)?;
    assert_eq!(create(&s, &vol, new, 2, 123), Err(MISORDERED));
    assert_eq!(s.find(first)?.client, old);
    let second = create(&s, &vol, new, 1, 123)?;
    assert_eq!(s.find(second)?.client, new);
    assert_eq!(s.find(first).err(), Some(BAD_SESSION));
    assert_eq!(create(&s, &vol, old, 2, 123), Err(STALE_CLIENT));
    Ok(())
}

#[test]
fn creation_replay_is_separate_from_session_slots_and_lifetime() -> Result<()> {
    let s = Sessions::new()?;
    let vol = crate::volume::Volume::new(std::path::Path::new("."))?;
    let (id, ..) = exchange(&s, 1, 0)?;
    let first = create(&s, &vol, id, 1, 123)?;
    let active = s.find(first)?;
    let mut bindings = Bindings::default();
    bindings.attach(&active);
    assert_eq!(
        s.destroy_session(
            &mut Input(&first),
            Some(&active),
            false,
            Budget::UNLIMITED,
            &bindings
        ),
        Err(NOT_ONLY_OP)
    );
    assert_eq!(
        s.destroy_session(&mut Input(&first), None, true, Budget::UNLIMITED, &bindings),
        Err(DELAY)
    );
    s.destroy_session(
        &mut Input(&first),
        Some(&active),
        true,
        Budget::UNLIMITED,
        &bindings,
    )?;
    assert_eq!(create(&s, &vol, id, 1, 321)?, first);
    assert_eq!(s.find(first).err(), Some(BAD_SESSION));
    let second = create(&s, &vol, id, 2, 123)?;
    assert_ne!(first, second);
    let next = s.find(second)?;
    // The completion belongs to the client, not to a session: it holds across
    // both sessions, and a second one is COMPLETE_ALREADY.
    assert_eq!(next.client, active.client);
    vol.complete(id)?;
    assert_eq!(vol.complete(id), Err(COMPLETE_ALREADY));
    Ok(())
}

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

fn exchange_owner(s: &Sessions, owner: &[u8]) -> Result<ClientId> {
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(owner)?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    s.exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
    Ok(ClientId(Input(&reply.0).quad()?))
}

#[test]
fn an_empty_owner_is_a_legal_client() -> Result<()> {
    // RFC 8881 §18.35.1: co_ownerid is opaque<NFS4_OPAQUE_LIMIT>, so a
    // zero-length string satisfies the XDR.
    let s = Sessions::new()?;
    let id = exchange_owner(&s, b"")?;
    assert!(lock(&s.table)?.clients.contains_key(&id));
    Ok(())
}

#[test]
fn a_flood_of_unconfirmed_records_never_blocks_a_new_owner() -> Result<()> {
    // RFC 8881 §18.35.4 item 5: an unconfirmed record that is not confirmed
    // within a lease SHOULD be removed. A full pending table drops its oldest
    // record rather than refusing every later owner.
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let (confirmed, ..) = exchange(&s, 1, 0)?;
    create(&s, &vol, confirmed, 1, 123)?;
    let first = exchange_owner(&s, &0u32.to_be_bytes())?;
    {
        let table = lock(&s.table)?;
        let c = table.clients.get(&first).ok_or(STALE_CLIENT)?;
        let aged = Instant::now().checked_sub(std::time::Duration::from_secs(5));
        *lock(&c.last_renewal)? = aged.ok_or(STALE_CLIENT)?;
    }
    for n in 1..1024u32 {
        exchange_owner(&s, &n.to_be_bytes())?;
    }
    // Confirmed records do not count against the pending cap.
    let last = exchange_owner(&s, b"late")?;
    let table = lock(&s.table)?;
    assert!(table.clients.contains_key(&confirmed));
    assert!(table.clients.contains_key(&last));
    assert!(!table.clients.contains_key(&first));
    assert_eq!(
        table.clients.values().filter(|c| !c.confirmed).count(),
        1024
    );
    Ok(())
}

fn solo_session() -> Result<Session> {
    let chan = Channel {
        request: 8192,
        response: 8192,
        cached: 4096,
        ops: 16,
        slots: 1,
    };
    Ok(Session {
        client: ClientId(1),
        callback: Arc::default(),
        fore: chan,
        slots: vec![Mutex::new(Slot::New)].into(),
        charge: space::Space::new(8192).charge(8192)?,
    })
}

fn serial(serial: u32, cache: bool) -> Sequence {
    Sequence {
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

#[test]
fn a_slot_above_the_highest_argument_is_not_an_enforced_limit_violation() -> Result<()> {
    // RFC 8881 §15.1.11.3 defines BAD_HIGH_SLOT by the highest_slot argument
    // against the replier's enforced highest_slotid. A slot beyond the table
    // is BADSLOT (§15.1.11.2) whatever highest_slot says.
    let chan = Channel {
        request: 8192,
        response: 8192,
        cached: 4096,
        ops: 16,
        slots: 4,
    };
    let s = Session {
        client: ClientId(1),
        callback: Arc::new(Backchannel::new(
            Callback::default(),
            Arc::default(),
            [1; 16],
            Channel::default(),
            3,
        )),
        fore: chan,
        slots: (0..4).map(|_| Mutex::new(Slot::New)).collect(),
        charge: space::Space::new(1 << 20).charge(1 << 20)?,
    };
    let at = |slot, highest| Sequence {
        slot,
        highest,
        ..serial(1, false)
    };
    let out = || Output::default();
    assert_eq!(
        s.begin(&at(9, 0), b"r", 1, 80, 0, &mut out()).err(),
        Some(BADSLOT)
    );
    assert!(matches!(
        s.begin(&at(1, 0), b"r", 1, 80, 0, &mut out())?,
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

#[test]
fn concurrent_slots_admit_one_execution_each_then_replay_their_own_error() -> Result<()> {
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    let requests: Vec<_> = (0..8)
        .map(|slot| Sequence {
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
                first.join().map_err(|_| MISORDERED)??,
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
    // A request that does not decode runs nothing (RFC 8881 §16.2.3).
    if status == 10036 {
        assert_eq!(result.word()?, 0);
        return result.end();
    }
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

#[test]
fn callback_control_requires_a_session() -> Result<()> {
    let (export, _) = callback_fixture()?;
    let mut call = Output::default();
    call.words(&[0, 1, 1, 40, 123, 1, 0]);
    let mut reply = Output::default();
    crate::nfs::compound(
        &mut Input(&call.0),
        &mut reply,
        &export,
        &mut crate::nfs::Call::new(call.0.len() + 64, &mut Bindings::default()),
    )?;
    let mut expected = Output::default();
    expected.words(&[10071, 0, 1, 40, 10071]);
    assert_eq!(reply.0, expected.0);
    Ok(())
}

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
            .map_err(|_| BAD_XDR)?;
    }
    let in_flight = Arc::clone(&session.callback);
    drop(session);
    a.back.reply(1, &[0; 16], &export)?;
    assert_eq!(in_flight.status(), 0);
    export
        .sessions
        .destroy_session(&mut Input(&id), None, true, Budget::UNLIMITED, &a)?;
    assert_eq!(in_flight.status(), CB_PATH_DOWN);
    b.back.reply(1, &[0; 16], &export)?;
    assert_eq!(in_flight.status(), CB_PATH_DOWN);
    Ok(())
}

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

#[test]
fn trailing_fields_cannot_consume_a_create_session_serial() -> Result<()> {
    let s = Sessions::new()?;
    let volume = Volume::new(std::path::Path::new("."))?;
    let (client, ..) = exchange(&s, 1, 0)?;
    let mut args = Output::default();
    args.quad(client.0);
    args.words(&[1, 2]);
    for _ in 0..2 {
        args.words(&[0, 8192, 8192, 1024, 2, 4, 0]);
    }
    args.words(&[123, 1, 0, 42]);
    assert_eq!(
        s.create(
            &mut Input(&args.0),
            &mut Output::default(),
            &volume,
            Budget::UNLIMITED,
            &mut Bindings::default()
        ),
        Err(BAD_XDR)
    );
    let table = lock(&s.table)?;
    assert!(table.sessions.is_empty());
    assert_eq!(table.clients.get(&client).ok_or(STALE_CLIENT)?.serial, 0);
    Ok(())
}

#[test]
fn callback_grant_is_part_of_the_creation_reply_cache() -> Result<()> {
    let s = Sessions::new()?;
    let volume = Volume::new(std::path::Path::new("."))?;
    let (client, ..) = exchange(&s, 1, 0)?;
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[1, 2]);
    for _ in 0..2 {
        arg.words(&[0, 8192, 8192, 2128, 16, 8, 0]);
    }
    arg.words(&[0x4000_0004, 1, 0]);
    let mut link = Bindings::default();
    let mut issue = || -> Result<_> {
        let mut out = Output::default();
        s.create(
            &mut Input(&arg.0),
            &mut out,
            &volume,
            Budget::UNLIMITED,
            &mut link,
        )?;
        Ok(out.0)
    };
    let reply = issue()?;
    assert_eq!(Input(reply.get(20..).ok_or(BAD_XDR)?).word()?, 2);
    assert_eq!(issue()?, reply);
    Ok(())
}

#[test]
fn creation_caches_missing_callback_context_error() -> Result<()> {
    let sessions = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let (client, ..) = exchange(&sessions, 1, 0)?;
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[1, 2]);
    for _ in 0..2 {
        arg.words(&[0, 8192, 8192, 8192, 128, 8, 0]);
    }
    arg.word(123);
    arg.words(MISSING_GSS);
    assert_eq!(
        sessions.create(
            &mut Input(&arg.0),
            &mut Output::default(),
            &vol,
            Budget::UNLIMITED,
            &mut Bindings::default()
        ),
        Err(NOENT)
    );
    assert_eq!(create(&sessions, &vol, client, 1, 123), Err(NOENT));
    assert!(lock(&sessions.table)?.sessions.is_empty());
    create(&sessions, &vol, client, 2, 123)?;
    Ok(())
}

impl Sessions {
    pub(crate) fn swap_renewal_for_test(&self, id: SessionId, at: Instant) -> Result<Instant> {
        let table = lock(&self.table)?;
        let session = table.sessions.get(&id).ok_or(BAD_SESSION)?;
        let client = table.clients.get(&session.client).ok_or(STALE_CLIENT)?;
        let mut last = lock(&client.last_renewal)?;
        Ok(std::mem::replace(&mut *last, at))
    }
}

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

#[test]
fn failed_writes_and_cached_replies_renew_through_the_socket_write() -> Result<()> {
    use std::time::{Duration, Instant};

    struct Broken<'a> {
        export: &'a crate::server::Export,
        id: SessionId,
        attempted: bool,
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
        0x8000_0000 | u32::try_from(req.0.len() - 4).map_err(|_| BAD_XDR)?,
    )?;
    for _ in 0..2 {
        let mut broken = Broken {
            export: &export,
            id,
            attempted: false,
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

#[test]
fn backchannel_counts_match_the_clients_offer() -> Result<()> {
    let s = Sessions::new()?;
    let volume = Volume::new(std::path::Path::new("."))?;
    let (client, ..) = exchange(&s, 1, 0)?;
    let (_, fore, back) = offered_session(&s, &volume, client, 1, &mut Bindings::default())?;
    assert_eq!((fore, back), (16, 47));
    Ok(())
}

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
    s.destroy_session(&mut Input(id), None, true, Budget::UNLIMITED, &link)?;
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

#[test]
#[ignore = "local release timing, not a network benchmark"]
fn replay_slot_request_cost() -> Result<()> {
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    let mut seq = Sequence {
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

#[test]
fn replay_buffer_survives_failed_growth_and_reuses_storage() -> Result<()> {
    let (export, id) = callback_fixture()?;
    let session = export.sessions.find(id)?;
    let mut seq = Sequence {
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
        let ptr = r.buffer.as_ptr();
        assert_eq!(*address.get_or_insert(ptr), ptr);
        r.finish(2, 2, b"previous error")?;
        let slot = session.slots.first().ok_or(BAD_SESSION)?;
        assert_eq!(lock(slot)?.prepare(usize::MAX), Err(DELAY));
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

#[test]
fn every_sequence_error_leaves_the_slot_id_and_cached_reply_unchanged() -> Result<()> {
    // RFC 8881 §2.10.6.1.2: a SEQUENCE error neither advances the slot's
    // sequence ID nor modifies its cache. §2.10.6.4 lets the reply that
    // reports REP_TOO_BIG itself exceed the grant.
    let s = solo_session()?;
    let first = serial(1, true);
    let Action::Execute(r) = s.begin(&first, b"one", 2, 80, 0, &mut Output::default())? else {
        return Err(MISORDERED);
    };
    r.finish(0, 2, b"cached tail")?;
    let next = serial(2, true);
    let roomy = Sequence {
        next_error: 8,
        ..serial(2, true)
    };
    let uncached = serial(2, false);
    // TOO_MANY_OPS, REQ_TOO_BIG, REP_TOO_BIG_TO_CACHE and REP_TOO_BIG at
    // SEQUENCE, and the same when no room is left for the next error.
    let errors = [
        (&next, 17, 80, 0, 10070),
        (&next, 2, 8193, 0, 10065),
        (&next, 1, 80, 9000, 10067),
        (&uncached, 1, 80, 9000, 10066),
        (&roomy, 2, 80, 8156, 10067),
    ];
    for (seq, count, len, trailer, status) in errors {
        let result = s.begin(seq, b"two", count, len, trailer, &mut Output::default());
        assert_eq!(result.err(), Some(Status(status)));
        let mut out = Output::default();
        let replay = s.begin(&first, b"one", 2, 80, 0, &mut out)?;
        assert!(matches!(
            replay,
            Action::Cached {
                status: 0,
                count: 2
            }
        ));
        assert!(out.0.ends_with(b"cached tail"));
    }
    assert!(matches!(
        s.begin(&next, b"two", 2, 80, 0, &mut Output::default())?,
        Action::Execute(_)
    ));
    Ok(())
}

#[test]
fn exchange_id_rejects_undefined_flag_bits_and_confirms_a_retry() -> Result<()> {
    // RFC 8881 §18.35.3: bits not defined for eia_flags MUST get INVAL.
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    for bit in [0x4, 0x8, 0x10, 0x200, 0x8_0000, 0x100_0000, 0x2000_0000] {
        assert_eq!(exchange(&s, 1, bit).err(), Some(INVAL), "{bit:#x}");
    }
    // §18.35.4 case 2: a retry with the same verifier after confirmation
    // returns the same client ID, CONFIRMED_R set, and no new record.
    let (id, seq, flags) = exchange(&s, 1, 0)?;
    assert_eq!(flags & 0x8000_0000, 0);
    let session = create(&s, &vol, id, seq, 123)?;
    let (again, _, flags) = exchange(&s, 1, 0)?;
    assert_eq!(again, id);
    assert_ne!(flags & 0x8000_0000, 0);
    assert_eq!(lock(&s.table)?.clients.len(), 1);
    assert_eq!(s.find(session)?.client, id);
    Ok(())
}

#[test]
fn create_session_grants_never_exceed_the_offer_or_use_rdma() -> Result<()> {
    // RFC 8881 §18.36.3: the server MAY decrease the sizes and MUST NOT
    // increase them; CONN_RDMA is never granted on this transport.
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let (client, ..) = exchange(&s, 1, 0)?;
    for (seq, offer) in [
        (1, [300, 300, 100, 3, 1]),
        (2, [8192, 8192, 8192, 128, 8]),
        (3, [u32::MAX, u32::MAX, u32::MAX, u32::MAX, 64]),
    ] {
        let mut arg = Output::default();
        arg.quad(client.0);
        arg.words(&[seq, 4 | 2]);
        for _ in 0..2 {
            arg.words(&[0]);
            arg.words(&offer);
            arg.word(0);
        }
        arg.words(&[123, 1, 0]);
        let mut reply = Output::default();
        s.create(
            &mut Input(&arg.0),
            &mut reply,
            &vol,
            Budget::UNLIMITED,
            &mut Bindings::default(),
        )?;
        let mut x = Input(&reply.0);
        x.fixed::<16>()?;
        assert_eq!(x.word()?, seq);
        assert_eq!(x.word()? & 4, 0);
        x.word()?;
        let granted = [x.word()?, x.word()?, x.word()?, x.word()?, x.word()?];
        for (got, asked) in granted.into_iter().zip(offer) {
            assert!(got <= asked, "{granted:?} exceeds {offer:?}");
        }
    }
    Ok(())
}

// RFC 8881 8.3: the lease_time attribute (§5.8.1.11) is the period the server
// enforces. A client renewed one second inside it is live; one second beyond it
// is expired.
#[test]
fn lease_time_attribute_is_the_period_the_server_enforces() -> Result<()> {
    let s = Sessions::new()?;
    let vol = crate::volume::Volume::new(std::path::Path::new("."))?;
    let (client, ..) = exchange(&s, 1, 0)?;
    create(&s, &vol, client, 1, 123)?;
    let mut files = vol.compound(client);
    let mut out = Output::default();
    files.operation(24, &mut Input(&[]), &mut out, Budget::UNLIMITED)?;
    let mut args = Output::default();
    args.words(&[1, 1 << 10]); // GETATTR lease_time (attribute 10)
    let mut out = Output::default();
    files.operation(9, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    let mut x = Input(&out.0);
    assert_eq!((x.word()?, x.word()?), (1, 1 << 10));
    let lease = Input(x.opaque(4)?).word()?;
    let period = std::time::Duration::from_secs(u64::from(lease));
    let now = Instant::now();
    let renew = |age: std::time::Duration| -> Result<()> {
        let mut table = lock(&s.table)?;
        *lock(&table.clients.get(&client).ok_or(STALE_CLIENT)?.last_renewal)? = now - age;
        table.next_expiry = Some(now);
        Ok(())
    };
    renew(period - std::time::Duration::from_secs(1))?;
    s.expire(&vol, now)?;
    assert_eq!(lock(&s.table)?.sessions.len(), 1);
    renew(period + std::time::Duration::from_secs(1))?;
    s.expire(&vol, now)?;
    assert!(lock(&s.table)?.sessions.is_empty());
    Ok(())
}

// ---- Independent RFC 8881 tests for the remaining sessions gap rows ----
// Expectations come from the RFC text quoted per test, not from the code.

pub(super) fn open_export() -> Result<crate::server::Export> {
    Ok(crate::server::Export {
        sessions: Sessions::new()?,
        volume: Volume::new(std::path::Path::new("."))?,
    })
}

fn flags_of(s: &Sessions, owner: &[u8], verifier: u64) -> Result<(ClientId, u32)> {
    let mut arg = Output::default();
    arg.quad(verifier);
    arg.opaque(owner)?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    s.exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
    let mut x = Input(&reply.0);
    let granted = ClientId(x.quad()?);
    x.word()?;
    Ok((granted, x.word()?))
}

// RFC 8881 §18.35.3: "A server MUST NOT provide the same client ID to two
// different incarnations of an eia_clientowner." §18.35.4 case 4: EXCHANGE_ID
// on an unconfirmed record deletes it and generates a new client ID, and
// case 5: a restart (new verifier) gets another ID beside the confirmed one.
#[test]
fn every_incarnation_of_an_owner_gets_a_different_client_id() -> Result<()> {
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let mut seen = std::collections::HashSet::new();
    for verifier in 1..=300 {
        let (first, ..) = exchange(&s, verifier, 0)?;
        assert!(
            seen.insert(first.0),
            "client ID reused at verifier {verifier}"
        );
        if verifier % 3 == 0 {
            // Retry before confirmation: case 4, a new ID, the old record gone.
            let (retry, ..) = exchange(&s, verifier, 0)?;
            assert!(seen.insert(retry.0), "retry reused a client ID");
            assert_eq!(create(&s, &vol, first, 1, 1), Err(STALE_CLIENT));
            create(&s, &vol, retry, 1, 1)?;
        }
    }
    Ok(())
}

// RFC 8881 §18.35.4: an unconfirmed record that is not confirmed within a
// lease period SHOULD be removed. The lease is 90 s here (§8.3 leaves it to
// the server).
#[test]
fn an_unconfirmed_client_is_removed_after_one_lease_period() -> Result<()> {
    use std::time::{Duration, Instant};
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let start = Instant::now();
    let (pending, ..) = exchange(&s, 1, 0)?;
    s.expire(&vol, start + Duration::from_secs(89))?;
    assert!(lock(&s.table)?.clients.contains_key(&pending));
    s.expire(&vol, Instant::now() + Duration::from_secs(91))?;
    assert!(!lock(&s.table)?.clients.contains_key(&pending));
    Ok(())
}

// RFC 8881 §2.4.3: after the lease expires with no state, EXCHANGE_ID for
// the same owner MUST be allowed and the new record confirmed by CREATE_SESSION.
#[test]
fn an_owner_whose_lease_expired_can_exchange_and_confirm_again() -> Result<()> {
    use std::time::{Duration, Instant};
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let (old, ..) = exchange(&s, 1, 0)?;
    let first = create(&s, &vol, old, 1, 123)?;
    s.expire(&vol, Instant::now() + Duration::from_secs(91))?;
    assert_eq!(s.find(first).err(), Some(BAD_SESSION));
    let (new, _, flags) = exchange(&s, 1, 0)?;
    assert_ne!(new, old);
    assert_eq!(flags & 0x8000_0000, 0, "a new record is unconfirmed");
    let second = create(&s, &vol, new, 1, 123)?;
    assert_eq!(s.find(second)?.client, new);
    Ok(())
}

// RFC 8881 §2.4.3 / §18.35.4 case 2: the same owner and verifier "MUST NOT
// delete state". The confirmed record and its session survive, and the
// reply reports it confirmed.
#[test]
fn exchange_with_the_same_verifier_keeps_the_confirmed_client_and_sessions() -> Result<()> {
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let (id, ..) = exchange(&s, 7, 0)?;
    let session = create(&s, &vol, id, 1, 123)?;
    let (again, flags) = flags_of(&s, b"client", 7)?;
    assert_eq!(again, id);
    assert_ne!(flags & 0x8000_0000, 0, "CONFIRMED_R");
    assert_eq!(s.find(session)?.client, id);
    // Even after another retransmission the session is still usable.
    flags_of(&s, b"client", 7)?;
    assert!(s.find(session).is_ok());
    Ok(())
}

// RFC 8881 §18.50.3: DESTROY_CLIENTID removes the record. A second destroy
// has nothing to remove and fails with STALE_CLIENTID without side effects.
#[test]
fn destroy_clientid_removes_once_and_is_stale_after() -> Result<()> {
    let export = open_export()?;
    let (id, ..) = exchange(&export.sessions, 1, 0)?;
    let session = create(&export.sessions, &export.volume, id, 1, 123)?;
    let (other, ..) = {
        let mut arg = Output::default();
        arg.quad(2);
        arg.opaque(b"other")?;
        arg.words(&[0, 0, 0]);
        let mut reply = Output::default();
        export
            .sessions
            .exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
        (ClientId(Input(&reply.0).quad()?), ())
    };
    let destroy = |client: ClientId| {
        let mut arg = Output::default();
        arg.quad(client.0);
        export
            .sessions
            .destroy_client(&mut Input(&arg.0), &export.volume, Budget::UNLIMITED)
    };
    assert_eq!(destroy(id), Err(CLIENTID_BUSY), "sessions exist");
    let mut link = Bindings::default();
    link.attach(&export.sessions.find(session)?);
    export
        .sessions
        .destroy_session(&mut Input(&session), None, true, Budget::UNLIMITED, &link)?;
    destroy(id)?;
    assert_eq!(destroy(id), Err(STALE_CLIENT));
    // Only the named client was touched.
    assert!(lock(&export.sessions.table)?.clients.contains_key(&other));
    Ok(())
}

// RFC 8881 §2.10.1: "A single session MUST NOT serve multiple clients."
#[test]
fn a_session_is_bound_to_the_one_client_that_created_it() -> Result<()> {
    let export = open_export()?;
    let (x, ..) = exchange(&export.sessions, 1, 0)?;
    let sx = create(&export.sessions, &export.volume, x, 1, 1)?;
    let (y, ..) = {
        let mut arg = Output::default();
        arg.quad(2);
        arg.opaque(b"other")?;
        arg.words(&[0, 0, 0]);
        let mut reply = Output::default();
        export
            .sessions
            .exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
        (ClientId(Input(&reply.0).quad()?), ())
    };
    let sy = create(&export.sessions, &export.volume, y, 1, 1)?;
    assert_ne!(sx, sy);
    assert_eq!(export.sessions.find(sx)?.client, x);
    assert_eq!(export.sessions.find(sy)?.client, y);
    // Rebinding connections to both sessions leaves each with its own client.
    let mut link = Bindings::default();
    for id in [sx, sy] {
        link.bind(&export.sessions.find(id)?, 3)?;
    }
    assert_eq!(export.sessions.find(sx)?.client, x);
    assert_eq!(export.sessions.find(sy)?.client, y);
    Ok(())
}

pub(super) struct Seq {
    pub(super) id: SessionId,
    pub(super) serial: u32,
    pub(super) slot: u32,
    pub(super) highest: u32,
    pub(super) cache: bool,
}

pub(super) struct Answer {
    pub(super) status: u32,
    pub(super) count: u32,
    // sr_sequenceid, sr_slotid, sr_highest_slotid, sr_target_highest_slotid, flags.
    pub(super) sequence: Option<[u32; 5]>,
    raw: Vec<u8>,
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
    Ok(Answer {
        status,
        count,
        sequence,
        raw: reply.0,
    })
}

pub(super) fn create_slots(
    export: &crate::server::Export,
    slots: u32,
) -> Result<(ClientId, SessionId)> {
    let (client, ..) = exchange(&export.sessions, 1, 0)?;
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[1, 0]);
    for _ in 0..2 {
        arg.words(&[0, 8192, 8192, 8192, 128, slots, 0]);
    }
    arg.words(&[0, 0]);
    let mut reply = Output::default();
    export.sessions.create(
        &mut Input(&arg.0),
        &mut reply,
        &export.volume,
        Budget::UNLIMITED,
        &mut Bindings::default(),
    )?;
    let id: SessionId = Input(&reply.0).fixed()?;
    Ok((client, id))
}

// RFC 8881 §2.10.6.1: sr_highest_slotid "SHOULD be no less than the
// highest_slotid the requester indicated" (and cannot exceed the table).
#[test]
fn sr_highest_slotid_is_at_least_the_requested_and_within_the_table() -> Result<()> {
    let export = open_export()?;
    let (_, id) = create_slots(&export, 8)?;
    let mut bindings = Bindings::default();
    for highest in 0..8 {
        let seq = Seq {
            id,
            serial: 1,
            slot: highest,
            highest,
            cache: false,
        };
        let a = run(&export, &seq, 0, &[], &mut bindings)?;
        assert_eq!(a.status, 0);
        let [serial, slot, sr_highest, target, _] = a.sequence.ok_or(INVAL)?;
        assert_eq!((serial, slot), (1, highest));
        assert!(sr_highest >= highest, "highest {highest} -> {sr_highest}");
        assert!(sr_highest <= 7);
        assert!(target <= 7);
    }
    Ok(())
}

// RFC 8881 §2.10.6.1.1: a successful SEQUENCE reply is always cached, so a
// retry of a SEQUENCE-only request returns it; §2.10.6.1.3: a retry of a
// longer request whose reply was not cached returns SEQUENCE's result and
// NFS4ERR_RETRY_UNCACHED_REP for the next operation.
#[test]
fn the_sequence_result_is_replayed_even_when_the_rest_was_not_cached() -> Result<()> {
    let export = open_export()?;
    let (_, id) = create_slots(&export, 2)?;
    let mut bindings = Bindings::default();
    let only = Seq {
        id,
        serial: 1,
        slot: 0,
        highest: 1,
        cache: false,
    };
    let first = run(&export, &only, 0, &[], &mut bindings)?;
    let retry = run(&export, &only, 0, &[], &mut bindings)?;
    assert_eq!((first.status, retry.status), (0, 0));
    assert_eq!(
        first.sequence.map(|s| (s[0], s[1])),
        retry.sequence.map(|s| (s[0], s[1]))
    );
    let longer = Seq { slot: 1, ..only };
    let first = run(&export, &longer, 1, &24u32.to_be_bytes(), &mut bindings)?;
    assert_eq!(first.status, 0);
    let retry = run(&export, &longer, 1, &24u32.to_be_bytes(), &mut bindings)?;
    assert_eq!(retry.status, 10068);
    assert_eq!(retry.count, 2);
    assert!(retry.sequence.is_some(), "SEQUENCE succeeded in the retry");
    Ok(())
}

// RFC 8881 §18.46.3 gives both OP_NOT_IN_SESSION and SEQUENCE_POS for
// PUTROOTFH, SEQUENCE and states no precedence. Either is conformant. The
// request must leave the slot unused.
#[test]
fn sequence_not_first_fails_with_a_session_error_and_leaves_the_slot_unused() -> Result<()> {
    let export = open_export()?;
    let (_, id) = create_slots(&export, 1)?;
    let mut call = Output::default();
    call.words(&[0, 1, 2, 24, 53]);
    call.0.extend_from_slice(&id);
    call.words(&[1, 0, 0, 0]);
    let mut reply = Output(vec![0; 28]);
    crate::nfs::compound(
        &mut Input(&call.0),
        &mut reply,
        &export,
        &mut crate::nfs::Call::new(call.0.len() + 64, &mut Bindings::default()),
    )?;
    let status = Input(reply.0.get(28..).ok_or(BAD_XDR)?).word()?;
    assert!([10071, 10064].contains(&status), "status {status}");
    let seq = Seq {
        id,
        serial: 1,
        slot: 0,
        highest: 0,
        cache: false,
    };
    assert_eq!(
        run(&export, &seq, 0, &[], &mut Bindings::default())?.status,
        0
    );
    Ok(())
}

// RFC 8881 §18.46.3: "If SEQUENCE returns an error ... the associated lease
// MUST NOT be renewed"; §8.3: a SEQUENCE that is processed renews the lease.
#[test]
fn only_a_successful_sequence_renews_the_lease() -> Result<()> {
    let export = open_export()?;
    let (client, id) = create_slots(&export, 2)?;
    let renewed = || -> Result<std::time::Instant> {
        let table = lock(&export.sessions.table)?;
        let c = table.clients.get(&client).ok_or(STALE_CLIENT)?;
        Ok(*lock(&c.last_renewal)?)
    };
    let mut bindings = Bindings::default();
    let seq = |serial, slot| Seq {
        id,
        serial,
        slot,
        highest: 1,
        cache: true,
    };
    std::thread::sleep(std::time::Duration::from_millis(5));
    let before = renewed()?;
    // MISORDERED, BADSLOT.
    assert_eq!(
        run(&export, &seq(9, 0), 0, &[], &mut bindings)?.status,
        10063
    );
    assert_eq!(
        run(&export, &seq(1, 5), 0, &[], &mut bindings)?.status,
        10053
    );
    assert_eq!(renewed()?, before, "failed SEQUENCE renewed the lease");
    assert_eq!(run(&export, &seq(1, 0), 0, &[], &mut bindings)?.status, 0);
    let after = renewed()?;
    assert!(after > before);
    // FALSE_RETRY: same slot and ID, different request.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let status = run(&export, &seq(1, 0), 1, &24u32.to_be_bytes(), &mut bindings)?.status;
    assert_eq!(status, 10076);
    assert_eq!(renewed()?, after, "FALSE_RETRY renewed the lease");
    Ok(())
}

// RFC 8881 §18.36.3: CREATE_SESSION after SEQUENCE has no direct relation to
// the SEQUENCE's session: the new session belongs to csa_clientid.
// §18.36.4: a retry may arrive in a compound with another SEQUENCE and
// returns the cached result with the same session.
#[test]
fn create_session_inside_a_sequence_compound_is_unrelated_and_retries_replay() -> Result<()> {
    let export = open_export()?;
    let (x, id) = create_slots(&export, 2)?;
    let (y, ..) = {
        let mut arg = Output::default();
        arg.quad(2);
        arg.opaque(b"other")?;
        arg.words(&[0, 0, 0]);
        let mut reply = Output::default();
        export
            .sessions
            .exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
        (ClientId(Input(&reply.0).quad()?), ())
    };
    let mut create = Output::default();
    create.word(43);
    create.quad(y.0);
    create.words(&[1, 0]);
    for _ in 0..2 {
        create.words(&[0, 8192, 8192, 8192, 128, 2, 0]);
    }
    create.words(&[0, 0]);
    let mut bindings = Bindings::default();
    let seq = |serial| Seq {
        id,
        serial,
        slot: 0,
        highest: 1,
        cache: true,
    };
    let first = run(&export, &seq(1), 1, &create.0, &mut bindings)?;
    assert_eq!(first.status, 0);
    // The CREATE_SESSION result follows SEQUENCE's: op, status, session ID.
    let created = |a: &Answer| -> Result<SessionId> {
        let mut x = Input(a.raw.get(28..).ok_or(BAD_XDR)?);
        x.word()?;
        x.opaque(0)?;
        x.word()?;
        x.take(8 + 16 + 20)?; // op, status, sessionid, five result words
        assert_eq!(x.word()?, 43);
        assert_eq!(x.word()?, 0);
        x.fixed()
    };
    let session = created(&first)?;
    assert_eq!(export.sessions.find(session)?.client, y);
    assert_ne!(export.sessions.find(session)?.client, x);
    // The retry (csa_sequenceid 1 again) rides on SEQUENCE's next serial.
    let retry = run(&export, &seq(2), 1, &create.0, &mut bindings)?;
    assert_eq!(retry.status, 0);
    assert_eq!(created(&retry)?, session);
    Ok(())
}

// RFC 8881 §18.36.3: the server may decrease ca_headerpadsize and
// ca_rdma_ird but never grant more than asked.
#[test]
fn headerpad_and_ird_are_never_raised() -> Result<()> {
    let s = Sessions::new()?;
    let vol = Volume::new(std::path::Path::new("."))?;
    let (client, ..) = exchange(&s, 1, 0)?;
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[1, 0]);
    for _ in 0..2 {
        arg.words(&[64, 8192, 8192, 8192, 128, 8, 1, 4]);
    }
    arg.words(&[0, 0]);
    let mut reply = Output::default();
    s.create(
        &mut Input(&arg.0),
        &mut reply,
        &vol,
        Budget::UNLIMITED,
        &mut Bindings::default(),
    )?;
    let mut x = Input(&reply.0);
    x.take(16 + 8)?;
    for _ in 0..2 {
        assert!(x.word()? <= 64, "ca_headerpadsize");
        x.take(20)?;
        let irds = x.word()?;
        assert!(irds <= 1);
        for _ in 0..irds {
            assert!(x.word()? <= 4, "ca_rdma_ird");
        }
    }
    Ok(())
}

// RFC 8881 §18.35.3: the server MAY return EXCHGID4_FLAG_BIND_PRINC_STATEID
// and MUST set exactly one of the three pNFS role flags. Only defined bits
// may appear.
#[test]
fn exchange_id_reply_flags_use_only_defined_bits_and_one_pnfs_role() -> Result<()> {
    let s = Sessions::new()?;
    // SUPP_MOVED_REFER, SUPP_MOVED_MIGR, BIND_PRINC_STATEID, pNFS roles, CONFIRMED_R.
    let defined = 0x1 | 0x2 | 0x100 | 0x7_0000 | 0x8000_0000;
    for verifier in 1..=3 {
        let (_, flags) = flags_of(&s, format!("o{verifier}").as_bytes(), verifier)?;
        assert_eq!(flags & !defined, 0, "flags {flags:#x}");
        assert_eq!((flags & 0x7_0000).count_ones(), 1, "flags {flags:#x}");
    }
    Ok(())
}

// RFC 8881 §2.10.6.1: slot ID, sequence ID and session ID replace the XID for
// matching, but the replier MUST return the XID of the request it answers. A
// retry on a new XID gets a reply carrying that new XID.
#[test]
fn replies_carry_the_xid_of_their_own_request_including_retries() -> Result<()> {
    let export = open_export()?;
    let (_, id) = create_slots(&export, 1)?;
    let mut input = Vec::new();
    for xid in [0xaaaa_0001_u32, 0xbbbb_0002, 0xcccc_0003] {
        let mut body = Output::default();
        body.words(&[0, xid, 0, 2, 100003, 4, 1, 0, 0, 0, 0]);
        body.words(&[0, 1, 1, 53]);
        body.0.extend_from_slice(&id);
        body.words(&[1, 0, 0, 1]); // the same slot request each time
        let marker = 0x8000_0000 | u32::try_from(body.0.len() - 4).map_err(|_| INVAL)?;
        input.extend_from_slice(&marker.to_be_bytes());
        input.extend_from_slice(body.0.get(4..).ok_or(INVAL)?);
    }
    let mut wire = Vec::new();
    let stop = std::sync::atomic::AtomicBool::new(false);
    // The connection ends with an I/O error when the input runs out.
    let _ = crate::rpc::connection(input.as_slice(), &mut wire, &export, &stop);
    let mut x = Input(&wire);
    let mut xids = Vec::new();
    while !x.0.is_empty() {
        let len = x.word()? & 0x7fff_ffff;
        let mut record = Input(x.take(len as usize)?);
        xids.push(record.word()?);
        assert_eq!(record.word()?, 1, "REPLY");
    }
    assert_eq!(xids, [0xaaaa_0001, 0xbbbb_0002, 0xcccc_0003]);
    Ok(())
}

fn restart_export(dir: &std::path::Path) -> Result<crate::server::Export> {
    let mut volume = Volume::new(std::path::Path::new("."))?;
    volume.test_grace(dir)?;
    Ok(crate::server::Export {
        sessions: Sessions::new()?,
        volume,
    })
}

fn enroll(export: &crate::server::Export, owner: &[u8]) -> Result<(ClientId, SessionId)> {
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(owner)?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    export
        .sessions
        .exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
    let mut x = Input(&reply.0);
    let client = ClientId(x.quad()?);
    let seq = x.word()?;
    let id = create(&export.sessions, &export.volume, client, seq, 123)?;
    Ok((client, id))
}

// RFC 8881 §18.46.3: SEQ4_STATUS_RESTART_RECLAIM_NEEDED is "set ... due to
// server restart, the client must reclaim locking state. Until the client
// sends a global RECLAIM_COMPLETE (Section 18.51), every SEQUENCE operation
// will return" it. A client that held no state before the restart has
// nothing to reclaim, so it never sees the flag.
#[test]
fn every_sequence_reports_restart_reclaim_needed_until_the_global_reclaim_complete() -> Result<()> {
    const RESTART_RECLAIM_NEEDED: u32 = 0x100;
    let dir = std::env::temp_dir().join(format!(
        "glidenfs-reclaim-flag-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&dir)?;
    let result = (|| {
        {
            let before = restart_export(&dir)?;
            let (holder, _) = enroll(&before, b"holder")?;
            before.volume.complete(holder)?;
            before.volume.publish_first_state(holder)?;
        }
        let after = restart_export(&dir)?;
        let (_, held) = enroll(&after, b"holder")?;
        let (_, stranger) = enroll(&after, b"stranger")?;
        let flags = |id, serial, ops: &[u8], count| -> Result<u32> {
            let seq = Seq {
                id,
                serial,
                slot: 0,
                highest: 0,
                cache: false,
            };
            let answer = run(&after, &seq, count, ops, &mut Bindings::default())?;
            assert_eq!(answer.status, 0);
            Ok(answer.sequence.ok_or(BAD_XDR)?[4])
        };
        for serial in 1..=3 {
            assert_eq!(
                flags(held, serial, &[], 0)? & RESTART_RECLAIM_NEEDED,
                RESTART_RECLAIM_NEEDED,
                "SEQUENCE {serial} before RECLAIM_COMPLETE"
            );
        }
        assert_eq!(flags(stranger, 1, &[], 0)? & RESTART_RECLAIM_NEEDED, 0);
        // The RECLAIM_COMPLETE's own SEQUENCE still precedes it.
        let mut ops = Output::default();
        ops.words(&[58, 0]);
        flags(held, 4, &ops.0, 1)?;
        assert_eq!(flags(held, 5, &[], 0)? & RESTART_RECLAIM_NEEDED, 0);
        assert_eq!(flags(stranger, 2, &[], 0)? & RESTART_RECLAIM_NEEDED, 0);
        Ok(())
    })();
    std::fs::remove_dir_all(&dir)?;
    result
}

// ST-K12. RFC 8881 18.51.3 and 2.10.6.1: RECLAIM_COMPLETE is not one of the
// operations allowed outside a session, so as the first operation of a
// COMPOUND it is NFS4ERR_OP_NOT_IN_SESSION; behind a SEQUENCE for a session
// that does not exist (a client that never confirmed has none) it is
// NFS4ERR_BADSESSION.
#[test]
fn reclaim_complete_needs_a_session_of_a_confirmed_client() -> Result<()> {
    let export = open_export()?;
    let mut call = Output::default();
    call.words(&[0, 1, 1, 58, 0]);
    let mut reply = Output::default();
    crate::nfs::compound(
        &mut Input(&call.0),
        &mut reply,
        &export,
        &mut crate::nfs::Call::new(call.0.len() + 64, &mut Bindings::default()),
    )?;
    let mut expected = Output::default();
    expected.words(&[10071, 0, 1, 58, 10071]);
    assert_eq!(reply.0, expected.0);
    // An EXCHANGE_ID without CREATE_SESSION leaves the client unconfirmed.
    exchange(&export.sessions, 1, 0)?;
    let seq = Seq {
        id: [7; 16],
        serial: 1,
        slot: 0,
        highest: 0,
        cache: false,
    };
    let mut ops = Output::default();
    ops.words(&[58, 0]);
    let mut link = Bindings::default();
    assert_eq!(
        run(&export, &seq, 1, &ops.0, &mut link)?.status,
        BAD_SESSION.0
    );
    Ok(())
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
