//! Session rows through COMPOUND: restart identifiers (io-recovery SS-02,
//! SS-03, SS-04, SS-09) and fore-channel slot recall (sessions SL13). Every
//! expectation is quoted from the RFC 8881 text at its test.
use super::principals::who;
use super::*;
use crate::status::{BAD_SESSION, BADSLOT, REP_TOO_BIG_TO_CACHE, STALE_CLIENT};

const OK: u32 = 0;
/// The enforced highest slot ID after the recall.
const LOWERED: u32 = 1;
/// A slot above it, with a reply cached before the recall.
const ABOVE: u32 = 3;
/// COMPOUND results: SEQUENCE and PUTROOTFH.
const CACHED_RESULTS: u32 = 2;

// RFC 8881 8.4.2 (3) and 8.5: after a restart the client id of the previous
// instance is invalid: CREATE_SESSION, DESTROY_CLIENTID and SEQUENCE with the
// old identifiers return STALE_CLIENTID (10022) and BADSESSION (10052).
// RFC 8881 8.4.2 and 2.4: identifiers are not reused across server
// instances, or a stale client would silently adopt a stranger's state: 64
// restarts of the same owner and verifier yield 64 distinct identifiers.
#[test]
fn ss_identifiers_of_a_previous_instance_are_stale_and_never_reused() -> Result<()> {
    let mut f = Fixture::new()?;
    let mut by = who("alice");
    let (client, session) = f.confirmed_as(&mut by, b"owner")?;
    let (mut clients, mut sessions) = (vec![client], vec![session]);
    f.export.sessions = Sessions::new()?;
    for unknown in [client, 0, u64::MAX] {
        assert_eq!(f.create_as(&mut by, unknown, 1)?.0, STALE_CLIENT.0);
    }
    assert_eq!(f.destroy_client_as(&mut by, client)?, STALE_CLIENT.0);
    assert_eq!(f.answers(session, 1)?, BAD_SESSION.0);
    for _ in 0..63 {
        f.export.sessions = Sessions::new()?;
        let (client, session) = f.confirmed_as(&mut by, b"owner")?;
        clients.push(client);
        sessions.push(session);
    }
    clients.sort_unstable();
    clients.dedup();
    sessions.sort_unstable();
    sessions.dedup();
    assert_eq!((clients.len(), sessions.len()), (64, 64));
    Ok(())
}

/// SEQUENCE results [sequence id, slot, highest, target highest, flags].
pub(super) type SequenceResults = [u32; 5];

/// The reply to one request: COMPOUND status, result count, and SEQUENCE's
/// results when it succeeded.
pub(super) type Answer = (u32, u32, Option<SequenceResults>);

/// Where a request goes: (slot, sequence id, highest slot id, cachethis).
pub(super) type At = (u32, u32, u32, bool);

impl Fixture {
    /// SEQUENCE at `at` on `session`, followed by `ops` (each one operation's
    /// XDR words).
    pub(super) fn on_slot(&self, session: [u8; 16], at: At, ops: &[&[u32]]) -> Result<Answer> {
        let (slot, serial, highest, cache) = at;
        let mut x = Output::default();
        x.words(&[0, 1, 1 + u32::try_from(ops.len()).map_err(|_| BAD_XDR)?, 53]);
        x.0.extend_from_slice(&session);
        x.words(&[serial, slot, highest, u32::from(cache)]);
        for op in ops {
            x.words(op);
        }
        let out = self.dispatch(&x)?;
        let mut r = Input(&out.0);
        r.take(28)?;
        let status = r.word()?;
        r.opaque(1024)?;
        let count = r.word()?;
        if count == 0 {
            return Ok((status, count, None));
        }
        r.take(4)?;
        if r.word()? != OK {
            return Ok((status, count, None));
        }
        r.take(16)?;
        let mut seq = [0; 5];
        for w in &mut seq {
            *w = r.word()?;
        }
        Ok((status, count, Some(seq)))
    }

    /// A confirmed client with a session of `slots` slots.
    pub(super) fn slotted(&self, slots: u32) -> Result<[u8; 16]> {
        let mut by = who("alice");
        let client = self.exchange_as(&mut by, b"slots", 1, 0)?.1;
        Ok(self.create_slots_as(&mut by, client, 1, slots)?.1)
    }
}

// RFC 8881 §2.10.6.1: "If a request is received with a slot ID that is higher
// than the new enforced highest_slotid, and the sequence ID is one higher than
// what is in the slot's reply cache, then the server can both retire the slot
// and return NFS4ERR_BADSLOT (however, the server MUST NOT do one and not the
// other)." The previous reply is cached; after the recall a request with the
// next sequence ID comes in on the slot. Either the server did both (BADSLOT,
// and the old reply is gone: a retry of the old request is not replayed) or
// neither (the request is not refused and the old reply is still retained).
// Also: "the requester is only allowed to send retries on slots that exceed
// the replier's highest_slotid"; "The replier SHOULD retain the slots it
// wants to retire until the requester sends a request with a highest_slotid
// less than or equal to the replier's new enforced highest_slotid": a retry
// above the new limit, still carrying the old highest_slotid, is answered
// from the retained reply.
#[test]
fn sl13_a_slot_above_the_lowered_highest_is_retired_with_its_badslot_or_retained() -> Result<()> {
    let f = Fixture::new()?;
    let id = f.slotted(8)?;
    let first = f.on_slot(id, (ABOVE, 1, ABOVE, true), &[PUTROOTFH])?;
    assert_eq!((first.0, first.1), (OK, CACHED_RESULTS));
    f.export
        .sessions
        .lower_enforced_highest_for_test(id, LOWERED)?;
    let retry = f.on_slot(id, (ABOVE, 1, ABOVE, true), &[PUTROOTFH])?;
    assert_eq!(
        (retry.0, retry.1),
        (OK, CACHED_RESULTS),
        "a retry above the lowered highest is replayed"
    );
    let next = f.on_slot(id, (ABOVE, 2, LOWERED, true), &[PUTROOTFH])?;
    let retired = next.0 == BADSLOT.0;
    let retry = f.on_slot(id, (ABOVE, 1, ABOVE, true), &[PUTROOTFH])?;
    let replayed = retry.0 == OK && retry.1 == CACHED_RESULTS;
    assert_eq!(
        (retired, replayed),
        (retired, !retired),
        "next request answered {}, retry of the old request answered {} ({} results)",
        next.0,
        retry.0,
        retry.1
    );
    Ok(())
}

// RFC 8881 §2.10.6.1: "The enforced highest_slotid indicates the highest slot
// ID the requester is permitted to use on a subsequent SEQUENCE", and it
// "SHOULD be no less than the highest_slotid the requester indicated". A
// request on a slot at or below the lowered limit is served, and its reply
// reports the lowered limit as sr_highest_slotid.
#[test]
fn sl13_a_request_within_the_lowered_highest_reports_the_new_limit() -> Result<()> {
    let f = Fixture::new()?;
    let id = f.slotted(8)?;
    f.export
        .sessions
        .lower_enforced_highest_for_test(id, LOWERED)?;
    let (status, _, seq) = f.on_slot(id, (LOWERED, 1, LOWERED, true), &[])?;
    assert_eq!(status, OK);
    let [_, slot, highest, ..] = seq.ok_or(BADSLOT)?;
    assert_eq!((slot, highest), (LOWERED, LOWERED));
    Ok(())
}

/// The reply bytes after the TCP record marker (RFC 8881 §2.10.6.4 counts the
/// RPC header and the COMPOUND reply) of a SEQUENCE-only request on `session`.
fn sequence_only_reply_size(f: &Fixture, session: [u8; 16]) -> Result<usize> {
    let mut x = Output::default();
    x.words(&[0, 1, 1, 53]);
    x.0.extend_from_slice(&session);
    x.words(&[1, 0, 0, 1]);
    Ok(f.dispatch(&x)?.0.len() - 4)
}

// RFC 8881 §2.10.6.4: "If the reply exceeds ca_maxresponsesize_cached (and
// sa_cachethis or csa_cachethis is TRUE), then the server MUST return
// NFS4ERR_REP_TOO_BIG_TO_CACHE." A reply of exactly the cached maximum does
// not exceed it. A COMPOUND of SEQUENCE alone has no later operation whose
// error reply needs room, so it is refused only for a reply that is too big,
// never because bytes are missing for an operation that is not there. The
// size of the reply is measured on a session with room to spare.
#[test]
fn sq_a_sequence_only_reply_exactly_the_cached_maximum_is_cached() -> Result<()> {
    let f = Fixture::new()?;
    let (roomy, _) = f.sized_session(256, 8192, 8192)?;
    let size = u32::try_from(sequence_only_reply_size(&f, roomy)?).map_err(|_| BAD_XDR)?;
    for (cached, status) in [(size, OK), (size - 1, REP_TOO_BIG_TO_CACHE.0)] {
        let (session, _) = f.sized_session(cached, 8192, 8192)?;
        let (got, ..) = f.on_slot(session, (0, 1, 0, true), &[])?;
        assert_eq!(got, status, "reply of {size} bytes, cache of {cached}");
    }
    Ok(())
}

// Each slot is charged request + cached bytes (space accounting, one `each`
// per slot), and RFC 8881 §2.10.6.1 keeps in it only the request's identity
// and a reply of at most ca_maxresponsesize_cached. A replay buffer the
// server grew past that is memory nobody paid for, whatever the request
// size: a reservation sized as a product of the two, not their sum, would be
// roughly 8192 x 256 bytes per slot here.
#[test]
fn a_slots_replay_buffer_never_outgrows_the_request_and_reply_it_is_charged_for() -> Result<()> {
    const CACHED: usize = 256;
    let f = Fixture::new()?;
    let id = f.slotted(2)?;
    let (status, ..) = f.on_slot(id, (0, 1, 0, true), &[PUTROOTFH])?;
    assert_eq!(status, OK);
    let (capacity, request_len) = f.export.sessions.replay_buffer_for_test(id, 0)?;
    assert!(request_len > 0);
    assert!(
        capacity <= request_len + CACHED,
        "{capacity} bytes held for a {request_len}-byte request and a {CACHED}-byte reply"
    );
    Ok(())
}

// RFC 8881 §2.10.6.1: "The enforced highest_slotid ... the highest slot ID
// the requester is permitted to use", and a request on a slot above it is
// BADSLOT. A SEQUENCE reply is one decision about one request: the server
// decided on the limit in force when it admitted the request (slot 3 against
// highest 3), so the reply must not report a limit below the slot it just
// served, even when a recall moves the limit down in the same instant. The
// seam lowers the window to 1 right after SEQUENCE read it; the request
// itself names a highest_slotid (7) above the target, so it takes no part in
// the recall and must see the window it was admitted under.
#[test]
fn a_reply_reports_the_slot_limit_its_request_was_admitted_under() -> Result<()> {
    let f = Fixture::new()?;
    let id = f.slotted(8)?;
    f.export.sessions.lower_enforced_highest_for_test(id, 3)?;
    let session = f.export.sessions.find(id)?;
    let _armed = crate::nfs::seam::arm_after_window_snapshot(move || {
        let _ = session.lower_enforced_highest_for_test(1);
    });
    let (status, _, seq) = f.on_slot(id, (3, 1, 7, true), &[])?;
    assert_eq!(status, OK);
    let [_, slot, highest, target, _] = seq.ok_or(BADSLOT)?;
    assert_eq!((slot, highest, target), (3, 3, 3));
    Ok(())
}
