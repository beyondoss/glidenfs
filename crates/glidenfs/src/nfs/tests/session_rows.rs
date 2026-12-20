//! Session rows through COMPOUND: restart identifiers (io-recovery SS-02,
//! SS-03, SS-04, SS-09) and fore-channel slot recall (sessions SL13). Every
//! expectation is quoted from the RFC 8881 text at its test.
use super::principals::who;
use super::*;
use crate::status::{BAD_SESSION, BADSLOT, STALE_CLIENT};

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

// SEQUENCE on `slot` of `session`, naming `highest`, followed by `ops`
// PUTROOTFH operations. The reply's (status, result count, SEQUENCE results
// [sequence id, slot, highest, target, flags] if it has them).
type Answer = (u32, u32, Option<[u32; 5]>);

impl Fixture {
    fn on_slot(
        &self,
        session: [u8; 16],
        (slot, serial, highest): (u32, u32, u32),
        ops: u32,
    ) -> Result<Answer> {
        let mut x = Output::default();
        x.words(&[0, 1, 1 + ops, 53]);
        x.0.extend_from_slice(&session);
        x.words(&[serial, slot, highest, 1]);
        for _ in 0..ops {
            x.word(24);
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

    fn eight_slots(&self) -> Result<[u8; 16]> {
        let mut by = who("alice");
        let client = self.exchange_as(&mut by, b"slots", 1, 0)?.1;
        Ok(self.create_slots_as(&mut by, client, 1, 8)?.1)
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
    let id = f.eight_slots()?;
    let first = f.on_slot(id, (ABOVE, 1, ABOVE), 1)?;
    assert_eq!((first.0, first.1), (OK, CACHED_RESULTS));
    f.export
        .sessions
        .lower_enforced_highest_for_test(id, LOWERED)?;
    let retry = f.on_slot(id, (ABOVE, 1, ABOVE), 1)?;
    assert_eq!(
        (retry.0, retry.1),
        (OK, CACHED_RESULTS),
        "a retry above the lowered highest is replayed"
    );
    let next = f.on_slot(id, (ABOVE, 2, LOWERED), 1)?;
    let retired = next.0 == BADSLOT.0;
    let retry = f.on_slot(id, (ABOVE, 1, ABOVE), 1)?;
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
    let id = f.eight_slots()?;
    f.export
        .sessions
        .lower_enforced_highest_for_test(id, LOWERED)?;
    let (status, _, seq) = f.on_slot(id, (LOWERED, 1, LOWERED), 0)?;
    assert_eq!(status, OK);
    let [_, slot, highest, ..] = seq.ok_or(BADSLOT)?;
    assert_eq!((slot, highest), (LOWERED, LOWERED));
    Ok(())
}
