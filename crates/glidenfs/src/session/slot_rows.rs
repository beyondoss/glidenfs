//! Fore-channel slot recall tests for row SL13 of `verify/audit/sessions.md`,
//! using `Sessions::lower_enforced_highest_for_test`. Every expectation comes
//! from the RFC 8881 §2.10.6.1 text quoted at the test.
use super::lifecycle::{Seq, create_slots, open_export, run};
use super::*;
use crate::status::BADSLOT;

/// The enforced highest slot ID after the recall.
const LOWERED: u32 = 1;
/// A slot above it, with a reply cached before the recall.
const ABOVE: u32 = 3;
/// PUTROOTFH, a one-word operation that needs no arguments.
const PUTROOTFH: [u8; 4] = 24_u32.to_be_bytes();
/// COMPOUND results: SEQUENCE and PUTROOTFH.
const CACHED_RESULTS: u32 = 2;

fn on_slot(id: SessionId, slot: u32, serial: u32, highest: u32) -> Seq {
    Seq {
        id,
        serial,
        slot,
        highest,
        cache: true,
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
#[test]
fn a_slot_above_the_lowered_highest_is_retired_together_with_its_badslot() -> Result<()> {
    let export = open_export()?;
    let (_, id) = create_slots(&export, 8)?;
    let mut bindings = Bindings::default();
    let original = on_slot(id, ABOVE, 1, ABOVE);
    let first = run(&export, &original, 1, &PUTROOTFH, &mut bindings)?;
    assert_eq!((first.status, first.count), (0, CACHED_RESULTS));
    export
        .sessions
        .lower_enforced_highest_for_test(id, LOWERED)?;
    let next = run(
        &export,
        &on_slot(id, ABOVE, 2, LOWERED),
        1,
        &PUTROOTFH,
        &mut bindings,
    )?;
    let retry = run(&export, &original, 1, &PUTROOTFH, &mut bindings)?;
    let retired = next.status == BADSLOT.0;
    let replayed = retry.status == 0 && retry.count == CACHED_RESULTS;
    assert_eq!(
        (retired, replayed),
        (retired, !retired),
        "next request answered {}, retry of the old request answered {} ({} results)",
        next.status,
        retry.status,
        retry.count
    );
    Ok(())
}

// RFC 8881 §2.10.6.1: "Once the replier has forcibly lowered the enforced
// highest_slotid, the requester is only allowed to send retries on slots that
// exceed the replier's highest_slotid", and BAD_HIGH_SLOT may be returned
// "unless the slot ID in the request is greater than the new enforced
// highest_slotid and the request is a retry". "The replier SHOULD retain the
// slots it wants to retire until the requester sends a request with a
// highest_slotid less than or equal to the replier's new enforced
// highest_slotid." A retry on a slot above the new limit, still carrying the
// old highest_slotid, is answered from the retained reply.
#[test]
fn a_retry_above_the_lowered_highest_is_replayed() -> Result<()> {
    let export = open_export()?;
    let (_, id) = create_slots(&export, 8)?;
    let mut bindings = Bindings::default();
    let original = on_slot(id, ABOVE, 1, ABOVE);
    run(&export, &original, 1, &PUTROOTFH, &mut bindings)?;
    export
        .sessions
        .lower_enforced_highest_for_test(id, LOWERED)?;
    let retry = run(&export, &original, 1, &PUTROOTFH, &mut bindings)?;
    assert_eq!((retry.status, retry.count), (0, CACHED_RESULTS));
    Ok(())
}

// RFC 8881 §2.10.6.1: "The enforced highest_slotid indicates the highest slot
// ID the requester is permitted to use on a subsequent SEQUENCE", and it
// "SHOULD be no less than the highest_slotid the requester indicated". A
// request on a slot at or below the lowered limit is served, and its reply
// reports the lowered limit as sr_highest_slotid.
#[test]
fn a_request_within_the_lowered_highest_reports_the_new_limit() -> Result<()> {
    let export = open_export()?;
    let (_, id) = create_slots(&export, 8)?;
    export
        .sessions
        .lower_enforced_highest_for_test(id, LOWERED)?;
    let reply = run(
        &export,
        &on_slot(id, LOWERED, 1, LOWERED),
        0,
        &[],
        &mut Bindings::default(),
    )?;
    assert_eq!(reply.status, 0);
    let [_, slot, highest, ..] = reply.sequence.ok_or(BADSLOT)?;
    assert_eq!((slot, highest), (LOWERED, LOWERED));
    Ok(())
}
