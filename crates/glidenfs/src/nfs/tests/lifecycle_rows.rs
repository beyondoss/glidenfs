//! EXCHANGE_ID, CREATE_SESSION, DESTROY_CLIENTID and SEQUENCE rows of RFC
//! 8881 sections 2.4, 2.10, 8.3, 18.35 to 18.37, 18.46 and 18.50, driven
//! through COMPOUND. Each expectation is quoted from the RFC text at its test.
use super::principals::who;
use super::session_rows::SequenceResults;
use super::*;
use crate::status::{
    BAD_SESSION, BADSLOT, CLIENTID_BUSY, FALSE_RETRY, INVAL, MISORDERED, OP_NOT_IN_SESSION,
    SEQUENCE_POS, STALE_CLIENT,
};

const OK: u32 = 0;
const TOO_MANY_OPS: u32 = 10070;
const REQ_TOO_BIG: u32 = 10065;
const RETRY_UNCACHED_REP: u32 = 10068;
/// EXCHGID4_FLAG_CONFIRMED_R.
const CONFIRMED_R: u32 = 0x8000_0000;
/// SEQ4_STATUS_RESTART_RECLAIM_NEEDED.
const RESTART_RECLAIM_NEEDED: u32 = 0x100;

fn at(slot: u32, serial: u32, highest: u32, cache: bool) -> super::session_rows::At {
    (slot, serial, highest, cache)
}

// RFC 8881 §18.35.1: co_ownerid is opaque<NFS4_OPAQUE_LIMIT>, so a
// zero-length string satisfies the XDR: the client is created and confirmed.
#[test]
fn an_empty_owner_is_a_legal_client() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let (status, client) = f.exchange_as(&mut by, b"", 1, 0)?;
    assert_eq!(status, OK);
    assert_eq!(f.create_as(&mut by, client, 1)?.0, OK);
    Ok(())
}

// RFC 8881 §18.35.4 item 5: an unconfirmed record that is not confirmed
// within a lease SHOULD be removed. A full pending table drops its oldest
// record rather than refusing every later owner; confirmed records do not
// count against the pending cap.
#[test]
fn a_flood_of_unconfirmed_records_never_blocks_a_new_owner() -> Result<()> {
    let f = Fixture::new()?;
    f.export.core.freeze_for_test();
    let mut by = who("alice");
    let (confirmed, session) = f.confirmed_as(&mut by, b"confirmed")?;
    let first = f.exchange_as(&mut by, &0u32.to_be_bytes(), 1, 0)?.1;
    // State orders records by the second they were last heard from.
    f.export.core.step_clock_for_test(1);
    for n in 1..1024u32 {
        assert_eq!(f.exchange_as(&mut by, &n.to_be_bytes(), 1, 0)?.0, OK);
    }
    let last = f.exchange_as(&mut by, b"late", 1, 0)?.1;
    assert_eq!(f.create_as(&mut by, last, 1)?.0, OK, "the newcomer");
    assert_eq!(
        f.create_as(&mut by, first, 1)?.0,
        STALE_CLIENT.0,
        "the oldest"
    );
    assert_eq!(
        f.answers(session, 1)?,
        OK,
        "the confirmed client {confirmed}"
    );
    Ok(())
}

// RFC 8881 §15.1.11.3 defines BAD_HIGH_SLOT by the highest_slot argument
// against the replier's enforced highest_slotid. A slot beyond the table is
// BADSLOT (§15.1.11.2) whatever highest_slot says; a slot inside it but above
// the highest_slot argument is served.
#[test]
fn a_slot_above_the_highest_argument_is_not_an_enforced_limit_violation() -> Result<()> {
    let f = Fixture::new()?;
    let session = f.slotted(4)?;
    for (slot, expected) in [(9, BADSLOT.0), (1, OK)] {
        assert_eq!(f.on_slot(session, at(slot, 1, 0, false), &[])?.0, expected);
    }
    Ok(())
}

// RFC 8881 §2.10.6.1.2: a SEQUENCE error neither advances the slot's
// sequence ID nor modifies its cache. A request over ca_maxoperations is
// TOO_MANY_OPS and one over ca_maxrequestsize is REQ_TOO_BIG; after each, the
// previous request replays its cached reply and the next sequence ID still
// executes.
#[test]
fn every_sequence_error_leaves_the_slot_id_and_cached_reply_unchanged() -> Result<()> {
    let f = Fixture::new()?;
    let (session, client) = f.sized_session(256, 512, 256)?;
    f.export.reclaim_completed(client)?;
    let first = f.on_slot(session, at(0, 1, 0, true), &[PUTROOTFH])?;
    assert_eq!((first.0, first.1), (OK, 2));
    // 17 operations against ca_maxoperations 16.
    let many = [PUTROOTFH; 16];
    let mut too_many = Output::default();
    too_many.words(&[0, 1, 17, 53]);
    too_many.0.extend_from_slice(&session);
    too_many.words(&[2, 0, 0, 1]);
    for op in many {
        too_many.words(op);
    }
    // A tag that carries the request past ca_maxrequestsize 512.
    let mut too_big = Output::default();
    too_big.opaque(&[b't'; 600])?;
    too_big.words(&[1, 1, 53]);
    too_big.0.extend_from_slice(&session);
    too_big.words(&[2, 0, 0, 1]);
    for (request, status) in [(&too_many, TOO_MANY_OPS), (&too_big, REQ_TOO_BIG)] {
        assert_eq!(f.outcome(request)?.0, status);
        let replay = f.on_slot(session, at(0, 1, 0, true), &[PUTROOTFH])?;
        assert_eq!(replay, first, "replay after {status}");
    }
    assert_eq!(f.on_slot(session, at(0, 2, 0, true), &[PUTROOTFH])?.0, OK);
    Ok(())
}

// RFC 8881 §18.36.3: the server MAY decrease the sizes and MUST NOT increase
// them; CONN_RDMA is never granted on this transport.
#[test]
fn create_session_grants_never_exceed_the_offer_or_use_rdma() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let client = f.exchange_as(&mut by, b"offers", 1, 0)?.1;
    for (seq, offer) in [
        (1, [300, 300, 100, 3, 1]),
        (2, [8192, 8192, 8192, 128, 8]),
        (3, [u32::MAX, u32::MAX, u32::MAX, u32::MAX, 64]),
    ] {
        let mut arg = Output::default();
        arg.quad(client);
        arg.words(&[seq, 4 | 2]);
        for _ in 0..2 {
            arg.words(&[0]);
            arg.words(&offer);
            arg.word(0);
        }
        arg.words(&[123, 1, 0]);
        let (status, body) = f.solo(&mut by, 43, &arg)?;
        assert_eq!(status, OK);
        let mut x = Input(&body);
        x.fixed::<16>()?;
        assert_eq!(x.word()?, seq);
        assert_eq!(x.word()? & 4, 0, "CONN_RDMA granted");
        x.word()?; // header padding
        let granted = [x.word()?, x.word()?, x.word()?, x.word()?, x.word()?];
        for (got, asked) in granted.into_iter().zip(offer) {
            assert!(got <= asked, "{granted:?} exceeds {offer:?}");
        }
    }
    Ok(())
}

// RFC 8881 8.3: the lease_time attribute (§5.8.1.11) is the period the server
// enforces. A client renewed one second inside it is live; one second beyond
// it is expired.
#[test]
fn lease_time_attribute_is_the_period_the_server_enforces() -> Result<()> {
    const LEASE_TIME: u32 = 1 << 10; // attribute 10
    let f = Fixture::new()?;
    f.export.core.freeze_for_test();
    let (session, client) = f.fresh_session(256)?;
    f.export.reclaim_completed(client)?;
    let reply = f.run(
        &f.steps(session, 1, &[PUTROOTFH, &[9, 1, LEASE_TIME]])?,
        OK,
        3,
    )?;
    let mut x = Input(&reply);
    x.take(16)?; // PUTROOTFH, GETATTR and their statuses
    assert_eq!((x.word()?, x.word()?), (1, LEASE_TIME));
    let period = u64::from(Input(x.opaque(4)?).word()?);
    f.export.core.run_to_for_test(period - 1);
    assert_eq!(f.answers(session, 2)?, OK, "inside the lease");
    // State's clock has whole seconds: it keeps one more than the period.
    f.export.core.run_to_for_test((period - 1) + (period + 1));
    assert_eq!(f.answers(session, 3)?, BAD_SESSION.0, "beyond the lease");
    Ok(())
}

// RFC 8881 §8.3: "the lease period ... is the period of time ... the server
// is willing to wait for the client to renew". The server's own sweep (it runs
// when no client is calling) drops a client whose lease has run out, and runs
// no more often than once a second of State's clock.
#[test]
fn the_idle_sweep_expires_an_overdue_client_once_a_second_and_not_before() -> Result<()> {
    use crate::server::expire_leases;
    let f = Fixture::new()?;
    f.export.core.freeze_for_test();
    f.export.core.run_to_for_test(200);
    let (session, client) = f.fresh_session(256)?;
    f.export.reclaim_completed(client)?;
    assert_eq!(f.answers(session, 1)?, OK, "a live client");
    f.export.set_renewed(session, 100)?;
    expire_leases(Some(&f.export));
    assert!(f.export.client_of(session).is_ok(), "too soon to sweep");
    f.export.core.step_clock_for_test(1);
    expire_leases(Some(&f.export));
    assert_eq!(f.answers(session, 2)?, BAD_SESSION.0, "swept");
    Ok(())
}

// RFC 8881 §18.35.3: "A server MUST NOT provide the same client ID to two
// different incarnations of an eia_clientowner." §18.35.4 case 4: EXCHANGE_ID
// on an unconfirmed record deletes it and generates a new client ID, and
// case 5: a restart (new verifier) gets another ID beside the confirmed one.
#[test]
fn every_incarnation_of_an_owner_gets_a_different_client_id() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let mut seen = std::collections::HashSet::new();
    for verifier in 1..=300 {
        let first = f.exchange_as(&mut by, b"client", verifier, 0)?.1;
        assert!(
            seen.insert(first),
            "client ID reused at verifier {verifier}"
        );
        if verifier % 3 == 0 {
            // Retry before confirmation: case 4, a new ID, the old record gone.
            let retry = f.exchange_as(&mut by, b"client", verifier, 0)?.1;
            assert!(seen.insert(retry), "retry reused a client ID");
            assert_eq!(f.create_as(&mut by, first, 1)?.0, STALE_CLIENT.0);
            assert_eq!(f.create_as(&mut by, retry, 1)?.0, OK);
        }
    }
    Ok(())
}

// RFC 8881 §18.35.4: an unconfirmed record that is not confirmed within a
// lease period SHOULD be removed. The lease is 90 s here (§8.3 leaves it to
// the server). Two unconfirmed records: just inside the lease one still
// confirms; beyond it the other is gone.
#[test]
fn an_unconfirmed_client_is_removed_after_one_lease_period() -> Result<()> {
    let f = Fixture::new()?;
    f.export.core.freeze_for_test();
    let mut by = who("alice");
    let kept = f.exchange_as(&mut by, b"kept", 1, 0)?.1;
    let lapsed = f.exchange_as(&mut by, b"lapsed", 1, 0)?.1;
    f.export.core.run_to_for_test(89);
    assert_eq!(f.create_as(&mut by, kept, 1)?.0, OK, "inside the lease");
    f.export.core.run_to_for_test(89 + 92);
    assert_eq!(
        f.create_as(&mut by, lapsed, 1)?.0,
        STALE_CLIENT.0,
        "beyond the lease"
    );
    Ok(())
}

// RFC 8881 §2.4.3: after the lease expires with no state, EXCHANGE_ID for
// the same owner MUST be allowed and the new record confirmed by
// CREATE_SESSION.
#[test]
fn an_owner_whose_lease_expired_can_exchange_and_confirm_again() -> Result<()> {
    let f = Fixture::new()?;
    f.export.core.freeze_for_test();
    let mut by = who("alice");
    let (old, session) = f.confirmed_as(&mut by, b"client")?;
    f.export.core.run_to_for_test(92);
    assert_eq!(f.answers(session, 1)?, BAD_SESSION.0);
    let (status, new, flags) = f.exchange_flags_as(&mut by, b"client", 1, 0)?;
    assert_eq!(status, OK);
    assert_ne!(new, old);
    assert_eq!(flags & CONFIRMED_R, 0, "a new record is unconfirmed");
    let (status, second) = f.create_as(&mut by, new, 1)?;
    assert_eq!(status, OK);
    assert_eq!(f.answers(second, 1)?, OK);
    Ok(())
}

// RFC 8881 §18.50.3: DESTROY_CLIENTID removes the record; a second destroy
// has nothing to remove and fails with STALE_CLIENTID without side effects.
// RFC 8881 §2.10.1: "A single session MUST NOT serve multiple clients": each
// client's session is its own, and destroying one client leaves the other's
// session and record alone.
#[test]
fn destroy_clientid_removes_once_and_is_stale_after() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let (x, sx) = f.confirmed_as(&mut by, b"first")?;
    let (y, sy) = f.confirmed_as(&mut by, b"other")?;
    assert_ne!(sx, sy);
    assert_eq!(
        f.destroy_client_as(&mut by, x)?,
        CLIENTID_BUSY.0,
        "sessions exist"
    );
    assert_eq!(f.destroy_session_as(&mut by, sx)?, OK);
    assert_eq!(f.destroy_client_as(&mut by, x)?, OK);
    assert_eq!(f.destroy_client_as(&mut by, x)?, STALE_CLIENT.0);
    assert_eq!(f.answers(sy, 1)?, OK, "the other client's session");
    assert_eq!(f.destroy_client_as(&mut by, y)?, CLIENTID_BUSY.0);
    Ok(())
}

// RFC 8881 §2.10.6.1: sr_highest_slotid "SHOULD be no less than the
// highest_slotid the requester indicated" (and cannot exceed the table).
#[test]
fn sr_highest_slotid_is_at_least_the_requested_and_within_the_table() -> Result<()> {
    let f = Fixture::new()?;
    let session = f.slotted(8)?;
    for highest in 0..8 {
        let (status, _, seq) = f.on_slot(session, at(highest, 1, highest, false), &[])?;
        assert_eq!(status, OK);
        let [serial, slot, sr_highest, target, _]: SequenceResults = seq.ok_or(BADSLOT)?;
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
    let f = Fixture::new()?;
    let session = f.slotted(2)?;
    let first = f.on_slot(session, at(0, 1, 1, false), &[])?;
    let retry = f.on_slot(session, at(0, 1, 1, false), &[])?;
    assert_eq!((first.0, retry.0), (OK, OK));
    assert_eq!(first.2.map(|s| (s[0], s[1])), retry.2.map(|s| (s[0], s[1])));
    let first = f.on_slot(session, at(1, 1, 1, false), &[PUTROOTFH])?;
    assert_eq!(first.0, OK);
    let retry = f.on_slot(session, at(1, 1, 1, false), &[PUTROOTFH])?;
    assert_eq!((retry.0, retry.1), (RETRY_UNCACHED_REP, 2));
    assert!(retry.2.is_some(), "SEQUENCE succeeded in the retry");
    Ok(())
}

// RFC 8881 §18.46.3 gives both OP_NOT_IN_SESSION and SEQUENCE_POS for
// PUTROOTFH, SEQUENCE and states no precedence. Either is conformant. The
// request must leave the slot unused.
#[test]
fn sequence_not_first_fails_with_a_session_error_and_leaves_the_slot_unused() -> Result<()> {
    let f = Fixture::new()?;
    let session = f.slotted(1)?;
    let mut call = Output::default();
    call.words(&[0, 1, 2, 24, 53]);
    call.0.extend_from_slice(&session);
    call.words(&[1, 0, 0, 0]);
    let (status, _) = f.outcome(&call)?;
    assert!(
        [OP_NOT_IN_SESSION.0, SEQUENCE_POS.0].contains(&status),
        "status {status}"
    );
    assert_eq!(f.on_slot(session, at(0, 1, 0, false), &[])?.0, OK);
    Ok(())
}

// RFC 8881 §18.46.3: "If SEQUENCE returns an error ... the associated lease
// MUST NOT be renewed"; §8.3: a SEQUENCE that is processed renews the lease.
// The lease is aged by 30 s, then probed: a MISORDERED, a BADSLOT and a
// FALSE_RETRY leave it alone; a good SEQUENCE renews it.
#[test]
fn only_a_successful_sequence_renews_the_lease() -> Result<()> {
    let f = Fixture::new()?;
    f.export.core.freeze_for_test();
    f.export.core.run_to_for_test(100);
    let session = f.slotted(2)?;
    let aged = 70;
    // What the client had last renewed at, aging it again.
    let probe = |at: u64| -> Result<u64> {
        let was = f.export.renewed(session).ok_or(BAD_SESSION)?;
        f.export.set_renewed(session, at)?;
        Ok(was)
    };
    probe(aged)?;
    assert_eq!(f.on_slot(session, at(0, 9, 1, true), &[])?.0, MISORDERED.0);
    assert_eq!(f.on_slot(session, at(5, 1, 1, true), &[])?.0, BADSLOT.0);
    assert_eq!(probe(aged)?, aged, "a failed SEQUENCE renewed the lease");
    assert_eq!(f.on_slot(session, at(0, 1, 1, true), &[])?.0, OK);
    assert!(probe(aged)? > aged, "a good SEQUENCE renewed nothing");
    // FALSE_RETRY: same slot and ID, different request.
    assert_eq!(
        f.on_slot(session, at(0, 1, 1, true), &[PUTROOTFH])?.0,
        FALSE_RETRY.0
    );
    assert_eq!(probe(aged)?, aged, "FALSE_RETRY renewed the lease");
    Ok(())
}

// RFC 8881 §2.10.6.1.3.1: "If the replier determines the users are different
// between the original request and a retry, then the replier MUST return
// NFS4ERR_SEQ_FALSE_RETRY"; for one user's differing request it MAY, and this
// server does. The two requests differ only in the last word of a long LOOKUP
// name, past the 1,024 bytes a slot keeps, so only the digest of the tail can
// tell them apart.
#[test]
fn a_request_differing_only_past_the_kept_bytes_is_a_false_retry() -> Result<()> {
    const LOOKUP: u32 = 15;
    // Both digests: the CPU's choice, then the one without carry-less multiply.
    for fallback in [false, true] {
        let mut f = Fixture::new()?;
        assert!(!fallback || f.export_mut()?.core.use_fallback_digest_for_test());
        let session = f.slotted(1)?;
        let send = |last: u32| -> Result<u32> {
            let mut x = Output::default();
            x.words(&[0, 1, 3, 53]);
            x.0.extend_from_slice(&session);
            x.words(&[1, 0, 0, 1]);
            x.words(PUTROOTFH);
            x.words(&[LOOKUP, 2048]);
            x.words(&[u32::from_be_bytes(*b"aaaa"); 511]);
            x.words(&[last]);
            let out = f.dispatch(&x)?;
            let mut reply = Input(&out.0);
            reply.take(28)?;
            Ok(reply.word()?)
        };
        let first = send(u32::from_be_bytes(*b"aaaa"))?;
        assert_ne!(first, FALSE_RETRY.0);
        assert_eq!(send(u32::from_be_bytes(*b"aaaa"))?, first, "the retry");
        assert_eq!(send(u32::from_be_bytes(*b"aaab"))?, FALSE_RETRY.0);
    }
    Ok(())
}

// RFC 8881 §18.35.3: the server MAY return EXCHGID4_FLAG_BIND_PRINC_STATEID
// and MUST set exactly one of the three pNFS role flags. Only defined bits
// may appear.
#[test]
fn exchange_id_reply_flags_use_only_defined_bits_and_one_pnfs_role() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    // SUPP_MOVED_REFER, SUPP_MOVED_MIGR, BIND_PRINC_STATEID, pNFS roles, CONFIRMED_R.
    let defined = 0x1 | 0x2 | 0x100 | 0x7_0000 | CONFIRMED_R;
    for verifier in 1..=3u64 {
        let owner = format!("o{verifier}");
        let (_, _, flags) = f.exchange_flags_as(&mut by, owner.as_bytes(), verifier, 0)?;
        assert_eq!(flags & !defined, 0, "flags {flags:#x}");
        assert_eq!((flags & 0x7_0000).count_ones(), 1, "flags {flags:#x}");
    }
    Ok(())
}

// RFC 8881 §18.46.3: SEQ4_STATUS_RESTART_RECLAIM_NEEDED is "set ... due to
// server restart, the client must reclaim locking state. Until the client
// sends a global RECLAIM_COMPLETE (Section 18.51), every SEQUENCE operation
// will return" it. A client that held no state before the restart has
// nothing to reclaim, so it never sees the flag.
#[test]
fn every_sequence_reports_restart_reclaim_needed_until_the_global_reclaim_complete() -> Result<()> {
    let mut by = who("alice");
    let mut before = Fixture::new()?;
    let book = before.root.clone();
    before.export_mut()?.recover_from(&book)?;
    fs::write(before.root.join("item"), b"data")?;
    let (_, held_before) = before.confirmed_as(&mut by, b"holder")?;
    assert_eq!(before.reclaim_complete_as(&mut by, held_before)?, OK);
    // The first state a client holds is what it may reclaim (§8.4.3).
    let open: &[u32] = &[18, 0, 1, 0, 0, 0, 1, 0x6f00_0000, 0, 0, 4, 0x6974_656d];
    assert_eq!(
        before
            .on_slot(
                held_before,
                at(0, 2, 0, false),
                &[PUTROOTFH, LOOKUP_V000, open]
            )?
            .0,
        OK
    );

    // The restart: a new registry and volume over the same recovery book.
    let mut after = Fixture::new()?;
    after.export_mut()?.recover_from(&book)?;
    let (_, held) = after.confirmed_as(&mut by, b"holder")?;
    let (_, stranger) = after.confirmed_as(&mut by, b"stranger")?;
    let flags = |f: &Fixture, id, serial, ops: &[&[u32]]| -> Result<u32> {
        let (status, _, seq) = f.on_slot(id, at(0, serial, 0, false), ops)?;
        assert_eq!(status, OK);
        Ok(seq.ok_or(BADSLOT)?[4])
    };
    for serial in 1..=3 {
        assert_eq!(
            flags(&after, held, serial, &[])? & RESTART_RECLAIM_NEEDED,
            RESTART_RECLAIM_NEEDED,
            "SEQUENCE {serial} before RECLAIM_COMPLETE"
        );
    }
    assert_eq!(flags(&after, stranger, 1, &[])? & RESTART_RECLAIM_NEEDED, 0);
    // The RECLAIM_COMPLETE's own SEQUENCE still precedes it.
    flags(&after, held, 4, &[RECLAIM_COMPLETE])?;
    assert_eq!(flags(&after, held, 5, &[])? & RESTART_RECLAIM_NEEDED, 0);
    assert_eq!(flags(&after, stranger, 2, &[])? & RESTART_RECLAIM_NEEDED, 0);
    drop(before);
    Ok(())
}

// RFC 8881 §18.35.3: bits not defined for eia_flags MUST get NFS4ERR_INVAL.
// §18.35.4 case 2: a retry with the same verifier after confirmation returns
// the same client ID, CONFIRMED_R set, and no new record; §2.4.3: the same
// owner and verifier "MUST NOT delete state", so the session stays usable
// after any number of retransmissions.
#[test]
fn exchange_id_rejects_undefined_flag_bits_and_confirms_a_retry() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    for bit in [0x4, 0x8, 0x10, 0x200, 0x8_0000, 0x100_0000, 0x2000_0000] {
        assert_eq!(
            f.exchange_as(&mut by, b"client", 1, bit)?.0,
            INVAL.0,
            "{bit:#x}"
        );
    }
    let (status, id, flags) = f.exchange_flags_as(&mut by, b"client", 1, 0)?;
    assert_eq!((status, flags & CONFIRMED_R), (OK, 0));
    let (status, session) = f.create_as(&mut by, id, 1)?;
    assert_eq!(status, OK);
    for _ in 0..2 {
        let (status, again, flags) = f.exchange_flags_as(&mut by, b"client", 1, 0)?;
        assert_eq!((status, again), (OK, id));
        assert_ne!(flags & CONFIRMED_R, 0);
        assert_eq!(f.answers(session, 1)?, OK);
    }
    Ok(())
}
