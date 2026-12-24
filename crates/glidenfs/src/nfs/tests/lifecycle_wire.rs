//! EXCHANGE_ID, CREATE_SESSION and session-lifecycle rows that used to be unit
//! tests of `session/lifecycle.rs`, driven through COMPOUND (RFC 8881 §2.10.6,
//! §18.35, §18.36, §18.37, §18.51). Each test quotes the RFC text its
//! expectation comes from.
use super::principals::{Who, anonymous, who};
use super::*;
use crate::status::{
    BAD_SESSION, BAD_XDR, CLIENTID_BUSY, COMPLETE_ALREADY, INVAL, MISORDERED, NO_FH, NOENT,
    NOT_SAME, OP_NOT_IN_SESSION, REP_TOO_BIG_TO_CACHE, STALE_CLIENT, TOOSMALL,
};

const OP_EXCHANGE_ID: u32 = 42;
const OP_CREATE_SESSION: u32 = 43;
const OP_BACKCHANNEL_CTL: u32 = 40;
const OP_RECLAIM_COMPLETE: u32 = 58;
/// EXCHGID4_FLAG_UPDATE_CONFIRMED_REC_A and EXCHGID4_FLAG_CONFIRMED_R.
const UPDATE: u32 = 0x4000_0000;
const CONFIRMED_R: u32 = 0x8000_0000;
/// CREATE_SESSION4_FLAG_PERSIST, _CONN_BACK_CHAN and _CONN_RDMA.
const PERSIST: u32 = 1;
const CONN_BACK_CHAN: u32 = 2;
const CONN_RDMA: u32 = 4;
/// AUTH_NONE then an unknown (but correctly encoded) GSS handle: RFC 8881
/// §18.33.3 requires NOENT even if another option was offered.
const MISSING_GSS: &[u32] = &[2, 0, 6, 3, 4, 1, 4, 2];
const OK: u32 = 0;

/// A channel offer: header pad, request, response, cached response, operations
/// and slots, with no RDMA.
type Offer = [u32; 6];

const ROOMY: Offer = [0, 8192, 8192, 8192, 128, 8];

fn channel(arg: &mut Output, offer: Offer) {
    arg.words(&offer);
    arg.word(0); // ca_rdma_ird count
}

/// CREATE_SESSION with every field spelled out; `tail` follows the channels.
fn create(
    f: &Fixture,
    by: &mut Who,
    client: u64,
    (seq, flags): (u32, u32),
    (fore, back): (Offer, Offer),
    tail: &[u32],
) -> Result<(u32, Vec<u8>)> {
    let mut arg = Output::default();
    arg.quad(client);
    arg.words(&[seq, flags]);
    channel(&mut arg, fore);
    channel(&mut arg, back);
    arg.words(tail);
    f.solo(by, OP_CREATE_SESSION, &arg)
}

/// The `csr_flags` word of a CREATE_SESSION reply (after sessionid and seqid).
fn granted_flags(body: &[u8]) -> Result<u32> {
    let mut x = Input(body);
    x.take(20)?;
    Ok(x.word()?)
}

/// A client of `by` with its EXCHANGE_ID done and no session yet.
fn pending(f: &Fixture, by: &mut Who, owner: &[u8], verifier: u64) -> Result<u64> {
    let (status, client) = f.exchange_as(by, owner, verifier, 0)?;
    assert_eq!(status, OK);
    Ok(client)
}

// RFC 8881 §18.35.3: SP4_SSV carries ssp_hash_algs, ssp_encr_algs, ssp_window
// and ssp_num_gss_handles; an offer with no hash algorithm, no encryption
// algorithm or a zero window is NFS4ERR_INVAL. This server has no
// RPCSEC_GSS integrity service on the in-process connection, so even a
// well-formed offer is INVAL here (it is NFS4ERR_NOTSUPP only on a protected
// connection: that arm stays in the unit test).
#[test]
fn cl_ssv_requires_both_algorithm_lists_and_a_window() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = anonymous();
    for (hashes, ciphers, window) in [(0, 1, 4), (1, 0, 4), (1, 1, 0), (1, 1, 4)] {
        let mut arg = Output::default();
        arg.quad(1);
        arg.opaque(b"ssv")?;
        arg.words(&[0, 2, 0, 0]); // flags, SP4_SSV, empty enforce and allow
        for count in [hashes, ciphers] {
            arg.word(count);
            if count == 1 {
                arg.opaque(&[6, 1, 42])?;
            }
        }
        arg.words(&[window, 0, 0]); // window, zero GSS handles, no impl id
        let (status, _) = f.solo(&mut by, OP_EXCHANGE_ID, &arg)?;
        assert_eq!(
            status, INVAL.0,
            "hashes {hashes} ciphers {ciphers} window {window}"
        );
    }
    Ok(())
}

// RFC 8881 §18.35.3 and §18.35.4 case 4: an EXCHANGE_ID that fails to decode
// or validate "MUST NOT" disturb the unconfirmed record already there, so the
// client id from the first EXCHANGE_ID still confirms afterwards. A machine
// credential over AUTH_SYS and malformed state-protection arms are BADXDR or
// INVAL.
#[test]
fn cl_an_invalid_exchange_id_leaves_the_pending_client_confirmable() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let first = pending(&f, &mut by, b"client", 1)?;
    for (tail, error) in [
        (&[0, 0, 99][..], BAD_XDR), // complete SP4_NONE followed by trailing data
        (&[3, 0], BAD_XDR),         // unknown union arm
        (&[1, 2, 1], BAD_XDR),      // short enforcement bitmap
        (&[2, 0, 0, 1, 12, 0], BAD_XDR), // short OID
        (&[1, 0, 0, 0], INVAL),     // machine credential without integrity
        (&[2, 0, 0, 0, 0, 0, 0, 0], INVAL),
        (&[0, 1, 0, 0, 0, 0, 1_000_000_000], INVAL),
        (&[0, 1, 0, 1, 0xff00_0000, 0, 0, 0], INVAL),
    ] {
        let mut arg = Output::default();
        arg.quad(2);
        arg.opaque(b"client")?;
        arg.word(0);
        arg.words(tail);
        let (status, body) = f.solo(&mut by, OP_EXCHANGE_ID, &arg)?;
        assert_eq!((status, body.is_empty()), (error.0, true), "{tail:?}");
    }
    assert_eq!(f.create_as(&mut by, first, 1)?.0, OK, "still confirmable");
    Ok(())
}

// RFC 8881 §18.35.4 case 7 and §18.35.3: "EXCHGID4_FLAG_UPDATE_CONFIRMED_REC_A"
// updates a confirmed record; with no confirmed record "the server MUST
// return NFS4ERR_NOENT". A retry before confirmation gets a new client id and
// deletes the old unconfirmed record (case 4).
#[test]
fn cl_update_needs_a_confirmed_record_and_a_retry_supersedes_the_pending_id() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    assert_eq!(f.exchange_as(&mut by, b"client", 1, UPDATE)?.0, NOENT.0);
    let (status, old, flags) = f.exchange_flags_as(&mut by, b"client", 1, 0)?;
    assert_eq!((status, flags & CONFIRMED_R), (OK, 0));
    assert_eq!(f.exchange_as(&mut by, b"client", 1, UPDATE)?.0, NOENT.0);
    let new = pending(&f, &mut by, b"client", 1)?;
    assert_ne!(new, old);
    assert_eq!(f.create_as(&mut by, old, 1)?.0, STALE_CLIENT.0, "deleted");
    assert_eq!(f.create_as(&mut by, new, 1)?.0, OK);
    Ok(())
}

// RFC 8881 §18.36.3: "If the server does not or cannot provide a persistent
// reply cache, the server MUST NOT set CREATE_SESSION4_FLAG_PERSIST in the
// field csr_flags." A back channel the client asked for is granted; undefined
// flag bits are NFS4ERR_INVAL.
#[test]
fn cs_a_session_declines_persistence_even_when_requested() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let client = pending(&f, &mut by, b"client", 1)?;
    let channels = ([0, 8192, 8192, 8192, 16, 1], [0, 8192, 8192, 8192, 16, 1]);
    let mut granted = |seq, flags| -> Result<(u32, u32)> {
        let (status, body) = create(&f, &mut by, client, (seq, flags), channels, &[123, 1, 0])?;
        Ok((
            status,
            if status == OK {
                granted_flags(&body)?
            } else {
                0
            },
        ))
    };
    assert_eq!(granted(1, PERSIST)?, (OK, 0));
    assert_eq!(
        granted(2, PERSIST | CONN_BACK_CHAN | CONN_RDMA)?,
        (OK, CONN_BACK_CHAN)
    );
    assert_eq!(granted(3, 8)?.0, INVAL.0, "an undefined flag bit");
    Ok(())
}

// RFC 8881 §18.36.3: "NFS4ERR_TOOSMALL ... the client's backchannel or
// forechannel limits are too small to ever carry a request or reply"; a
// SEQUENCE-only reply is 80 bytes and its call at least 88, and zero
// operations cannot carry the SEQUENCE itself. §18.36.4: a refused
// CREATE_SESSION is cached under its sequence id, so the replay returns the
// same refusal and the next fresh sequence id creates the session.
#[test]
fn cs_undersized_offers_are_toosmall_and_a_replay_returns_the_session() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let client = pending(&f, &mut by, b"client", 1)?;
    let (status, body) = create(&f, &mut by, client, (1, 0), (ROOMY, ROOMY), &[1, 1, 0])?;
    assert_eq!(status, OK);
    let original: [u8; 16] = Input(&body).fixed()?;
    let try_with = |f: &Fixture, by: &mut Who, seq, fore: Offer, back: Offer| {
        create(f, by, client, (seq, 0), (fore, back), &[123, 0])
    };
    let back = |request, response, ops| [0, request, response, 0, ops, 1];
    let fore = |request, response, ops| [0, request, response, response, ops, 8];
    for (seq, fore_offer, back_offer) in [
        (2, ROOMY, back(10, 8192, 128)),
        (2, ROOMY, back(8192, 8192, 128)),
        (3, ROOMY, back(95, 76, 1)),
        (4, ROOMY, back(96, 75, 1)),
        (5, ROOMY, back(96, 76, 0)),
        (6, fore(10, 8192, 128), back(96, 76, 1)),
        (7, fore(8192, 79, 128), back(96, 76, 1)),
        (8, fore(8192, 8192, 0), back(96, 76, 1)),
    ] {
        let (status, _) = try_with(&f, &mut by, seq, fore_offer, back_offer)?;
        assert_eq!(
            status, TOOSMALL.0,
            "sequence {seq}: {fore_offer:?} {back_offer:?}"
        );
    }
    assert_eq!(f.answers(original, 1)?, OK, "the session already there");
    let (status, body) = try_with(&f, &mut by, 9, ROOMY, back(96, 76, 1))?;
    assert_eq!(status, OK);
    let second: [u8; 16] = Input(&body).fixed()?;
    assert_ne!(second, original);
    let replay = try_with(&f, &mut by, 9, ROOMY, back(10, 8192, 128))?;
    assert_eq!(replay, (OK, body), "the replay returns the cached result");
    Ok(())
}

// RFC 8881 §18.35.4 case 9 (update with the same verifier) and §18.36.4: a
// CREATE_SESSION by a replacement client confirms it only "when it commits":
// until then the old client's session still works, a skipped sequence id is
// NFS4ERR_SEQ_MISORDERED, and after the confirmation the old session is gone
// and the old client id is stale.
#[test]
fn cl_a_replacement_commits_only_on_confirmation() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let old = pending(&f, &mut by, b"client", 1)?;
    let (status, body) = create(&f, &mut by, old, (1, 0), (ROOMY, ROOMY), &[123, 1, 0])?;
    assert_eq!(status, OK);
    let first: [u8; 16] = Input(&body).fixed()?;
    let (status, same, flags) = f.exchange_flags_as(&mut by, b"client", 1, UPDATE)?;
    assert_eq!((status, same, flags & CONFIRMED_R), (OK, old, CONFIRMED_R));
    assert_eq!(f.exchange_as(&mut by, b"client", 2, UPDATE)?.0, NOT_SAME.0);
    let new = pending(&f, &mut by, b"client", 2)?;
    assert_eq!(f.create_as(&mut by, new, 2)?.0, MISORDERED.0);
    assert_eq!(f.answers(first, 1)?, OK, "the old session survives");
    let (status, second) = f.create_as(&mut by, new, 1)?;
    assert_eq!(status, OK);
    assert_eq!(f.answers(second, 1)?, OK);
    assert_eq!(f.answers(first, 2)?, BAD_SESSION.0, "replaced");
    assert_eq!(f.create_as(&mut by, old, 2)?.0, STALE_CLIENT.0);
    Ok(())
}

// RFC 8881 §18.36.4: the reply to a CREATE_SESSION is cached with the client
// record, not in the session's slots, and outlives the session: "the server
// MUST return the cached reply" for the same sequence id even after the
// session was destroyed, and the next sequence id creates a new one.
// §18.51.3: RECLAIM_COMPLETE "is per client": a second one is
// NFS4ERR_COMPLETE_ALREADY whichever session carries it.
#[test]
fn cs_creation_replay_outlives_its_session_and_completion_is_per_client() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let client = pending(&f, &mut by, b"client", 1)?;
    let (status, first) = f.create_as(&mut by, client, 1)?;
    assert_eq!(status, OK);
    assert_eq!(f.destroy_session_as(&mut by, first)?, OK);
    assert_eq!(
        f.create_as(&mut by, client, 1)?,
        (OK, first),
        "cached reply"
    );
    assert_eq!(f.answers(first, 1)?, BAD_SESSION.0);
    let (status, second) = f.create_as(&mut by, client, 2)?;
    assert_eq!((status, second == first), (OK, false));
    let complete = |serial| {
        f.on_slot(second, (0, serial, 0, false), &[&[OP_RECLAIM_COMPLETE, 0]])
            .map(|(status, ..)| status)
    };
    assert_eq!(complete(1)?, OK);
    assert_eq!(complete(2)?, COMPLETE_ALREADY.0);
    Ok(())
}

// Audit row G-17. RFC 8881 §18.51.3: "Presence of a current filehandle is
// required when rca_one_fs is set to TRUE", and for a file system that is not
// migrating "the operation returns NFS4_OK and is otherwise ignored": the
// global completion is still to be done, once.
#[test]
fn cs_reclaim_complete_for_one_file_system_needs_a_filehandle_and_changes_nothing() -> Result<()> {
    const PUTROOTFH: u32 = 24;
    let f = Fixture::new()?;
    let mut by = who("alice");
    let client = pending(&f, &mut by, b"client", 1)?;
    let (status, session) = f.create_as(&mut by, client, 1)?;
    assert_eq!(status, OK);
    let complete = |serial, ops: &[&[u32]]| {
        f.on_slot(session, (0, serial, 0, false), ops)
            .map(|(status, ..)| status)
    };
    let one_fs: &[u32] = &[OP_RECLAIM_COMPLETE, 1];
    let global: &[u32] = &[OP_RECLAIM_COMPLETE, 0];
    assert_eq!(complete(1, &[one_fs])?, NO_FH.0, "no filehandle");
    assert_eq!(complete(2, &[&[PUTROOTFH], one_fs])?, OK);
    assert_eq!(
        complete(3, &[global])?,
        OK,
        "not completed by the one_fs form"
    );
    assert_eq!(complete(4, &[global])?, COMPLETE_ALREADY.0);
    Ok(())
}

// RFC 8881 §18.36.3: trailing bytes after the arguments do not decode
// (BADXDR), and a request that did not decode "MUST NOT" consume the
// sequence id (§2.10.6.1: only a processed request advances it).
#[test]
fn cs_trailing_fields_cannot_consume_a_create_session_serial() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let client = pending(&f, &mut by, b"client", 1)?;
    let narrow = [0, 8192, 8192, 1024, 2, 4];
    let (status, _) = create(
        &f,
        &mut by,
        client,
        (1, CONN_BACK_CHAN),
        (narrow, narrow),
        &[123, 1, 0, 42],
    )?;
    assert_eq!(status, BAD_XDR.0);
    assert_eq!(
        f.create_as(&mut by, client, 1)?.0,
        OK,
        "sequence id 1 is unused"
    );
    Ok(())
}

// RFC 8881 §18.36.4: a replayed CREATE_SESSION returns the cached reply, and
// the callback grant (csr_flags back-channel bit) is part of what was cached.
#[test]
fn cs_the_callback_grant_is_part_of_the_creation_reply_cache() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let client = pending(&f, &mut by, b"client", 1)?;
    let channels = ([0, 8192, 8192, 2128, 16, 8], [0, 8192, 8192, 2128, 16, 8]);
    let ask = |f: &Fixture, by: &mut Who| {
        create(
            f,
            by,
            client,
            (1, CONN_BACK_CHAN),
            channels,
            &[0x4000_0004, 1, 0],
        )
    };
    let (status, reply) = ask(&f, &mut by)?;
    assert_eq!(status, OK);
    assert_eq!(granted_flags(&reply)?, CONN_BACK_CHAN);
    assert_eq!(ask(&f, &mut by)?, (OK, reply));
    Ok(())
}

// RFC 8881 §18.36.4: the result of CREATE_SESSION, an error too, is cached
// under its sequence id; a CREATE_SESSION that names a callback GSS handle
// that does not exist is NFS4ERR_NOENT (§18.33.3), a retry replays it, and
// the next sequence id succeeds with nothing left behind.
#[test]
fn cs_a_missing_callback_context_is_cached_as_noent() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let client = pending(&f, &mut by, b"client", 1)?;
    let mut tail = vec![123];
    tail.extend_from_slice(MISSING_GSS);
    let (status, _) = create(
        &f,
        &mut by,
        client,
        (1, CONN_BACK_CHAN),
        (ROOMY, ROOMY),
        &tail,
    )?;
    assert_eq!(status, NOENT.0);
    assert_eq!(f.create_as(&mut by, client, 1)?.0, NOENT.0, "replayed");
    assert_eq!(f.create_as(&mut by, client, 2)?.0, OK);
    Ok(())
}

// RFC 8881 §18.36.3: "ca_maxrequests" of each channel is what the server
// grants against the client's offer: the fore and back channel counts are
// negotiated separately, so a client that offered 16 and 47 gets 16 and 47.
#[test]
fn cs_backchannel_slot_counts_match_the_clients_offer() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let client = pending(&f, &mut by, b"client", 1)?;
    let offer = |slots| [0, 69632, 69632, 2128, 35, slots];
    let (status, body) = create(
        &f,
        &mut by,
        client,
        (1, 0),
        (offer(16), offer(47)),
        &[123, 1, 0],
    )?;
    assert_eq!(status, OK);
    let mut r = Input(&body);
    r.take(16 + 8 + 16)?; // session id, sequence, flags, pad and the three sizes
    assert_eq!(r.word()?, 16, "forechannel operations");
    assert_eq!(r.word()?, 16, "forechannel slots");
    r.take(4 + 16)?;
    assert_eq!(r.word()?, 35, "backchannel operations");
    assert_eq!(r.word()?, 47, "backchannel slots");
    Ok(())
}

// RFC 8881 §18.36.3: "For the fore channel, the server MAY change the
// requested value" of ca_maxrequests. A client that offers more than 64 gets 64:
// that is how many requests one connection executes at once (ARCHITECTURE.md,
// "Concurrent execution on one connection").
#[test]
fn cs_a_fore_channel_offer_above_64_slots_is_granted_64() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = who("alice");
    let client = pending(&f, &mut by, b"client", 1)?;
    let offer = |slots| [0, 69632, 69632, 2128, 35, slots];
    let (status, body) = create(
        &f,
        &mut by,
        client,
        (1, 0),
        (offer(100), offer(8)),
        &[123, 1, 0],
    )?;
    assert_eq!(status, OK);
    let mut r = Input(&body);
    r.take(16 + 8 + 16)?;
    assert_eq!(r.word()?, 16, "forechannel operations");
    assert_eq!(r.word()?, 64, "forechannel slots");
    Ok(())
}

// RFC 8881 §18.36.3: "ca_maxrequestsize" and "ca_maxresponsesize" are
// offered by the client and the server MAY decrease them, never raise them.
// A client offering 4 MiB is granted 1 MiB + 4 KiB on the fore channel (one
// maxread/maxwrite transfer and its headers) and 68 KiB on the back channel;
// a smaller offer comes back as it was.
#[test]
fn cs_channel_sizes_never_exceed_the_offer_or_one_transfer() -> Result<()> {
    for (offered, fore, back) in [
        (4 << 20, 1_052_672, 69_632),
        (69_632, 69_632, 69_632),
        (8192, 8192, 8192),
    ] {
        let f = Fixture::new()?;
        let mut by = who("alice");
        let client = pending(&f, &mut by, b"client", 1)?;
        let offer = [0, offered, offered, 2128, 16, 4];
        let (status, body) = create(&f, &mut by, client, (1, 0), (offer, offer), &[123, 1, 0])?;
        assert_eq!(status, OK);
        let mut r = Input(&body);
        r.take(16 + 8 + 4)?;
        assert_eq!(r.word()?, fore, "ca_maxrequestsize for offer {offered}");
        assert_eq!(r.word()?, fore, "ca_maxresponsesize for offer {offered}");
        // cached, operations, slots, no RDMA, then the back channel's padding.
        r.take(4 * 4 + 4)?;
        assert_eq!(
            r.word()?,
            back,
            "back ca_maxrequestsize for offer {offered}"
        );
        assert_eq!(
            r.word()?,
            back,
            "back ca_maxresponsesize for offer {offered}"
        );
    }
    Ok(())
}

// RFC 8881 §18.33.3 and §2.10.6.1: BACKCHANNEL_CTL is not allowed outside a
// session, so as the first operation it is NFS4ERR_OP_NOT_IN_SESSION and the
// COMPOUND stops there.
#[test]
fn bc_backchannel_ctl_without_sequence_is_op_not_in_session() -> Result<()> {
    let f = Fixture::new()?;
    let mut request = Output::default();
    request.words(&[0, 1, 1, OP_BACKCHANNEL_CTL, 123, 1, 0]);
    let out = f.dispatch(&request)?;
    let mut expected = Output::default();
    expected.words(&[
        OP_NOT_IN_SESSION.0,
        0,
        1,
        OP_BACKCHANNEL_CTL,
        OP_NOT_IN_SESSION.0,
    ]);
    assert_eq!(out.0.get(28..), Some(expected.0.as_slice()));
    Ok(())
}

// ST-K12. RFC 8881 §18.51.3 and §2.10.6.1: RECLAIM_COMPLETE is not one of the
// operations allowed outside a session, so as the first operation of a
// COMPOUND it is NFS4ERR_OP_NOT_IN_SESSION; behind a SEQUENCE for a session
// that does not exist (a client that never confirmed has none) it is
// NFS4ERR_BADSESSION.
#[test]
fn st_reclaim_complete_needs_a_session_of_a_confirmed_client() -> Result<()> {
    let f = Fixture::new()?;
    let mut request = Output::default();
    request.words(&[0, 1, 1, OP_RECLAIM_COMPLETE, 0]);
    let out = f.dispatch(&request)?;
    let mut expected = Output::default();
    expected.words(&[
        OP_NOT_IN_SESSION.0,
        0,
        1,
        OP_RECLAIM_COMPLETE,
        OP_NOT_IN_SESSION.0,
    ]);
    assert_eq!(out.0.get(28..), Some(expected.0.as_slice()));
    // An EXCHANGE_ID without CREATE_SESSION leaves the client unconfirmed.
    pending(&f, &mut who("alice"), b"client", 1)?;
    let (status, ..) = f.on_slot([7; 16], (0, 1, 0, false), &[&[OP_RECLAIM_COMPLETE, 0]])?;
    assert_eq!(status, BAD_SESSION.0);
    Ok(())
}

// RFC 8881 §18.36.3: CREATE_SESSION after SEQUENCE has no direct relation to
// the SEQUENCE's session: the new session belongs to csa_clientid, not to
// the client of the session the SEQUENCE named. §18.36.4: a retry may arrive
// in a COMPOUND with another SEQUENCE and returns the cached result.
#[test]
fn cs_create_session_inside_a_sequence_belongs_to_the_named_client() -> Result<()> {
    let f = Fixture::new()?;
    let mut by = anonymous();
    let (carrier, x) = f.fresh_session(256)?;
    let y = pending(&f, &mut by, b"y", 1)?;
    let mut create_words = Output::default();
    create_words.word(OP_CREATE_SESSION);
    create_words.quad(y);
    create_words.words(&[1, 0]);
    for _ in 0..2 {
        create_words.words(&[0, 8192, 8192, 8192, 128, 2, 0]);
    }
    create_words.words(&[0, 0]);
    let words: Vec<u32> = create_words
        .0
        .chunks_exact(4)
        .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes))
        .collect();
    let created = |f: &Fixture, serial| -> Result<(u32, Vec<u8>)> {
        let mut req = Output::default();
        req.words(&[0, 1, 2, 53]);
        req.0.extend_from_slice(&carrier);
        req.words(&[serial, 0, 1, 1]);
        req.words(&words);
        let out = f.dispatch(&req)?;
        let mut r = Input(&out.0);
        r.take(28)?;
        let status = r.word()?;
        r.opaque(0)?;
        r.take(4 + 8 + 16 + 20)?; // count, then SEQUENCE's op, status and results
        Ok((status, r.0.to_vec()))
    };
    let (status, first) = created(&f, 1)?;
    assert_eq!(status, OK);
    let mut r = Input(&first);
    assert_eq!((r.word()?, r.word()?), (OP_CREATE_SESSION, OK));
    let session: [u8; 16] = r.fixed()?;
    assert_eq!(f.answers(session, 1)?, OK, "the session exists");
    assert_eq!(
        f.destroy_client_as(&mut by, y)?,
        CLIENTID_BUSY.0,
        "it is y's"
    );
    assert_ne!(x.0, y);
    // The retry on the carrier's next serial returns the cached result.
    assert_eq!(created(&f, 2)?, (OK, first));
    Ok(())
}

// RFC 8881 §2.10.6.1: slot ID, sequence ID and session ID replace the XID for
// matching, but the replier MUST return the XID of the request it answers. A
// retry on a new XID gets a reply carrying that new XID.
#[test]
fn sq_replies_carry_the_xid_of_their_own_request_including_retries() -> Result<()> {
    let f = Fixture::new()?;
    let (id, _) = f.fresh_session(256)?;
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
    let _ = crate::rpc::connection(input.as_slice(), &mut wire, &f.export, &stop);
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

// RFC 8881 §2.10.6.1.3 and §18.46.3: "if the reply to a SEQUENCE with
// cachethis set cannot fit the slot's cache, NFS4ERR_REP_TOO_BIG_TO_CACHE",
// and the failed request does not advance the slot's sequence id: the same
// sequence id may be sent again without caching.
#[test]
fn sq_a_reply_too_big_to_cache_does_not_advance_the_slot() -> Result<()> {
    let f = Fixture::new()?;
    let (session, _) = f.sized_session(64, 8192, 8192)?;
    let (status, ..) = f.on_slot(session, (0, 1, 0, true), &[])?;
    assert_eq!(status, REP_TOO_BIG_TO_CACHE.0);
    let (status, ..) = f.on_slot(session, (0, 1, 0, false), &[])?;
    assert_eq!(status, OK, "the same sequence id runs uncached");
    Ok(())
}
