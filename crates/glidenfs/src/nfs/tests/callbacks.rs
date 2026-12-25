//! Callback-channel rules of RFC 8881 §§19.2.3 and 20.9.3, checked against the
//! calls the server writes on a bound back connection (the substitute client
//! of `session::callback::credentials`). Every expectation comes from the RFC
//! text quoted at the test, written before the server code was read.
use super::*;
use crate::session::callback_client::{
    CB_COMPOUND, CB_NULL, Call, FIRST, OP_CB_RECALL_SLOT, OP_CB_SEQUENCE, SECOND, SessionId,
    answer, backchannel_ctl, bring_up, create_again, create_fore, create_shaped, deliver, flush,
    lease_renewed, new_client, next_call, none, offer, recall, restage, run_while_routes_held,
    scarce_export, space_export, started, started_scarce, started_sized, sys, sys_named, wake,
    wake_after,
};
use crate::status::{INVAL, NO_SPACE};
use crate::testing::session_bytes;

/// The CB_SEQUENCE arguments of a CB_COMPOUND (RFC 8881 §20.9.1): the
/// operations after the 16-byte header and opcode, as (sessionid, sequenceid,
/// slotid, highest_slotid, cachethis,
/// that follow them.
fn cb_sequence(call: &Call) -> Result<([u8; 16], [u32; 5], Vec<u32>)> {
    let mut x = Input(call.args.get(20..).ok_or(BAD_XDR)?);
    let session = x.fixed::<16>()?;
    let head = [x.word()?, x.word()?, x.word()?, x.word()?, x.word()?];
    let mut rest = Vec::new();
    while !x.0.is_empty() {
        rest.push(x.word()?);
    }
    Ok((session, head, rest))
}

// RFC 8881 §20.9.3: "In each CB_COMPOUND request, CB_SEQUENCE MUST appear
// once and MUST be the first operation." The call's COMPOUND header counts its
// operations (§20.2 / §16.2: tag, minorversion 1, callback_ident, numops);
// the first is CB_SEQUENCE (11), it appears nowhere else, and the one
// operation it carries is the slot recall.
#[test]
fn every_cb_compound_has_cb_sequence_once_and_first() -> Result<()> {
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut bindings)?;
    for serial in 1..=2 {
        let call = recall(&export, id, &mut bindings)?;
        let mut head = Input(&call.args);
        assert_eq!(head.opaque(usize::MAX)?, b"", "tag");
        assert_eq!(head.word()?, 1, "minorversion");
        head.word()?; // callback_ident
        let numops = head.word()?;
        assert_eq!(numops, 2, "CB_SEQUENCE and the operation it sequences");
        assert_eq!(head.word()?, OP_CB_SEQUENCE, "first operation");
        let (_, head, rest) = cb_sequence(&call)?;
        assert_eq!(head[4], 0, "no referring call lists");
        // The one other operation and its argument; CB_SEQUENCE is not among them.
        assert_eq!(rest.first().copied(), Some(OP_CB_RECALL_SLOT));
        assert!(!rest.contains(&OP_CB_SEQUENCE));
        answer(&export, id, &mut bindings, &call, serial)?;
    }
    Ok(())
}

// RFC 8881 §20.9.3: the client's cached sequence ID of a slot starts at zero,
// and "If csa_sequenceid is one greater ... than the cached sequence ID, then
// this is a new request"; "If csa_sequenceid and the cached sequence ID are
// the same, this is a retry"; two or more ahead (or lower) is
// NFS4ERR_SEQ_MISORDERED. A sender therefore counts 1, 2, 3 on the one slot
// it uses, each new request after the previous was answered, and names a slot
// below the channel's ca_maxrequests (8 here, §18.36.1) with
// highest_slotid >= slotid (§20.9.1).
#[test]
fn successive_callbacks_on_a_slot_count_up_by_one() -> Result<()> {
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut bindings)?;
    let mut slots = std::collections::HashMap::<u32, u32>::new();
    for _ in 0..4 {
        let call = recall(&export, id, &mut bindings)?;
        let (_, [seq, slot, highest, ..], _) = cb_sequence(&call)?;
        assert!(
            slot < 8 && highest >= slot && highest < 8,
            "slot {slot}/{highest}"
        );
        let last = slots.insert(slot, seq).unwrap_or(0);
        assert_eq!(seq, last + 1, "slot {slot}: {last} then {seq}");
        answer(&export, id, &mut bindings, &call, seq)?;
    }
    Ok(())
}

// RFC 8881 §19.2.3: "Contained within the CB_COMPOUND results is a "status"
// field. This status MUST be equal to the status of the last operation that
// was executed within the CB_COMPOUND procedure." A reply whose status
// disagrees with its last operation (OK over a failed CB_RECALL_SLOT, or an
// error over successful operations) is not a valid reply, so it must not be
// taken as the slot's answer: the server never counts it as accepted. Any
// callback it sends afterwards on that slot repeats sequenceid 1 (the request
// was never answered) rather than moving on to 2.
#[test]
fn a_cb_compound_status_that_disagrees_with_its_last_operation_is_not_an_answer() -> Result<()> {
    const INVAL_STATUS: u32 = 22;
    for (top, last) in [(0, INVAL_STATUS), (INVAL_STATUS, 0)] {
        let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
        bring_up(&export, id, &mut bindings)?;
        let call = recall(&export, id, &mut bindings)?;
        let mut out = Output::default();
        out.words(&[0, 0, 0, 0, top, 0, 2, OP_CB_SEQUENCE, 0]);
        out.0.extend_from_slice(&id);
        out.words(&[1, 0, 0, 0, OP_CB_RECALL_SLOT, last]);
        let _ = deliver(&export, &mut bindings, call.xid, &out.0);
        restage(&export, id)?;
        if let Some(again) = next_call(&mut bindings)?
            && again.procedure == CB_COMPOUND
        {
            assert_eq!(cb_sequence(&again)?.1[0], 1, "top {top}, last {last}");
        }
    }
    Ok(())
}

// RFC 8881 §19.2.3: "The "tag" field is handled the same way as that of the
// COMPOUND procedure (see Section 16.2.3)", and §16.2.3: the tag "is left to
// the implementor" and the response tag "SHOULD be the same value as provided
// in the request". The server sends an empty tag; a SHOULD-level deviation in
// the reply's tag (here a non-empty one) is no XDR error, so a reply that is
// otherwise valid is still the slot's answer: the next callback counts on to
// 2. Only a tag whose length runs past the reply (undecodable XDR, §16.2.3 /
// §15.1.1 NFS4ERR_BADXDR) is not an answer. Closes CB06.
#[test]
fn a_reply_tag_is_informational_and_only_malformed_xdr_refuses_it() -> Result<()> {
    let overlong = u32::MAX.to_be_bytes();
    for (tag, answered) in [
        (&b"echo"[..], true),
        (&b"x"[..], true),
        (&b""[..], true),
        (&overlong[..], false),
    ] {
        let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
        bring_up(&export, id, &mut bindings)?;
        let call = recall(&export, id, &mut bindings)?;
        let mut out = Output::default();
        out.words(&[0, 0, 0, 0, 0]);
        if answered {
            out.opaque(tag)?;
        } else {
            // A tag length no reply can hold.
            out.0.extend_from_slice(tag);
        }
        out.words(&[2, OP_CB_SEQUENCE, 0]);
        out.0.extend_from_slice(&id);
        out.words(&[1, 0, 0, 0, OP_CB_RECALL_SLOT, 0]);
        let _ = deliver(&export, &mut bindings, call.xid, &out.0);
        let expected = if answered { 2 } else { 1 };
        if answered {
            let again = recall(&export, id, &mut bindings)?;
            assert_eq!(cb_sequence(&again)?.1[0], expected, "tag {tag:?}");
        } else {
            restage(&export, id)?;
            // The refused reply may also close the back connection (no call).
            if let Some(again) = next_call(&mut bindings)? {
                assert_eq!(cb_sequence(&again)?.1[0], expected, "tag {tag:?}");
            }
        }
    }
    Ok(())
}

// RFC 8881 §20.9.3: the replier's "csr_highest_slotid ... SHOULD NOT be less
// than csa_highest_slotid" is the client's obligation and a SHOULD NOT, so a
// sender that treated a reply with other slot-ID values as invalid would
// fail a call the RFC lets stand. The server asked on slot 0, so a reply
// that is otherwise valid is the slot's answer whatever csr_highest_slotid
// and csr_target_highest_slotid say: the next callback counts on to 2.
// Closes CB15.
#[test]
fn a_reply_is_the_slots_answer_whatever_its_highest_slot_ids_say() -> Result<()> {
    for (highest, target) in [(0, 0), (7, 7), (u32::MAX, 0), (0, u32::MAX)] {
        let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
        bring_up(&export, id, &mut bindings)?;
        let call = recall(&export, id, &mut bindings)?;
        let mut out = Output::default();
        out.words(&[0, 0, 0, 0, 0, 0, 2, OP_CB_SEQUENCE, 0]);
        out.0.extend_from_slice(&id);
        out.words(&[1, 0, highest, target, OP_CB_RECALL_SLOT, 0]);
        deliver(&export, &mut bindings, call.xid, &out.0)?;
        let again = recall(&export, id, &mut bindings)?;
        assert_eq!(
            cb_sequence(&again)?.1[0],
            2,
            "csr_highest {highest}, target {target}: the answer was not taken"
        );
    }
    Ok(())
}

/// One fore-channel SEQUENCE (RFC 8881 §18.46) on slot 0 as a COMPOUND:
/// the COMPOUND status and, when it executed, `sr_status_flags`.
fn fore_sequence(export: &Export, id: SessionId, serial: u32) -> Result<(u32, u32)> {
    let mut call = Output::default();
    call.words(&[0, 1, 1, 53]);
    call.0.extend_from_slice(&id);
    call.words(&[serial, 0, 0, 0]);
    let mut reply = Output(vec![0; 28]);
    crate::nfs::compound(
        &mut Input(&call.0),
        &mut reply,
        export,
        &mut crate::nfs::Call::new(call.0.len() + 64, &mut Bindings::default()),
    )?;
    let mut x = Input(reply.0.get(28..).ok_or(BAD_XDR)?);
    let status = x.word()?;
    if status != 0 {
        return Ok((status, 0));
    }
    // tag, resarray count, opcode, op status, sessionid, seqid, slotid,
    // highest_slotid, target_highest_slotid, flags.
    x.take(4 + 4 + 4 + 4 + 16 + 4 * 4)?;
    Ok((status, x.word()?))
}

// SQ17. RFC 8881 §18.46.3: SEQ4_STATUS_BACKCHANNEL_FAULT, "the server has lost
// track of the sequence ID for a slot in the backchannel", is reported on
// SEQUENCE; the client "MUST" then destroy the session, so the flag never
// clears by itself: not on later SEQUENCEs, not by dropping the back
// connection and binding a new one that answers its probe.
#[test]
fn a_backchannel_fault_stays_in_every_sequence_status() -> Result<()> {
    const BACKCHANNEL_FAULT: u32 = 0x400;
    const SEQ_MISORDERED: u32 = 10063;
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut bindings)?;
    assert_eq!(fore_sequence(&export, id, 1)?.1 & BACKCHANNEL_FAULT, 0);
    let call = recall(&export, id, &mut bindings)?;
    // The client answers CB_SEQUENCE with SEQ_MISORDERED: the server's
    // callback sequence ID for the slot no longer matches the client's.
    let mut out = Output::default();
    out.words(&[
        0,
        0,
        0,
        0,
        SEQ_MISORDERED,
        0,
        1,
        OP_CB_SEQUENCE,
        SEQ_MISORDERED,
    ]);
    let _ = deliver(&export, &mut bindings, call.xid, &out.0);
    for serial in 2..5 {
        let (status, flags) = fore_sequence(&export, id, serial)?;
        assert_eq!(status, 0);
        assert_eq!(
            flags & BACKCHANNEL_FAULT,
            BACKCHANNEL_FAULT,
            "SEQUENCE {serial}"
        );
    }
    let mut rebound = Bindings::default();
    bring_up(&export, id, &mut rebound)?;
    let (_, flags) = fore_sequence(&export, id, 5)?;
    assert_eq!(
        flags & BACKCHANNEL_FAULT,
        BACKCHANNEL_FAULT,
        "after a rebinding"
    );
    Ok(())
}

// SS3. RFC 8881 §2.10.3: a session has separate fore and back channel slot tables.
// Three fore SEQUENCEs on slot 0 do not move the callback sequence ID (the
// first CB_SEQUENCE is 1); one answered callback does not move the fore
// slot's (the next fore SEQUENCE is 4, and a repeat of 2 is
// NFS4ERR_SEQ_MISORDERED, §18.46.3).
#[test]
fn fore_and_back_slot_tables_advance_independently() -> Result<()> {
    const SEQ_MISORDERED: u32 = 10063;
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut bindings)?;
    for serial in 1..=3 {
        assert_eq!(fore_sequence(&export, id, serial)?.0, 0);
    }
    let call = recall(&export, id, &mut bindings)?;
    assert_eq!(
        cb_sequence(&call)?.1[0],
        1,
        "fore traffic moved the callback slot"
    );
    answer(&export, id, &mut bindings, &call, 1)?;
    let call = recall(&export, id, &mut bindings)?;
    assert_eq!(cb_sequence(&call)?.1[0], 2, "one callback, one step");
    assert_eq!(
        fore_sequence(&export, id, 4)?.0,
        0,
        "a callback moved the fore slot"
    );
    assert_eq!(fore_sequence(&export, id, 2)?.0, SEQ_MISORDERED);
    Ok(())
}

// R-2, CB08. RFC 8881 §19.2.5: a client may answer a CB_COMPOUND with one of these
// statuses and a zero-length result array. The callback failed; the
// connection stays open and the serial is unchanged, so the next callback on
// the slot repeats sequenceid 1. Any other status with no results (OK, or one
// §19.2.5 does not list) is not a reply to the call the server made: the
// server refuses it.
#[test]
fn a_zero_result_error_reply_fails_the_call_but_keeps_the_connection() -> Result<()> {
    for status in [
        22, 10006, 10008, 10021, 10036, 10040, 10065, 10066, 10067, 10070,
    ] {
        let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
        bring_up(&export, id, &mut bindings)?;
        let call = recall(&export, id, &mut bindings)?;
        let mut out = Output::default();
        out.words(&[0, 0, 0, 0, status, 0, 0]);
        deliver(&export, &mut bindings, call.xid, &out.0)?;
        let again = recall(&export, id, &mut bindings)?;
        assert_eq!(
            cb_sequence(&again)?.1[0],
            1,
            "status {status}: serial moved"
        );
    }
    for status in [0, 10004, 10063] {
        let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
        bring_up(&export, id, &mut bindings)?;
        let call = recall(&export, id, &mut bindings)?;
        let mut out = Output::default();
        out.words(&[0, 0, 0, 0, status, 0, 0]);
        assert_eq!(
            deliver(&export, &mut bindings, call.xid, &out.0),
            Err(BAD_XDR),
            "status {status}"
        );
    }
    Ok(())
}

/// A CREATE_SESSION whose callback offer is `cb_program`, then `tail` (the
/// alternatives' count and bodies): the COMPOUND status.
fn create_with_offer(tail: &Output) -> Result<u32> {
    let f = Fixture::new()?;
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(&random::<8>()?)?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    f.export.exchange(&arg.0, &mut reply)?;
    let client = Input(&reply.0).quad()?;
    let mut x = Output::default();
    x.words(&[0, 1, 1, 43]);
    x.quad(client);
    x.words(&[1, 0]);
    for _ in 0..2 {
        x.words(&[0, 8192, 256, 0, 16, 1, 0]);
    }
    x.word(0x4000_0000);
    x.0.extend_from_slice(&tail.0);
    Ok(f.outcome(&x)?.0)
}

/// A CREATE_SESSION whose one callback alternative is RPCSEC_GSS with a
/// `handle_len`-byte gcbp_handle_from_server: the COMPOUND status.
fn create_with_gss_handle(handle_len: usize) -> Result<u32> {
    // One alternative: RPCSEC_GSS, rpc_gss_svc_integrity, the server-chosen
    // handle, the client-chosen handle.
    let mut tail = Output::default();
    tail.words(&[1, 6, 2]);
    tail.opaque(&vec![7; handle_len])?;
    tail.opaque(b"back")?;
    create_with_offer(&tail)
}

// RFC 8881 §18.36.3 carries the GSS handles as XDR opaques; RFC 5531 §8.2 bounds
// an opaque_auth body at 400 bytes, so a handle that cannot fit one is
// malformed (NFS4ERR_BADXDR, §16.2.3), and one that fits is not.
#[test]
fn an_oversized_gss_callback_handle_is_badxdr() -> Result<()> {
    const BADXDR: u32 = 10036;
    // 400 bytes of credential less the 16 of version, procedure, sequence and
    // service, less the 4-byte length of the opaque.
    const FITS: usize = 400 - 16 - 4;
    assert_ne!(create_with_gss_handle(FITS)?, BADXDR);
    assert_eq!(create_with_gss_handle(FITS + 1)?, BADXDR);
    assert_eq!(create_with_gss_handle(1 << 20)?, BADXDR);
    Ok(())
}

/// The size of the RPC message (without its record mark) the server writes
/// when it next flushes the back connection; zero when it writes nothing.
fn limit_word(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn written(bindings: &mut Bindings) -> Result<usize> {
    Ok(flush(bindings)?.len().saturating_sub(4))
}

// RFC 8881 §18.36.3: "ca_maxrequestsize: the maximum size of a COMPOUND or
// CB_COMPOUND request that will be sent" on the channel. So a CB_COMPOUND the
// server writes is never longer than the back channel's ca_maxrequestsize, and
// a callback that fits exactly is still sent. For each credential the size of
// the CB_COMPOUND is read from the wire on a roomy session; a session whose
// ca_maxrequestsize equals it gets the call, and one byte less gets none.
#[test]
fn a_cb_compound_is_sent_exactly_when_it_fits_the_back_channel_request_size() -> Result<()> {
    let long_host = [b'h'; 41];
    let credentials = [
        ("AUTH_NONE", none()),
        ("AUTH_SYS", sys(FIRST)?),
        ("AUTH_SYS with groups", sys_named(&long_host, &[7, 8, 9])?),
    ];
    for (label, alt) in credentials {
        let (export, id, mut bindings) = started(std::slice::from_ref(&alt))?;
        bring_up(&export, id, &mut bindings)?;
        restage(&export, id)?;
        let size = written(&mut bindings)?;
        assert!(size > 96, "{label}: a CB_COMPOUND is more than the minimum");
        for (limit, sent) in [(size, true), (size - 1, false)] {
            let (export, id, mut bindings) =
                started_sized(std::slice::from_ref(&alt), limit_word(limit))?;
            bring_up(&export, id, &mut bindings)?;
            restage(&export, id)?;
            assert_eq!(
                written(&mut bindings)? != 0,
                sent,
                "{label}: ca_maxrequestsize {limit} of a {size} byte call"
            );
        }
    }
    Ok(())
}

// RFC 8881 §18.36.3 as above, for the CB_NULL the server sends to establish
// the path: a probe longer than ca_maxrequestsize is never written, and one
// that fits exactly is. A long AUTH_SYS credential makes the probe longer
// than the 96 byte minimum back channel.
#[test]
fn a_cb_null_probe_is_sent_exactly_when_it_fits_the_back_channel_request_size() -> Result<()> {
    let alt = sys_named(&[b'm'; 200], &[1, 2, 3, 4])?;
    let (export, id, mut bindings) = started(std::slice::from_ref(&alt))?;
    export.bind(&mut bindings, id, crate::testing::BACK)?;
    let size = written(&mut bindings)?;
    assert!(size > 96, "the probe is more than the minimum: {size}");
    for (limit, sent) in [(size, true), (size - 1, false)] {
        let (export, id, mut bindings) =
            started_sized(std::slice::from_ref(&alt), limit_word(limit))?;
        export.bind(&mut bindings, id, crate::testing::BACK)?;
        assert_eq!(
            written(&mut bindings)? != 0,
            sent,
            "ca_maxrequestsize {limit} of a {size} byte probe"
        );
    }
    Ok(())
}

// RFC 8881 §19.1.3: "the server will use CB_NULL to confirm the existence of
// a path for RPCs from the server to client." Until the client answers the
// CB_NULL, the path is unconfirmed, so no CB_COMPOUND goes out on it even when
// a recall is wanted; once it answers, the recall follows.
#[test]
fn no_cb_compound_goes_out_before_the_cb_null_is_answered() -> Result<()> {
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    export.bind(&mut bindings, id, crate::testing::BACK)?;
    let probe = next_call(&mut bindings)?.ok_or(INVAL)?;
    restage(&export, id)?;
    assert_eq!(written(&mut bindings)?, 0, "recall on an unconfirmed path");
    let reply: Vec<u8> = [0u32; 4].iter().flat_map(|w| w.to_be_bytes()).collect();
    deliver(&export, &mut bindings, probe.xid, &reply)?;
    let call = next_call(&mut bindings)?.ok_or(INVAL)?;
    assert_eq!(call.procedure, CB_COMPOUND);
    Ok(())
}

// RFC 8881 §20.9.3: a request whose reply has not arrived stays the slot's
// pending request. Waking the worker again while the recall is outstanding
// writes nothing and does not forget the call: its reply is still the answer,
// so the next recall counts on to sequenceid 2.
#[test]
fn a_wakeup_while_a_recall_is_outstanding_does_not_forget_the_call() -> Result<()> {
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut bindings)?;
    let call = recall(&export, id, &mut bindings)?;
    wake(&export, id)?;
    assert_eq!(written(&mut bindings)?, 0, "a second call on the slot");
    answer(&export, id, &mut bindings, &call, 1)?;
    let next = recall(&export, id, &mut bindings)?;
    assert_eq!(cb_sequence(&next)?.1[0], 2, "sequenceid after the answer");
    Ok(())
}

/// SEQ4_STATUS_CB_PATH_DOWN and SEQ4_STATUS_CB_PATH_DOWN_SESSION
/// (RFC 8881 §18.46.3).
const CB_PATH_DOWN: u32 = 0x1;
const CB_PATH_DOWN_SESSION: u32 = 0x200;

/// What a client answers CB_NULL with: an accepted reply, empty verifier, SUCCESS.
fn null_reply() -> Vec<u8> {
    [0u32; 4].iter().flat_map(|w| w.to_be_bytes()).collect()
}

fn path_flags(export: &Export, id: SessionId, serial: u32) -> Result<u32> {
    Ok(fore_sequence(export, id, serial)?.1 & (CB_PATH_DOWN | CB_PATH_DOWN_SESSION))
}

// RFC 8881 §2.10.6.3: "If the requester is a server wanting to re-send a
// callback operation over the backchannel of a session ... The server can
// re-send the request over another connection that is bound to the same
// session's backchannel. If there is no such connection, the server MUST
// indicate that the session has no backchannel by setting the
// SEQ4_STATUS_CB_PATH_DOWN_SESSION flag bit in the response to the next
// SEQUENCE operation", and §2.10.3.1.1 reports an unavailable backchannel as
// SEQ4_STATUS_CB_PATH_DOWN. A recall that is on the wire when the connection
// closes is therefore reported, until a new connection is bound and answers
// its CB_NULL; the recall is then sent again, unchanged (the same sequenceid
// and operations, §20.9.3 "a retry").
#[test]
fn a_recall_in_flight_when_the_connection_closes_is_reported_then_resent() -> Result<()> {
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut bindings)?;
    assert_eq!(path_flags(&export, id, 1)?, 0, "a confirmed path");
    let sent = recall(&export, id, &mut bindings)?;
    drop(bindings);
    assert_eq!(
        path_flags(&export, id, 2)?,
        CB_PATH_DOWN | CB_PATH_DOWN_SESSION,
        "no connection is bound"
    );
    let mut rebound = Bindings::default();
    bring_up(&export, id, &mut rebound)?;
    let again = next_call(&mut rebound)?.ok_or(INVAL)?;
    assert_eq!(again.procedure, CB_COMPOUND, "the recall is re-sent");
    assert_eq!(again.args, sent.args, "unchanged");
    assert_eq!(path_flags(&export, id, 3)?, 0, "a confirmed path again");
    Ok(())
}

// RFC 5531 §9: a rejected call "was not executed" and its reply is no answer;
// RFC 8881 §2.10.3.1.1: when the backchannel is not available the server
// returns SEQ4_STATUS_CB_PATH_DOWN. A recall the client's RPC layer rejects
// (here AUTH_ERROR, AUTH_BADCRED) leaves the connection unconfirmed.
#[test]
fn a_rejected_recall_makes_the_path_unconfirmed() -> Result<()> {
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut bindings)?;
    assert_eq!(path_flags(&export, id, 1)?, 0);
    let call = recall(&export, id, &mut bindings)?;
    let denied: Vec<u8> = [1u32, 1, 1].iter().flat_map(|w| w.to_be_bytes()).collect();
    deliver(&export, &mut bindings, call.xid, &denied)?;
    // §18.46.3: the session has no operational backchannel while a callback
    // that applies to the session (CB_RECALL_SLOT) is waiting to be sent.
    assert_eq!(
        path_flags(&export, id, 2)?,
        CB_PATH_DOWN | CB_PATH_DOWN_SESSION
    );
    Ok(())
}

// RFC 8881 §18.46.3: SEQ4_STATUS_CB_PATH_DOWN_SESSION "indicates that the
// session has no operational backchannel", one reason being that "a callback
// operation that applies specifically to the session (e.g., CB_RECALL_SLOT)
// needs to be sent". A second connection that has been bound but whose CB_NULL
// is not answered is no operational backchannel: when the confirmed one
// closes while a recall is wanted, the bit is set, and it clears once the
// second answers.
#[test]
fn a_bound_but_unconfirmed_connection_is_no_operational_backchannel() -> Result<()> {
    let (export, id, mut first) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut first)?;
    let mut second = Bindings::default();
    export.bind(&mut second, id, crate::testing::BACK)?;
    let probe = next_call(&mut second)?.ok_or(INVAL)?;
    restage(&export, id)?;
    drop(first);
    assert_eq!(
        path_flags(&export, id, 1)? & CB_PATH_DOWN_SESSION,
        CB_PATH_DOWN_SESSION
    );
    deliver(&export, &mut second, probe.xid, &null_reply())?;
    assert_eq!(
        path_flags(&export, id, 2)?,
        0,
        "the second connection answered"
    );
    Ok(())
}

// RFC 8881 §19.1.3: "the server will use CB_NULL to confirm the existence of
// a path", so only an answer that is a successful reply to that CB_NULL
// confirms it: a rejected call or an accept_stat other than SUCCESS does not
// (RFC 5531 §9), and neither does a reply to a CB_NULL sent with parameters
// BACKCHANNEL_CTL has since replaced (§18.33.3), however valid it is.
#[test]
fn only_a_successful_reply_to_the_current_cb_null_confirms_the_path() -> Result<()> {
    let prog_unavail = [0u32, 0, 0, 1];
    let rejected = [1u32, 1, 1];
    let words = |w: &[u32]| -> Vec<u8> { w.iter().flat_map(|x| x.to_be_bytes()).collect() };
    for bad in [words(&prog_unavail), words(&rejected)] {
        let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
        export.bind(&mut bindings, id, crate::testing::BACK)?;
        let probe = next_call(&mut bindings)?.ok_or(INVAL)?;
        deliver(&export, &mut bindings, probe.xid, &bad)?;
        assert_eq!(
            path_flags(&export, id, 1)? & CB_PATH_DOWN,
            CB_PATH_DOWN,
            "{bad:?}"
        );
    }
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    export.bind(&mut bindings, id, crate::testing::BACK)?;
    let stale = next_call(&mut bindings)?.ok_or(INVAL)?;
    backchannel_ctl(&export, id, &offer(&[sys(SECOND)?])?)?;
    deliver(&export, &mut bindings, stale.xid, &null_reply())?;
    assert_eq!(
        path_flags(&export, id, 2)? & CB_PATH_DOWN,
        CB_PATH_DOWN,
        "stale probe"
    );
    Ok(())
}

// RFC 5531 §8.2: authsys_parms carries "unsigned int gids<16>", so an AUTH_SYS
// callback credential with 16 groups is well formed and one with 17 is
// malformed XDR (NFS4ERR_BADXDR, RFC 8881 §15.1.1.1). The offer itself holds up
// to 16 alternatives (the documented limit of this server); a longer one is
// refused.
#[test]
fn a_callback_offer_takes_16_alternatives_and_16_groups_and_no_more() -> Result<()> {
    const BADXDR: u32 = 10036;
    let sys_with = |groups: u32| -> Result<Output> {
        let mut tail = Output::default();
        tail.words(&[1, 1, 13]);
        tail.opaque(b"host")?;
        tail.words(&[1, 2, groups]);
        tail.words(&vec![5; groups as usize]);
        Ok(tail)
    };
    assert_eq!(create_with_offer(&sys_with(16)?)?, 0, "16 groups");
    assert_eq!(create_with_offer(&sys_with(17)?)?, BADXDR, "17 groups");
    for (count, accepted) in [(16u32, true), (17, false)] {
        let mut tail = Output::default();
        tail.word(count);
        tail.words(&vec![0; count as usize]);
        let status = create_with_offer(&tail)?;
        assert_eq!(status == 0, accepted, "{count} alternatives: {status}");
    }
    Ok(())
}

/// One fore-channel SEQUENCE on slot 0 (RFC 8881 §18.46) naming `highest` as
/// `sa_highestslot`: the COMPOUND status, `sr_highest_slotid` and
/// `sr_target_highest_slotid`.
fn fore_slots(
    export: &Export,
    id: SessionId,
    serial: u32,
    highest: u32,
) -> Result<(u32, u32, u32)> {
    fore_slots_with(export, id, serial, highest, &[])
}

/// `fore_slots` in a COMPOUND that also carries `others` (argument-less
/// operations after the SEQUENCE).
fn fore_slots_with(
    export: &Export,
    id: SessionId,
    serial: u32,
    highest: u32,
    others: &[u32],
) -> Result<(u32, u32, u32)> {
    let mut call = Output::default();
    call.words(&[
        0,
        1,
        1 + u32::try_from(others.len()).map_err(|_| INVAL)?,
        53,
    ]);
    call.0.extend_from_slice(&id);
    call.words(&[serial, 0, highest, 0]);
    call.words(others);
    let mut reply = Output(vec![0; 28]);
    crate::nfs::compound(
        &mut Input(&call.0),
        &mut reply,
        export,
        &mut crate::nfs::Call::new(call.0.len() + 64, &mut Bindings::default()),
    )?;
    // SEQUENCE writes its own result words and nothing before them: the RPC
    // header ahead of the COMPOUND reply is the caller's.
    assert!(
        reply.0.get(..28).is_some_and(|h| h.iter().all(|b| *b == 0)),
        "RPC header written"
    );
    let mut x = Input(reply.0.get(28..).ok_or(BAD_XDR)?);
    let status = x.word()?;
    if status != 0 {
        return Ok((status, 0, 0));
    }
    // tag, resarray count, opcode, op status, sessionid, seqid, slotid.
    x.take(4 + 4 + 4 + 4 + 16 + 4 + 4)?;
    Ok((status, x.word()?, x.word()?))
}

// RFC 8881 §20.8.3: "CB_RECALL_SLOT specifies rsa_target_highest_slotid, the
// value of the target highest slot ID the server wants for the session. The
// client MUST then progress toward reducing the session's highest slot ID to
// the target value", by "a single COMPOUND consisting of a single SEQUENCE
// operation, with the sa_highestslot field set to rsa_target_highest_slotid".
// A server whose replay space is spent (§18.36.3: a CREATE_SESSION it cannot
// grant fails) recalls slots of a session that has them, asks for fewer than
// it granted, and once the client has done so the space is free: the refused
// client's next CREATE_SESSION succeeds.
#[test]
fn a_refused_create_session_recalls_slots_and_the_reduced_session_frees_them() -> Result<()> {
    const GRANTED: u32 = 8;
    // A session of this many slots fits in what the recall of half frees.
    const FITS_AFTER: u32 = 3;
    let (export, id, mut bindings) = started_scarce(&[sys(FIRST)?], GRANTED)?;
    bring_up(&export, id, &mut bindings)?;
    let other = new_client(&export, b"other")?;
    // An operator sees the exhaustion: the refusal is counted
    // (`session_space_refused`) while the wire reply stays NO_SPACE.
    let refused = export.core.backchannels.refusals();
    assert_eq!(create_again(&export, other, 1, GRANTED), Err(NO_SPACE));
    assert_eq!(export.core.backchannels.refusals(), refused + 1);
    let call = next_call(&mut bindings)?.ok_or(INVAL)?;
    assert_eq!(call.procedure, CB_COMPOUND);
    let (_, _, rest) = cb_sequence(&call)?;
    assert_eq!(rest.first().copied(), Some(OP_CB_RECALL_SLOT));
    let target = rest.get(1).copied().ok_or(INVAL)?;
    assert!(target < GRANTED - 1, "a target of {target} reduces nothing");
    answer(&export, id, &mut bindings, &call, 1)?;
    // The client's reducing SEQUENCEs; the second shows the slots are given up.
    let mut reply = (0, 0, 0);
    for serial in 1..=2 {
        reply = fore_slots(&export, id, serial, target)?;
        assert_eq!(reply.0, 0, "SEQUENCE {serial}");
    }
    assert_eq!((reply.1, reply.2), (target, target), "the reduced window");
    assert!(
        create_again(&export, other, 2, FITS_AFTER).is_ok(),
        "freed slots"
    );
    Ok(())
}

// RFC 8881 §20.8.3: "CB_RECALL_SLOT ... is the operation by which the server
// reduces the number of slots" and §20.9.3 / §2.10.6.3: a callback is sent
// only on a session whose back channel can carry it: the path is confirmed
// (§19.1.3), and "csa_back_chan_attrs" give room for CB_SEQUENCE plus one
// operation (ca_maxoperations at least 2) and its reply (ca_maxresponsesize
// at least 84 bytes of CB_SEQUENCE and CB_RECALL_SLOT results). When a
// CREATE_SESSION fails for want of space, the recall goes to a session that
// can carry it, however much larger the unfit one is.
#[test]
fn a_slot_recall_goes_to_a_session_that_can_carry_it_and_to_the_one_with_the_most_to_give()
-> Result<()> {
    // (back-channel operations, response bytes, answers CB_NULL)
    for (ops, response, up, name) in [
        (1, 8192, true, "one operation"),
        (128, 83, true, "83 reply bytes"),
        (128, 8192, false, "unconfirmed path"),
    ] {
        let export = space_export(session_bytes(8) + session_bytes(6))?;
        let big = create_shaped(&export, new_client(&export, b"big")?, 8, response, ops)?;
        let small = create_shaped(&export, new_client(&export, b"small")?, 6, 8192, 128)?;
        let (mut big_wire, mut small_wire) = (Bindings::default(), Bindings::default());
        if up {
            bring_up(&export, big, &mut big_wire)?;
        } else {
            export.bind(&mut big_wire, big, crate::testing::BACK)?;
            // The CB_NULL probe goes unanswered.
            assert_eq!(
                next_call(&mut big_wire)?.map(|c| c.procedure),
                Some(CB_NULL)
            );
        }
        bring_up(&export, small, &mut small_wire)?;
        let third = new_client(&export, b"third")?;
        assert_eq!(create_again(&export, third, 1, 8), Err(NO_SPACE), "{name}");
        assert!(next_call(&mut big_wire)?.is_none(), "{name}: unfit session");
        let call = next_call(&mut small_wire)?.ok_or(INVAL)?;
        let (_, _, rest) = cb_sequence(&call)?;
        assert_eq!(rest.first().copied(), Some(OP_CB_RECALL_SLOT), "{name}");
    }
    // The smallest back channel that suffices: two operations, 84 bytes.
    let export = scarce_export(8)?;
    let only = create_shaped(&export, new_client(&export, b"only")?, 8, 84, 2)?;
    let mut wire = Bindings::default();
    bring_up(&export, only, &mut wire)?;
    let other = new_client(&export, b"other")?;
    assert_eq!(create_again(&export, other, 1, 8), Err(NO_SPACE));
    let call = next_call(&mut wire)?.ok_or(INVAL)?;
    assert_eq!(
        cb_sequence(&call)?.2.first().copied(),
        Some(OP_CB_RECALL_SLOT)
    );
    // Of two sessions that can both carry it, the one that gives the most.
    let export = space_export(session_bytes(8) + session_bytes(6))?;
    let large = create_shaped(&export, new_client(&export, b"large")?, 8, 8192, 128)?;
    let little = create_shaped(&export, new_client(&export, b"little")?, 6, 8192, 128)?;
    let (mut large_wire, mut little_wire) = (Bindings::default(), Bindings::default());
    bring_up(&export, large, &mut large_wire)?;
    bring_up(&export, little, &mut little_wire)?;
    let third = new_client(&export, b"third")?;
    assert_eq!(create_again(&export, third, 1, 8), Err(NO_SPACE));
    assert!(next_call(&mut little_wire)?.is_none(), "the smaller window");
    let call = next_call(&mut large_wire)?.ok_or(INVAL)?;
    assert_eq!(
        cb_sequence(&call)?.2.first().copied(),
        Some(OP_CB_RECALL_SLOT)
    );
    Ok(())
}

// RFC 8881 §20.8.3: "CB_RECALL_SLOT is the operation by which the server
// reduces the number of slots", and a server that cannot grant a new session
// asks for slots back so that it can: the recall goes to the session whose
// reduction frees the most replay space. A reduction keeps the lower half of
// the slots, and every slot reserves the same space whatever its channel's
// request and cached reply sizes, so it is the one with the most to give up.
#[test]
fn a_slot_recall_goes_to_the_session_whose_reduction_frees_the_most_bytes() -> Result<()> {
    // (slots, request bytes, cached reply bytes)
    let pairs = [
        ((4, 2048, 1024), (3, 4096, 256)),
        ((8, 256, 256), (6, 8192, 2128)),
    ];
    for (big, small) in pairs {
        let export = space_export(session_bytes(big.0) + session_bytes(small.0))?;
        let (many, few) = (new_client(&export, b"many")?, new_client(&export, b"few")?);
        let big = create_fore(&export, many, big.0, big.1, big.2)?;
        let small = create_fore(&export, few, small.0, small.1, small.2)?;
        let (mut big_wire, mut small_wire) = (Bindings::default(), Bindings::default());
        bring_up(&export, big, &mut big_wire)?;
        bring_up(&export, small, &mut small_wire)?;
        let third = new_client(&export, b"third")?;
        assert_eq!(create_fore(&export, third, 1, 256, 256), Err(NO_SPACE));
        assert!(
            next_call(&mut small_wire)?.is_none(),
            "the lesser reduction"
        );
        let call = next_call(&mut big_wire)?.ok_or(INVAL)?;
        assert_eq!(
            cb_sequence(&call)?.2.first().copied(),
            Some(OP_CB_RECALL_SLOT)
        );
    }
    Ok(())
}

// RFC 8881 §20.8.3: "The client MUST then progress toward reducing the
// session's highest slot ID to the target value", "by sending a single
// COMPOUND consisting of a single SEQUENCE operation, with the sa_highestslot
// field set to rsa_target_highest_slotid". A SEQUENCE that carries other
// operations is not that report, so the server keeps the grant until the solo
// one arrives.
#[test]
fn only_a_solo_sequence_at_the_target_lets_the_server_lower_the_grant() -> Result<()> {
    const GRANTED: u32 = 8;
    const PUTROOTFH: u32 = 24;
    let (export, id, mut bindings) = started_scarce(&[sys(FIRST)?], GRANTED)?;
    bring_up(&export, id, &mut bindings)?;
    let other = new_client(&export, b"other")?;
    assert_eq!(create_again(&export, other, 1, GRANTED), Err(NO_SPACE));
    let call = next_call(&mut bindings)?.ok_or(INVAL)?;
    let target = cb_sequence(&call)?.2.get(1).copied().ok_or(INVAL)?;
    answer(&export, id, &mut bindings, &call, 1)?;
    let (status, highest, announced) = fore_slots_with(&export, id, 1, target, &[PUTROOTFH])?;
    assert_eq!((status, highest, announced), (0, GRANTED - 1, target));
    let mut reply = (0, 0, 0);
    for serial in 2..=3 {
        reply = fore_slots(&export, id, serial, target)?;
        assert_eq!(reply.0, 0, "SEQUENCE {serial}");
    }
    assert_eq!((reply.1, reply.2), (target, target), "the solo report");
    Ok(())
}

// RFC 8881 §20.8.3: the client reports the target by a solo SEQUENCE, and
// "the client MUST then progress toward reducing" its use; once it has, the
// server's replay space is free (§18.36.3). A client's next requests are
// ordinary multi-operation COMPOUNDs, and the one after the report, in the same
// slot, is what proves it saw the reduced grant: it must free the slots without
// waiting for a second solo SEQUENCE.
#[test]
fn a_multi_op_compound_after_the_solo_report_frees_the_recalled_slots() -> Result<()> {
    const GRANTED: u32 = 8;
    const FITS_AFTER: u32 = 3;
    const PUTROOTFH: u32 = 24;
    let (export, id, mut bindings) = started_scarce(&[sys(FIRST)?], GRANTED)?;
    bring_up(&export, id, &mut bindings)?;
    let other = new_client(&export, b"other")?;
    assert_eq!(create_again(&export, other, 1, GRANTED), Err(NO_SPACE));
    let call = next_call(&mut bindings)?.ok_or(INVAL)?;
    let target = cb_sequence(&call)?.2.get(1).copied().ok_or(INVAL)?;
    answer(&export, id, &mut bindings, &call, 1)?;
    assert_eq!(fore_slots(&export, id, 1, target)?.0, 0, "the solo report");
    let reply = fore_slots_with(&export, id, 2, target, &[PUTROOTFH])?;
    assert_eq!(reply.0, 0, "the multi-op COMPOUND");
    assert!(
        create_again(&export, other, 2, FITS_AFTER).is_ok(),
        "freed slots"
    );
    Ok(())
}

// RFC 8881 §20.9.3: "when the server receives the CB_SEQUENCE reply, renew the
// lease of state related to the client ID" (§8.3: a callback that executed
// proves the client is alive). A reply of a CB_COMPOUND that did not execute
// its CB_SEQUENCE (a failed CB_SEQUENCE, an RPC rejection) does not. The
// lease is aged 30 s; a failed reply leaves it, an executed one renews it.
#[test]
fn only_an_executed_callback_reply_renews_the_clients_lease() -> Result<()> {
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut bindings)?;
    export.core.freeze_for_test();
    export.core.run_to_for_test(30);
    let aged = lease_renewed(&export, id, Some(0))?;
    let call = recall(&export, id, &mut bindings)?;
    // CB_COMPOUND status and CB_SEQUENCE result: NFS4ERR_SEQ_MISORDERED.
    let failed: Vec<u8> = [0u32, 0, 0, 0, 10063, 0, 1, 11, 10063]
        .iter()
        .flat_map(|w| w.to_be_bytes())
        .collect();
    deliver(&export, &mut bindings, call.xid, &failed)?;
    assert_eq!(lease_renewed(&export, id, None)?, aged, "a failed callback");
    let call = recall(&export, id, &mut bindings)?;
    answer(&export, id, &mut bindings, &call, 1)?;
    assert!(lease_renewed(&export, id, None)? > aged, "an executed one");
    Ok(())
}

// RFC 8881 §20.8.3: a slot recall asks a client to "progress toward reducing
// the session's highest slot ID", and a session of one slot (highest slot ID
// 0) has none to give up: a refused CREATE_SESSION never recalls from it,
// however much it holds. A session of two slots can be asked.
#[test]
fn a_session_with_a_single_slot_is_never_asked_to_give_one_up() -> Result<()> {
    for (slots, asked) in [(1, false), (2, true)] {
        let export = space_export(session_bytes(slots))?;
        let held = create_fore(&export, new_client(&export, b"held")?, slots, 8192, 2128)?;
        let mut wire = Bindings::default();
        bring_up(&export, held, &mut wire)?;
        let other = new_client(&export, b"other")?;
        assert_eq!(create_fore(&export, other, 1, 69632, 2128), Err(NO_SPACE));
        assert_eq!(next_call(&mut wire)?.is_some(), asked, "{slots} slots");
    }
    Ok(())
}

// RFC 8881 §20.8.3: of sessions that each free the same replay space by a
// reduction, the server recalls from one of them, and which one is decided,
// not left to chance: the lowest session ID.
#[test]
fn of_two_sessions_that_give_back_the_same_the_lower_session_id_is_asked() -> Result<()> {
    let export = space_export(2 * session_bytes(2))?;
    let first = create_fore(&export, new_client(&export, b"first")?, 2, 2048, 1024)?;
    let second = create_fore(&export, new_client(&export, b"second")?, 2, 2048, 1024)?;
    let (mut first_wire, mut second_wire) = (Bindings::default(), Bindings::default());
    bring_up(&export, first, &mut first_wire)?;
    bring_up(&export, second, &mut second_wire)?;
    let third = new_client(&export, b"third")?;
    assert_eq!(create_fore(&export, third, 1, 69632, 2128), Err(NO_SPACE));
    let (asked, skipped) = if first < second {
        (&mut first_wire, &mut second_wire)
    } else {
        (&mut second_wire, &mut first_wire)
    };
    assert!(next_call(skipped)?.is_none(), "the higher session ID");
    assert!(next_call(asked)?.is_some(), "the lower session ID");
    Ok(())
}

// Hot path of SEQUENCE (RFC 8881 §18.46): a request on a session with no slot
// recall under way is answered from the atomic window alone; it must not wait
// on the mutex that the callback path holds while it sends and receives.
#[test]
fn a_sequence_without_a_recall_under_way_does_not_wait_on_the_callback_path() -> Result<()> {
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut bindings)?;
    let (answered, reply) = run_while_routes_held(&export, id, || fore_slots(&export, id, 1, 0))?;
    assert!(answered, "SEQUENCE waited on the callback routes");
    assert_eq!(reply?.0, 0);
    Ok(())
}

// RFC 8881 §20.8.3: "The client MUST then progress toward reducing the
// session's highest slot ID to the target value", by a solo SEQUENCE; any other
// COMPOUND is ordinary traffic and §2.10.6.3 says nothing that lets it wait on
// a callback. While a CB_RECALL_SLOT is in flight (sent, no reply yet) the
// callback path takes the routes mutex to build and to parse each callback, so
// a multi-op COMPOUND at or below the target must be answered without taking
// it. The callback path's hold is simulated by holding the mutex itself.
#[test]
fn a_compound_during_a_slot_recall_does_not_wait_for_the_reply() -> Result<()> {
    const GRANTED: u32 = 8;
    const PUTROOTFH: u32 = 24;
    let (export, id, mut bindings) = started_scarce(&[sys(FIRST)?], GRANTED)?;
    bring_up(&export, id, &mut bindings)?;
    let other = new_client(&export, b"other")?;
    assert_eq!(create_again(&export, other, 1, GRANTED), Err(NO_SPACE));
    let call = next_call(&mut bindings)?.ok_or(INVAL)?;
    let target = cb_sequence(&call)?.2.get(1).copied().ok_or(INVAL)?;
    let (answered, reply) = run_while_routes_held(&export, id, || {
        fore_slots_with(&export, id, 1, target, &[PUTROOTFH])
    })?;
    assert!(
        answered,
        "a COMPOUND waited for the slot recall's callback reply"
    );
    assert_eq!(reply?.0, 0);
    Ok(())
}

/// A connected pair of loopback streams: the server's end of a back
/// connection and the client's.
fn stream_pair() -> Result<(std::net::TcpStream, std::net::TcpStream)> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let client = std::net::TcpStream::connect(listener.local_addr()?)?;
    let (server, _) = listener.accept()?;
    Ok((server, client))
}

// RFC 8881 §20.8.3 and §2.10.3.1: a recall for a session must go out on its
// back connection when the server wants it, not when the client next speaks.
// The thread that owns the connection sleeps in poll on its socket and its
// wakeup, with an eventfd or, under descriptor pressure, without one; a wakeup
// from another thread ends that sleep long before the idle limit, and with
// "not the socket", so the owner flushes instead of reading. Data from the
// client ends the same sleep with "the socket". Only a real socket and a real
// poll sleep show it: no COMPOUND from a client can wake the owner of an idle
// back connection.
#[test]
fn a_wakeup_or_data_ends_the_sleep_of_the_back_connection_owner() -> Result<()> {
    use crate::rpc::stream::{Inbound, socket::Socket};
    for with_fd in [true, false] {
        let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
        let (server, mut client) = stream_pair()?;
        let socket = std::sync::Arc::new(Socket::new(server, false));
        // A wakeup that never arrives ends the wait with an error.
        socket.configure(std::time::Duration::from_secs(10))?;
        let (read, _replies) = if with_fd {
            crate::rpc::stream::split(socket)
        } else {
            crate::rpc::stream::split_without_wake_descriptor(socket)
        };
        let mut reader = std::io::BufReader::new(read);
        bindings.back.share_wake(reader.get_ref().wake());
        export.bind(&mut bindings, id, crate::testing::BACK)?;
        flush(&mut bindings)?;
        let returned = wake_after(&export, id, std::time::Duration::from_millis(300))?;
        let readable = reader.next_record(&bindings)?;
        assert!(
            matches!(
                returned.recv_timeout(std::time::Duration::from_secs(10)),
                Ok(Ok(()))
            ),
            "the wakeup call did not return (eventfd {with_fd})"
        );
        assert!(!readable, "a wakeup is not the socket (eventfd {with_fd})");
        // The owner flushes what the wakeup was for, then sleeps again.
        flush(&mut bindings)?;
        std::io::Write::write_all(&mut client, &[1])?;
        assert!(
            reader.next_record(&bindings)?,
            "data is the socket ({with_fd})"
        );
    }
    // A peer that sends nothing for the idle limit is closed. That is no
    // failure of the connection, and what ends the reader says what it is.
    let (server, _client) = stream_pair()?;
    let socket = std::sync::Arc::new(Socket::new(server, false));
    socket.configure(std::time::Duration::from_millis(50))?;
    let (mut read, _replies) = crate::rpc::stream::split(socket);
    let end = std::io::Read::read(&mut read, &mut [0]).map_err(|e| e.to_string());
    assert_eq!(
        end,
        Err("closed an idle connection: nothing received for 50ms".into())
    );
    Ok(())
}

// The wakeup descriptor never reaches a child process and never blocks the
// thread that notifies (open(2) O_CLOEXEC, O_NONBLOCK); a session carried once
// is carried once, and a session whose last reference was dropped does not stay
// on the connection's list.
#[test]
fn a_back_connection_keeps_one_close_on_exec_wakeup_and_forgets_dead_sessions() -> Result<()> {
    use rustix::fs::{OFlags, fcntl_getfl};
    use rustix::io::{FdFlags, fcntl_getfd};
    let (export, id, mut bindings) = started(&[none()])?;
    export.bind(&mut bindings, id, crate::testing::BACK)?;
    {
        let fd = bindings.back.wake_descriptor().ok_or(INVAL)?;
        assert!(fcntl_getfd(fd)?.contains(FdFlags::CLOEXEC));
        assert!(fcntl_getfl(fd)?.contains(OFlags::NONBLOCK));
    }
    export.bind(&mut bindings, id, crate::testing::BACK)?;
    assert_eq!(bindings.back.carried(), 1, "one link for one session");
    drop(export);
    let (export, id, _) = started(&[none()])?;
    export.bind(&mut bindings, id, crate::testing::BACK)?;
    assert_eq!(
        bindings.back.carried(),
        1,
        "the dead session's link is gone"
    );
    Ok(())
}

// RFC 8881 §20.9.3 and §20.1: a CB_COMPOUND that fails stops at the failed
// operation, and its status is that operation's. A CB_SEQUENCE that fails is
// therefore the only result and carries the status of the COMPOUND; a reply
// with two results after it, or with another COMPOUND status, is not a reply
// to this call. It must not make the server believe its sequence ID is lost
// (SEQ4_STATUS_BACKCHANNEL_FAULT, §18.46.3), which a well-formed
// NFS4ERR_SEQ_MISORDERED reply does.
#[test]
fn a_failed_cb_sequence_result_is_the_only_one_and_names_the_compounds_status() -> Result<()> {
    const BACKCHANNEL_FAULT: u32 = 0x400;
    const SEQ_MISORDERED: u32 = 10063;
    for (name, fields) in [
        (
            "two results",
            [
                0,
                0,
                0,
                0,
                SEQ_MISORDERED,
                0,
                2,
                OP_CB_SEQUENCE,
                SEQ_MISORDERED,
            ],
        ),
        (
            "another COMPOUND status",
            [0, 0, 0, 0, 10069, 0, 1, OP_CB_SEQUENCE, SEQ_MISORDERED],
        ),
        (
            "well formed",
            [
                0,
                0,
                0,
                0,
                SEQ_MISORDERED,
                0,
                1,
                OP_CB_SEQUENCE,
                SEQ_MISORDERED,
            ],
        ),
    ] {
        let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
        bring_up(&export, id, &mut bindings)?;
        let call = recall(&export, id, &mut bindings)?;
        let mut out = Output::default();
        out.words(&fields);
        let _ = deliver(&export, &mut bindings, call.xid, &out.0);
        let (status, flags) = fore_sequence(&export, id, 1)?;
        assert_eq!(status, 0, "{name}");
        let faulted = flags & BACKCHANNEL_FAULT != 0;
        assert_eq!(faulted, name == "well formed", "{name}");
    }
    Ok(())
}

// Row DS7: DESTROY_SESSION while a CB_COMPOUND of the session is unanswered.
// The server may destroy it anyway, or refuse for one of the two backchannel
// reasons and then keep the session.
//= rfc8881.txt#section-18.37.3
//= type=test
//# If there is a backchannel on the session and the server has
//# outstanding CB_COMPOUND operations for the session which have not
//# been replied to, then the server MAY refuse to destroy the session
//# and return an error.
#[test]
fn ds7_destroy_with_a_callback_outstanding_refuses_only_for_the_backchannel() -> Result<()> {
    const CB_PATH_DOWN_ERROR: u32 = 10_048;
    const BACK_CHAN_BUSY: u32 = 10_057;
    let (export, id, mut bindings) = started(&[sys(FIRST)?])?;
    bring_up(&export, id, &mut bindings)?;
    let _unanswered = recall(&export, id, &mut bindings)?;
    let mut call = Output::default();
    call.words(&[0, 1, 1, 44]);
    call.0.extend_from_slice(&id);
    let mut reply = Output(vec![0; 28]);
    crate::nfs::compound(
        &mut Input(&call.0),
        &mut reply,
        &export,
        &mut crate::nfs::Call::new(call.0.len() + 64, &mut bindings),
    )?;
    let status = Input(reply.0.get(28..).ok_or(BAD_XDR)?).word()?;
    let after = fore_sequence(&export, id, 1)?.0;
    assert!(
        [0, CB_PATH_DOWN_ERROR, BACK_CHAN_BUSY].contains(&status),
        "DESTROY_SESSION: {status}"
    );
    // Destroyed, or refused and kept.
    let want = if status == 0 {
        crate::status::BAD_SESSION.0
    } else {
        0
    };
    assert_eq!(after, want, "SEQUENCE after DESTROY_SESSION: {status}");
    Ok(())
}
