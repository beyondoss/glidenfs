//! Callback-channel rules of RFC 8881 §§19.2.3 and 20.9.3, checked against the
//! calls the server writes on a bound back connection (the substitute client
//! of `session::callback::credentials`). Every expectation comes from the RFC
//! text quoted at the test, written before the server code was read.
use super::*;
use crate::session::SessionId;
use crate::session::callback_client::{
    CB_COMPOUND, Call, FIRST, OP_CB_RECALL_SLOT, OP_CB_SEQUENCE, answer, bring_up, deliver,
    next_call, recall, restage, started, sys,
};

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

/// A CREATE_SESSION whose one callback alternative is RPCSEC_GSS with a
/// `handle_len`-byte gcbp_handle_from_server: the COMPOUND status.
fn create_with_gss_handle(handle_len: usize) -> Result<u32> {
    let f = Fixture::new()?;
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(&random::<8>()?)?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    f.export
        .sessions
        .exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
    let client = Input(&reply.0).quad()?;
    let mut x = Output::default();
    x.words(&[0, 1, 1, 43]);
    x.quad(client);
    x.words(&[1, 0]);
    for _ in 0..2 {
        x.words(&[0, 8192, 256, 0, 16, 1, 0]);
    }
    // cb_program, one alternative: RPCSEC_GSS, rpc_gss_svc_integrity, the
    // server-chosen handle, the client-chosen handle.
    x.words(&[0x4000_0000, 1, 6, 2]);
    x.opaque(&vec![7; handle_len])?;
    x.opaque(b"back")?;
    Ok(f.outcome(&x)?.0)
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
