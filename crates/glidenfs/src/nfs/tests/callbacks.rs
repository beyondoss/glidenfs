//! Callback-channel rules of RFC 8881 §§19.2.3 and 20.9.3, checked against the
//! calls the server writes on a bound back connection (the substitute client
//! of `session::callback::credentials`). Every expectation comes from the RFC
//! text quoted at the test, written before the server code was read.
use super::*;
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
