//! Session-level operations inside a SEQUENCE-led COMPOUND (RFC 8881 §18.34, §18.35).
use crate::wire::{Client, Dec, Enc, Res, nfs};

const BIND_CONN_TO_SESSION: u32 = 41;
const NOT_ONLY_OP: u32 = 10081;
const CDFC4_FORE: u32 = 1;

// RFC 8881 §18.35.3: "EXCHANGE_ID MAY be sent in a COMPOUND procedure that
// starts with SEQUENCE." A repeat of the confirmed client's own EXCHANGE_ID
// (same verifier and owner, §18.35.4 case 2: "the client ID ... is returned")
// names the same client ID.
#[test]
fn s1_exchange_id_after_sequence_returns_the_same_client_id() -> Res<()> {
    let mut c = Client::with_owner(2, b"mk-exchange")?;
    let mut ops = Enc::default();
    ops.word(nfs::EXCHANGE_ID)
        .quad(c.exchange_verifier)
        .opaque(b"mk-exchange")
        .words(&[0, 0, 0]);
    let done = c.run(&ops, 1)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::EXCHANGE_ID)?;
    assert_eq!(d.quad()?, c.clientid);
    Ok(())
}

// RFC 8881 §18.34.3: BIND_CONN_TO_SESSION "MUST be the only operation in the
// COMPOUND procedure", and §15.1.3.3: NFS4ERR_NOT_ONLY_OP "results when that
// constraint is not met".
#[test]
fn s2_bind_conn_to_session_after_sequence_is_not_only_op() -> Res<()> {
    let mut c = Client::new(2)?;
    let mut ops = Enc::default();
    ops.word(BIND_CONN_TO_SESSION)
        .fixed(&c.session)
        .words(&[CDFC4_FORE, 0]);
    let done = c.run(&ops, 1)?;
    let mut d = Dec(&done.rest);
    assert_eq!(d.op(BIND_CONN_TO_SESSION)?, NOT_ONLY_OP);
    Ok(())
}
