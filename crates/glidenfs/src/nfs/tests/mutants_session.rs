//! Tests written to kill mutants of `session.rs`. Expectations come from the
//! quoted text, not from the code under test.
use super::*;

// RFC 8881 §18.35.3: "eir_server_owner ... so_major_id" and "eir_server_scope"
// name the server instance; an export that has an identity of its own
// (recovery mode: the identity derived from its key) reports that one in both,
// so two exports are never mistaken for one server. The identity set on the
// export is the identity the client reads back.
#[test]
fn the_exchange_id_reply_names_the_identity_set_on_the_export() -> Result<()> {
    const IDENTITY: [u8; 18] = [0x42; 18];
    let mut f = Fixture::new()?;
    f.export_mut()?.owner = IDENTITY;
    let mut arg = Output::default();
    arg.quad(7);
    arg.opaque(b"owner")?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    f.export.exchange(&arg.0, &mut reply)?;
    let found = reply
        .0
        .windows(IDENTITY.len())
        .filter(|w| *w == IDENTITY)
        .count();
    assert_eq!(found, 2, "so_major_id and eir_server_scope");
    Ok(())
}
