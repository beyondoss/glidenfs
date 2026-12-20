//! RED test for rows CL10 and SP2 (SP4_MACH_CRED), from the session decision
//! that EXCHANGE_ID applies to a state-protection offer.
use super::*;

// RFC 8881 §18.35.3: "If spa_how is SP4_MACH_CRED, then the client MUST send
// the EXCHANGE_ID operation with RPCSEC_GSS as the security flavor, and with a
// service of RPC_GSS_SVC_INTEGRITY or RPC_GSS_SVC_PRIVACY. ... The server MUST
// note the principal the EXCHANGE_ID operation was sent with, and the GSS
// mechanism used. These notes collectively comprise the machine credential."
// The EXCHANGE_ID row of §15.2 has no NFS4ERR_NOTSUPP. On an export that does
// authenticate with RPCSEC_GSS integrity, an SP4_MACH_CRED offer is therefore
// accepted, not refused. (`integrity` is true when the export's RPCSEC_GSS
// integrity service is on.)
#[test]
fn a_machine_credential_offer_on_an_integrity_export_is_accepted() -> Result<()> {
    let mut offer = Output::default();
    // spa_how SP4_MACH_CRED, then spo_must_enforce and spo_must_allow bitmap4.
    offer.words(&[1, 2, 0, 1 << 11, 1, 0]);
    let mut x = Input(&offer.0);
    let protection = StateProtection::read(&mut x)?;
    x.end()?;
    assert_eq!(protection.validate(true), Ok(()));
    Ok(())
}
