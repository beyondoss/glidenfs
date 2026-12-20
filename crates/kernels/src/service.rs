//! Which RPCSEC_GSS service an export accepts (RFC 2203 §5, RFC 8881 §§2.2.1.1.1.1, 2.6.3.1).
//!
//! A server must implement all three Kerberos V5 services, krb5 (authentication
//! only), krb5i (integrity) and krb5p (privacy), but each export chooses which
//! it accepts. A call made under a service the export refuses is not an RPC
//! error: session operations still work, and every operation that sets the
//! current filehandle answers NFS4ERR_WRONGSEC unless SECINFO or
//! SECINFO_NO_NAME follows, which lists exactly the accepted services.
//! The default accepts integrity and privacy and refuses authentication only.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// RFC 2203 §5: rpc_gss_svc_none (krb5).
pub const NONE: u32 = 1;
/// RFC 2203 §5: rpc_gss_svc_integrity (krb5i).
pub const INTEGRITY: u32 = 2;
/// RFC 2203 §5: rpc_gss_svc_privacy (krb5p).
pub const PRIVACY: u32 = 3;

/// The services one export accepts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Services {
    pub none: bool,
    pub integrity: bool,
    pub privacy: bool,
}

impl Services {
    /// Integrity and privacy.
    pub fn standard() -> (s: Services)
        ensures
            !s.allows(NONE) && s.allows(INTEGRITY) && s.allows(PRIVACY),
    {
        Services { none: false, integrity: true, privacy: true }
    }

    /// True when the export accepts at least one service.
    pub open spec fn nonempty(self) -> bool {
        self.none || self.integrity || self.privacy
    }

    /// Only the three defined services are ever accepted, and only if enabled.
    pub open spec fn allows(self, service: u32) -> bool {
        (service == NONE && self.none) || (service == INTEGRITY && self.integrity) || (service
            == PRIVACY && self.privacy)
    }

    /// The decision production calls for every GSS DATA call.
    pub fn accepts(self, service: u32) -> (b: bool)
        ensures
            b == self.allows(service),
            // No service number outside RFC 2203's three is accepted.
            b ==> service == NONE || service == INTEGRITY || service == PRIVACY,
            // An export that accepts nothing refuses everything.
            !self.nonempty() ==> !b,
    {
        (service == NONE && self.none) || (service == INTEGRITY && self.integrity) || (service
            == PRIVACY && self.privacy)
    }
}

} // verus!
