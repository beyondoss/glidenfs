//! Which callback credential the server may use (RFC 8881 §§2.10.8.2, 18.33.3, 18.36.3).
//!
//! The client offers a list of flavor/principal combinations. The server may
//! use any one of them and no other. An export that authenticates its clients
//! with RPCSEC_GSS integrity never sends an unprotected callback: it accepts
//! only an RPCSEC_GSS offer for the integrity service whose fore handle exists.
//! Privacy and plain-authentication offers are not honored.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// RFC 2203 §5: rpc_gss_svc_integrity.
pub const INTEGRITY: u32 = 2;

/// One alternative in `csa_sec_parms` or `bca_sec_parms`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Offered {
    AuthNone,
    AuthSys,
    /// `service` is `gcbp_service`. `known` says `gcbp_handle_from_server`
    /// names a live context of this export.
    Gss { service: u32, known: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Choice {
    /// Use this alternative.
    Pick(usize),
    /// Nothing offered is acceptable here. The session has no callback path.
    NoUsable,
    /// A handle does not exist: NFS4ERR_NOENT (§18.33.3, §18.36.3).
    UnknownHandle,
}

/// RFC 8881 §18.33.3: a handle that does not exist fails the whole request.
pub open spec fn unknown(o: Offered) -> bool {
    o is Gss && !o->Gss_known
}

/// On a protected export only an integrity context; otherwise only the
/// client-stated unprotected credentials.
pub open spec fn usable(protected: bool, o: Offered) -> bool {
    if protected {
        o is Gss && o->Gss_service == INTEGRITY && o->Gss_known
    } else {
        o is AuthNone || o is AuthSys
    }
}

fn is_unknown(o: Offered) -> (b: bool)
    ensures
        b == unknown(o),
{
    match o {
        Offered::Gss { known, .. } => !known,
        _ => false,
    }
}

fn is_usable(protected: bool, o: Offered) -> (b: bool)
    ensures
        b == usable(protected, o),
{
    match o {
        Offered::Gss { service, known } => protected && service == INTEGRITY && known,
        // Negative control: accept an unprotected credential on a protected export.
        #[cfg(feature = "mut_callback_downgrade")]
        Offered::AuthSys => true,
        _ => !protected,
    }
}

/// Choose the first acceptable alternative.
// Verus proves every index below `offers.len()`.
#[allow(clippy::indexing_slicing)]
pub fn choose(protected: bool, offers: &[Offered]) -> (choice: Choice)
    ensures
        // A handle the server does not know fails the request, whatever else is offered.
        choice is UnknownHandle <==> exists|j: int| 0 <= j < offers.len() && unknown(offers@[j]),
        // The pick is acceptable, the first such, and the request has no unknown handle.
        choice is Pick ==> choice->Pick_0 < offers.len()
            && usable(protected, offers@[choice->Pick_0 as int])
            && forall|j: int| 0 <= j < choice->Pick_0 ==> !usable(protected, offers@[j]),
        // Completeness: an acceptable alternative with no unknown handle is never refused.
        choice is NoUsable ==> forall|j: int| 0 <= j < offers.len() ==> !usable(protected, offers@[j]),
        // Isolation: a protected export never picks AUTH_NONE or AUTH_SYS.
        protected && choice is Pick ==> offers@[choice->Pick_0 as int] is Gss,
{
    let mut i = 0;
    while i < offers.len()
        invariant
            i <= offers.len(),
            forall|j: int| 0 <= j < i ==> !unknown(offers@[j]),
        decreases offers.len() - i,
    {
        if is_unknown(offers[i]) {
            return Choice::UnknownHandle;
        }
        i += 1;
    }
    let mut k = 0;
    while k < offers.len()
        invariant
            k <= offers.len(),
            forall|j: int| 0 <= j < offers.len() ==> !unknown(offers@[j]),
            forall|j: int| 0 <= j < k ==> !usable(protected, offers@[j]),
        decreases offers.len() - k,
    {
        if is_usable(protected, offers[k]) {
            return Choice::Pick(k);
        }
        k += 1;
    }
    Choice::NoUsable
}

} // verus!
