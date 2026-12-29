//! Who a request acts as on this export: one [`Credentials`] per COMPOUND,
//! from [`glidenfs_kernels::identity`], made at admission and carried in
//! `nfs::Admitted` to [`Files`]. It names the user; [`Principal`] still names
//! the tenant. The export's own policy decides. An unconfined fixture server
//! (never a release build) forces its own identity instead, whatever the wire
//! claims.
use super::Volume;
use crate::{
    identity::Owned,
    session::SysCred,
    status::ACCESS,
    xdr::{Result, Status},
};
use glidenfs_kernels::{
    admission::Principal,
    claim::PortPolicy,
    identity::{Credentials, Policy, Wire, credentials},
};
#[cfg(any(test, feature = "fixture"))]
use std::io;

#[cfg(any(test, feature = "fixture"))]
const AS_CLAIMED: &str = "GLIDENFS_FIXTURE_AS_CLAIMED";

/// The fixture's policy: every caller is the server's own identity, or, with
/// [`AS_CLAIMED`] set, is taken as it claims to be: the policy under which a
/// folder may be lent, which a test server run as root can serve.
#[cfg(any(test, feature = "fixture"))]
pub(super) fn own_identity() -> io::Result<Policy> {
    let groups = rustix::process::getgroups()?;
    Ok(Policy {
        // Every id but the two the kernel reserves, or as few as a test says.
        window: crate::identity::ids(),
        root_squash: false,
        forced: std::env::var_os(AS_CLAIMED).is_none().then(|| Credentials {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
            groups: groups.iter().map(|g| g.as_raw()).collect(),
        }),
    })
}

impl Volume {
    /// How the export acts for its callers.
    pub(crate) fn policy(&self) -> &Policy {
        &self.identity
    }

    /// The source ports this export's callers may use.
    pub(crate) fn ports(&self) -> PortPolicy {
        self.ports
    }

    /// Serve under the settings the export was added with.
    pub(crate) fn serve_as(&mut self, owned: Owned) {
        self.identity = owned.policy;
        self.ports = owned.ports;
    }

    /// Act under `policy`, for a test of what an export's settings decide.
    #[cfg(test)]
    pub(crate) fn act_under(&mut self, policy: Policy) {
        self.identity = policy;
    }

    /// The server's own identity, for a test that runs operations without a
    /// wire credential.
    #[cfg(test)]
    #[allow(clippy::unreachable, reason = "a test helper")]
    pub(super) fn own(&self) -> &Credentials {
        self.identity
            .forced
            .as_ref()
            .unwrap_or_else(|| unreachable!("every export forces an identity"))
    }

    /// The identity of a request from `principal` whose RPC carried `sys`.
    pub(crate) fn credentials(
        &self,
        principal: &Principal,
        sys: Option<&SysCred>,
    ) -> Result<Credentials> {
        let wire = sys.map_or(Wire::Anonymous, |sys| Wire::Sys {
            uid: sys.uid,
            gid: sys.gid,
            groups: sys.gids.get(..sys.count).unwrap_or(&sys.gids),
        });
        credentials(&self.identity, principal, wire).map_err(|refusal| -> Status {
            self.unmapped
                .bump("requests_without_identity", &format_args!("{refusal:?}"));
            ACCESS
        })
    }
}
