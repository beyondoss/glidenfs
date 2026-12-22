//! Who a request acts as on this export: one [`Credentials`] per COMPOUND,
//! from [`glidenfs_kernels::identity`], made at admission and carried in
//! `nfs::Admitted` to [`Files`]. It names the user; [`Principal`] still names
//! the tenant. Without real owners every export forces the server's own
//! identity, so the disk work is done as the server, whatever the wire claims.
//! With them the export's own policy decides.
use super::Volume;
use crate::{
    session::SysCred,
    status::ACCESS,
    xdr::{Result, Status},
};
use glidenfs_kernels::{
    admission::Principal,
    identity::{Credentials, Policy, Wire, credentials},
};
use std::io;

/// The policy that maps every caller to the server's own identity.
pub(super) fn own_identity() -> io::Result<Policy> {
    let groups = rustix::process::getgroups()?;
    Ok(Policy {
        // Every id but the two the kernel reserves.
        window: u32::MAX,
        root_squash: false,
        forced: Some(Credentials {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
            groups: groups.iter().map(|g| g.as_raw()).collect(),
        }),
    })
}

impl Volume {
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
