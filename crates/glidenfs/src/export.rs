//! One export: its protocol state, its files and who it says it is. What the
//! RPC and COMPOUND layers serve, and what the server builds and drains.
use crate::{core::Core, random::random};
use std::{io, sync::Arc};

/// The reply cache memory every export of one server draws on, and the most
/// one of them gets.
const PROCESS_REPLAY_BYTES: usize = 512 << 20;
const EXPORT_REPLAY_BYTES: usize = 64 << 20;

pub(crate) struct Export {
    /// The export's protocol state.
    pub core: Arc<Core>,
    pub volume: Arc<crate::volume::Volume>,
    /// EXCHANGE_ID's server owner and scope (RFC 8881 §2.10).
    pub owner: [u8; 18],
    #[cfg(feature = "krb5i")]
    pub integrity: Option<crate::rpc::krb5i::Acceptor>,
}

impl Export {
    /// An export of `volume` that keeps at most `replay_bytes` of sessions.
    pub(crate) fn new(mut volume: crate::volume::Volume, replay_bytes: usize) -> io::Result<Self> {
        let records = volume.take_records();
        let volume = Arc::new(volume);
        Ok(Self {
            core: Self::core(&volume, records, replay_bytes)?,
            volume,
            owner: random()?,
            #[cfg(feature = "krb5i")]
            integrity: None,
        })
    }

    pub(crate) fn core(
        volume: &Arc<crate::volume::Volume>,
        records: Option<crate::volume::records::Records>,
        replay_bytes: usize,
    ) -> io::Result<Arc<Core>> {
        let mut limits = volume.limits();
        limits.sessions.bytes = replay_bytes;
        limits.lease = crate::lease::lease_units();
        let core = Core::new(limits, records, volume.change_seed(), random()?);
        core.root(volume.root_entry()?)
            .map_err(|status| io::Error::other(format!("export root refused: {}", status.0)))?;
        Ok(core)
    }

    /// Flush what is still owed, at shutdown.
    pub(crate) fn drain(&self) -> io::Result<()> {
        self.volume.drain(self.core.unflushed())
    }

    /// The replay share of each of `exports`.
    pub(crate) fn replay_bytes(exports: usize) -> usize {
        (PROCESS_REPLAY_BYTES / exports.max(1)).min(EXPORT_REPLAY_BYTES)
    }

    /// The RPCSEC_GSS services this export accepts, or `None` when it is not
    /// a Kerberos export.
    pub(crate) fn services(&self) -> Option<glidenfs_kernels::admission::Services> {
        #[cfg(feature = "krb5i")]
        return self.integrity.as_ref().and_then(|a| a.services());
        #[cfg(not(feature = "krb5i"))]
        None
    }

    pub(crate) fn protected(&self) -> bool {
        #[cfg(feature = "krb5i")]
        return self.integrity.is_some();
        #[cfg(not(feature = "krb5i"))]
        false
    }
}
