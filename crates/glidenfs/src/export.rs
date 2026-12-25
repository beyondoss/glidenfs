//! One export: its protocol state, its files and who it says it is. What the
//! RPC and COMPOUND layers serve, and what the server builds and drains.
use crate::{
    core::{Core, Server},
    owner::Ownership,
    random::random,
    volume::{Token, Volume, records::Records},
};
use glidenfs_kernels::{admission::Principal, ownership::Millis};
use glidenfs_state::{Limits, State};
use std::{io, sync::Arc};

/// The reply cache memory every export of one server draws on, and the most
/// one of them gets.
const PROCESS_REPLAY_BYTES: usize = 512 << 20;
const EXPORT_REPLAY_BYTES: usize = 64 << 20;

/// What a start gives an export to take up where the last one stopped.
pub(crate) struct Start<'a> {
    /// The hash of the saved state, as the launcher was told it.
    pub token: Option<&'a Token>,
    /// The flavors the export takes.
    pub security: &'a [u8],
    /// The principals the grant admits now.
    pub members: &'a [Principal],
}

#[cfg(test)]
impl Start<'static> {
    /// A start that takes up nothing.
    pub(crate) fn fresh() -> Self {
        Self {
            token: None,
            security: b"",
            members: &[],
        }
    }
}

/// Whether the grant still admits `who`: the one rule for what a client keeps
/// across a start, resumed or reclaimed.
pub(crate) fn admits(members: &[Principal], who: &Principal) -> bool {
    members.contains(who)
}

pub(crate) struct Export {
    /// The export's protocol state.
    pub core: Arc<Core>,
    pub volume: Arc<crate::volume::Volume>,
    /// Set when the server lends folders (`--owners`).
    pub owners: Option<Box<Ownership>>,
    /// EXCHANGE_ID's server owner and scope (RFC 8881 §2.10).
    pub owner: [u8; 18],
    /// The flavors it takes, as a saved state is compared under.
    security: Vec<u8>,
    #[cfg(feature = "krb5i")]
    pub integrity: Option<crate::rpc::krb5i::Acceptor>,
}

impl Export {
    /// An export of `volume` that keeps at most `replay_bytes` of sessions,
    /// with the state the last clean stop saved if `start` allows it.
    pub(crate) fn new(
        mut volume: Volume,
        replay_bytes: usize,
        start: Start<'_>,
    ) -> io::Result<Self> {
        // Read, and removed, before anything of this instance is served.
        let saved = volume.saved(start.token, start.security)?;
        let records = volume.take_records();
        let limits = Self::limits(&volume, replay_bytes);
        let resumed = match (saved, records) {
            (Some(saved), Some(records)) => {
                let boot = saved.boot;
                match Self::resumed(&volume, limits, saved, records, start.members)? {
                    Ok(core) => {
                        volume.keep_stateids(boot);
                        Ok(core)
                    }
                    Err(records) => Err(Some(records)),
                }
            }
            (_, records) => Err(records),
        };
        let core = match resumed {
            Ok(core) => core,
            Err(records) => Core::new(
                limits,
                records,
                start.members,
                volume.change_seed(),
                random()?,
            )?,
        };
        core.root(volume.root_entry()?)
            .map_err(|status| io::Error::other(format!("export root refused: {}", status.0)))?;
        Ok(Self {
            core,
            volume: Arc::new(volume),
            owners: None,
            owner: random()?,
            security: start.security.to_vec(),
            #[cfg(feature = "krb5i")]
            integrity: None,
        })
    }

    /// Lend folders: the program for owners is served, and plain requests ask
    /// first. It needs a directory for the server's own files.
    pub(crate) fn lend(&mut self) -> io::Result<()> {
        let directory = self.volume.private_directory()?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "--owners needs --recovery")
        })?;
        let lease = Millis(crate::lease::lease_units().saturating_mul(1000));
        self.volume.require_ext4()?;
        let filesystem = self
            .volume
            .filesystem()
            .map_err(|status| io::Error::other(format!("export root not opened: {status:?}")))?;
        let policy = self.volume.policy();
        let owners = Ownership::load(directory, filesystem, lease, policy)?;
        self.owners = Some(Box::new(owners));
        Ok(())
    }

    /// The core of a resumed State, or the records back when a file cannot be
    /// opened again: the export then starts with a grace period.
    fn resumed(
        volume: &Volume,
        limits: Limits,
        saved: crate::volume::Saved,
        records: Records,
        members: &[Principal],
    ) -> io::Result<Result<Arc<Core>, Records>> {
        let since = saved.image.time;
        let mut refused = None;
        let resumed = State::<Server>::resume(
            limits,
            volume.change_seed(),
            saved.image,
            |who| admits(members, who),
            |object, wanted| match volume.reopen_open(object, wanted) {
                Ok(opened) => opened,
                Err(status) => {
                    refused = Some(status);
                    None
                }
            },
        );
        if let Some(status) = refused {
            crate::report::report(format_args!(
                "a saved open could not be made again ({}): grace",
                status.0
            ));
            return Ok(Err(records));
        }
        match Core::resumed(resumed, records, since, random()?) {
            Some(core) => Ok(Ok(core)),
            None => Err(io::Error::other("the resumed records were not written")),
        }
    }

    fn limits(volume: &Volume, replay_bytes: usize) -> Limits {
        let mut limits = volume.limits();
        limits.sessions.bytes = replay_bytes;
        limits.lease = crate::lease::lease_units();
        limits
    }

    /// Save the drained export's state for the next instance. `None` when it
    /// keeps none or is not at rest.
    pub(crate) fn save(&self) -> io::Result<Option<Token>> {
        match self.core.image() {
            Some(image) => self.volume.save(image, &self.security),
            None => Ok(None),
        }
    }

    /// Flush what is still owed, at shutdown.
    pub(crate) fn drain(&self) -> io::Result<()> {
        if let Some(owners) = self.owners.as_deref() {
            owners.write_out(&self.core).map_err(|status| {
                io::Error::other(format!("owners' changes not written out: {status:?}"))
            })?;
        }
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
