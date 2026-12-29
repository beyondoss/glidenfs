//! One export: its protocol state, its files and who it says it is. What the
//! RPC and COMPOUND layers serve, and what the server builds and drains.
use crate::{
    core::{CarriedCore, Core, Server},
    fence::Fence,
    owner::{CarriedOwners, Ownership, touched::Written},
    random::random,
    volume::{
        CarriedShared, CarriedVolume, Token, Volume,
        data::Descriptor,
        records::{Records, admits},
    },
};
use glidenfs_kernels::{admission::Principal, ownership::Millis};
use glidenfs_state::{Limits, State};
use std::{collections::HashMap, fs::File, io, sync::Arc};

/// The most reply cache memory one export's sessions reserve. What the
/// server's exports hold between them is its memory pool's (`account`).
pub(crate) const REPLAY_BYTES: usize = 64 << 20;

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

/// One export, as a successor takes it up.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct CarriedExport {
    pub(crate) owner: [u8; 18],
    pub(crate) volume: CarriedVolume,
    pub(crate) core: CarriedCore,
    pub(crate) shared: Vec<CarriedShared>,
    /// Set when the server lends folders.
    pub(crate) owners: Option<CarriedOwners>,
}

/// The descriptors a carried export names by their places.
pub(crate) struct Carrying {
    /// What State holds.
    pub(crate) descriptors: Vec<Arc<Descriptor>>,
    /// What owners wrote and no sync covers yet.
    pub(crate) written: Vec<Arc<Written>>,
}

pub(crate) struct Export {
    /// The export's protocol state.
    pub core: Arc<Core>,
    /// What every request of this export runs inside: a panic ends this
    /// export alone.
    pub fence: Arc<Fence>,
    pub volume: Arc<crate::volume::Volume>,
    /// Set when the server lends folders (`--owners`).
    pub owners: Option<Box<Ownership>>,
    /// EXCHANGE_ID's server owner and scope (RFC 8881 §2.10).
    pub owner: [u8; 18],
    /// The flavors it takes, as a saved state is compared under.
    security: Vec<u8>,
}

impl Export {
    /// The export of an instance that goes on: its volume is adopted, its
    /// records loaded and its State carried.
    pub(crate) fn adopted(
        volume: Volume,
        records: Option<Records>,
        owner: [u8; 18],
        security: &[u8],
        carried: CarriedExport,
        descriptors: &[Arc<Descriptor>],
        written: Vec<File>,
    ) -> io::Result<Self> {
        let limits = Self::limits(&volume, REPLAY_BYTES);
        let core = Core::taken_up(limits, records, carried.core, descriptors)?;
        core.charge_to(Arc::clone(volume.account()))?;
        let owners = carried
            .owners
            .map(|carried| {
                let directory = volume
                    .private_directory()?
                    .ok_or_else(|| io::Error::other("lent folders without recovery"))?;
                let filesystem = volume.filesystem().map_err(|status| {
                    io::Error::other(format!("export root not opened: {status:?}"))
                })?;
                let policy = volume.policy();
                let account = Arc::clone(volume.account());
                Ownership::taken_up(directory, filesystem, policy, account, carried, written)
                    .map(Box::new)
            })
            .transpose()?;
        Ok(Self {
            fence: Arc::clone(core.fence()),
            core,
            volume: Arc::new(volume),
            owners,
            owner,
            security: security.to_vec(),
        })
    }

    /// What a successor takes up, and the descriptors State holds, in the
    /// order it names them. The loop is paused and still.
    pub(crate) fn carry(&self) -> io::Result<(CarriedExport, Carrying)> {
        let (owners, written) = match self.owners.as_deref().map(Ownership::carry) {
            Some(carried) => {
                let (owners, written) = carried?;
                (Some(owners), written)
            }
            None => (None, Vec::new()),
        };
        let (core, descriptors) = self.core.carry()?;
        let volume = self.volume.carry();
        let places: HashMap<*const Descriptor, u32> = descriptors
            .iter()
            .zip(0..)
            .map(|(d, at)| (Arc::as_ptr(d), at))
            .collect();
        let shared = self
            .volume
            .carry_shared(|d| places.get(&Arc::as_ptr(d)).copied())
            .map_err(|status| io::Error::other(format!("descriptors: {}", status.0)))?;
        let owner = self.owner;
        let carried = CarriedExport {
            owner,
            volume,
            core,
            shared,
            owners,
        };
        let carrying = Carrying {
            descriptors,
            written,
        };
        Ok((carried, carrying))
    }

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
        core.charge_to(Arc::clone(volume.account()))?;
        Ok(Self {
            fence: Arc::clone(core.fence()),
            core,
            volume: Arc::new(volume),
            owners: None,
            owner: random()?,
            security: start.security.to_vec(),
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
        let account = Arc::clone(self.volume.account());
        let owners = Ownership::load(directory, filesystem, lease, policy, account)?;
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
        let resumed = State::<Server>::resume(
            limits,
            volume.change_seed(),
            saved.image,
            |who| admits(members, who),
            |object, wanted| {
                let opened = volume.reopen_open(object, wanted).inspect_err(|status| {
                    crate::report::report(format_args!(
                        "a saved open could not be made again ({}): grace",
                        status.0
                    ));
                });
                opened.ok()
            },
        );
        let Some(resumed) = resumed else {
            return Ok(Err(records));
        };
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
    /// keeps none, is not at rest or is fenced.
    pub(crate) fn save(&self) -> io::Result<Option<Token>> {
        match self.core.image() {
            Some(image) => self.volume.save(image, &self.security),
            None => Ok(None),
        }
    }

    /// Flush what is still owed, at shutdown. A fenced export writes nothing
    /// from its memory: as after a kill, the disk is what there is.
    pub(crate) fn drain(&self) -> io::Result<()> {
        if self.fence.down() {
            return Ok(());
        }
        if let Some(owners) = self.owners.as_deref() {
            owners.write_out(&self.core).map_err(|status| {
                io::Error::other(format!("owners' changes not written out: {status:?}"))
            })?;
        }
        self.volume.drain(self.core.unflushed())
    }
}
