//! What of a volume a successor process is handed (`server::takeover`): the
//! numbers of the instance and, for every descriptor State holds, what it is
//! charged to. The descriptors themselves go as descriptors, so that each keeps
//! its open file description: the tree's lock, and the writeback errors a file
//! has not yet been told of.
use super::*;
use crate::sync::lock;
use glidenfs_kernels::{
    identity::Credentials,
    io_check::{Access, Approval, Approvals, File as Observed},
};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

/// The numbers of an instance that a client sees, or that name what it holds.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct CarriedVolume {
    pub(super) identity_key: [u8; 32],
    pub(super) verifier: [u8; 8],
    pub(super) change_seed: u64,
    pub(super) boot: [u8; 4],
    pub(super) epoch: u64,
    writeback_failed: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
enum Held {
    Pin,
    Open,
    Witness,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CarriedApproval {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    read: bool,
    write: bool,
    file: [u32; 3],
}

impl CarriedApproval {
    fn of(approval: &Approval) -> Self {
        let (read, write) = match approval.access {
            Access::Read => (true, false),
            Access::Write => (false, true),
            Access::Both => (true, true),
        };
        let file = approval.file;
        Self {
            uid: approval.who.uid,
            gid: approval.who.gid,
            groups: approval.who.groups.clone(),
            read,
            write,
            file: [file.uid, file.gid, file.mode],
        }
    }

    fn approval(self) -> Approval {
        let [uid, gid, mode] = self.file;
        Approval {
            who: Credentials {
                uid: self.uid,
                gid: self.gid,
                groups: self.groups,
            },
            access: match (self.read, self.write) {
                (true, false) => Access::Read,
                (false, true) => Access::Write,
                _ => Access::Both,
            },
            file: Observed { uid, gid, mode },
        }
    }
}

/// One descriptor State holds, beside the descriptor itself.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct CarriedDescriptor {
    held: Held,
    made_read_only: bool,
    approvals: Vec<CarriedApproval>,
}

/// An open's descriptor that later opens of the same file and access share.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct CarriedShared {
    file: (u64, u64),
    access: u32,
    /// Its place among the carried descriptors.
    at: u32,
}

fn gone(what: &str) -> io::Error {
    io::Error::other(format!("a carried volume: {what}"))
}

impl Volume {
    pub(crate) fn carry(&self) -> CarriedVolume {
        CarriedVolume {
            identity_key: self.identity_key,
            verifier: self.verifier,
            change_seed: self.change_seed,
            boot: self.boot,
            epoch: self.epoch,
            writeback_failed: self.writeback.failed(),
        }
    }

    /// The lock on the tree travels with this descriptor, never let go.
    pub(crate) fn tree_descriptor(&self) -> io::Result<BorrowedFd<'_>> {
        let lock = self.tree_lock.as_ref().ok_or_else(|| gone("no lock"))?;
        Ok(lock.0.as_fd())
    }

    /// The volume of an instance that goes on in this process: `tree` holds
    /// its lock already. Nothing is written but what a start makes if it is
    /// not there. `security` as in [`Volume::configure_recovery`].
    pub(crate) fn adopt_instance(
        tree: OwnedFd,
        private: &File,
        recovery: bool,
        shares: Shares,
        from: &CarriedVolume,
    ) -> io::Result<Self> {
        let locked = LockedRoot(File::from(tree));
        let served = locked.0.try_clone()?;
        let private = recovery.then(|| private.try_clone()).transpose()?;
        let mut volume = Self::from_root(served, private, 1, shares, Some(from))?;
        volume.tree_lock = Some(locked);
        if from.writeback_failed {
            volume.writeback.fail();
        }
        Ok(volume)
    }

    pub(crate) fn adopt_records(&mut self, security: &[u8]) -> io::Result<[u8; 18]> {
        self.load_records(security, Some(self.epoch))
    }

    /// Which carried descriptors opens share; `at` says where each is carried.
    pub(crate) fn carry_shared(
        &self,
        at: impl Fn(&Arc<data::Descriptor>) -> Option<u32>,
    ) -> Result<Vec<CarriedShared>> {
        let shared = lock(&self.data_slots.shared)?;
        Ok(shared
            .iter()
            .filter_map(|(&(key, access), held)| {
                Some(CarriedShared {
                    file: (key.0, key.1),
                    access,
                    at: at(&held.upgrade()?)?,
                })
            })
            .collect())
    }

    pub(crate) fn adopt_shared(
        &self,
        shared: &[CarriedShared],
        descriptors: &[Arc<data::Descriptor>],
    ) -> Result<()> {
        let mut held = lock(&self.data_slots.shared)?;
        for carried in shared {
            let at = usize::try_from(carried.at).ok();
            if let Some(descriptor) = at.and_then(|at| descriptors.get(at)) {
                let key = Key(carried.file.0, carried.file.1);
                held.insert((key, carried.access), Arc::downgrade(descriptor));
            }
        }
        Ok(())
    }

    /// Take up one descriptor, charged as it was.
    pub(crate) fn adopt_descriptor(
        &self,
        file: OwnedFd,
        carried: CarriedDescriptor,
    ) -> io::Result<Arc<data::Descriptor>> {
        let file = File::from(file);
        let mut approvals = Approvals::new();
        for approval in carried.approvals {
            if approvals.list().len() > glidenfs_kernels::io_check::APPROVALS {
                return Err(gone("more approvals than a descriptor keeps"));
            }
            approvals.remember(approval.approval());
        }
        let charge = match carried.held {
            Held::Pin => data::Charge::Pin,
            Held::Open => self
                .data_slots
                .charge()
                .map_err(|_status| gone("no descriptor slot"))?,
            Held::Witness => data::Charge::Witness(
                self.writeback
                    .permit()
                    .ok_or_else(|| gone("no writeback permit"))?,
            ),
        };
        Ok(data::Descriptor::adopted(
            file,
            carried.made_read_only,
            approvals,
            charge,
        ))
    }
}

impl data::Descriptor {
    pub(crate) fn carry(&self) -> Result<(BorrowedFd<'_>, CarriedDescriptor)> {
        let approvals = lock(&self.approved)?
            .list()
            .iter()
            .map(CarriedApproval::of)
            .collect();
        let held = match self.charge() {
            data::Charge::Pin => Held::Pin,
            data::Charge::Open(_) => Held::Open,
            data::Charge::Witness(_) => Held::Witness,
        };
        let carried = CarriedDescriptor {
            held,
            made_read_only: self.made_read_only(),
            approvals,
        };
        Ok((self.as_fd(), carried))
    }
}
