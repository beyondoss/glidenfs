//! What a clean stop leaves for the next instance, so that clients keep their
//! opens and locks and nobody waits for a grace period: one private file, and
//! its hash, which only the launcher holds.
//!
//! The file is read once. Every start empties it before it serves, so state
//! served since can never be followed by an older copy of it.
use super::{
    Key, Volume, data, disk,
    disk::AsServer,
    disk::durable::{Directory, NONE},
    object,
};
use crate::core::{ObjectId, Server};
use crate::status::STALE;
use crate::xdr::Result;
use glidenfs_kernels::{
    identity::Policy,
    resume::{Start, admit},
};
use glidenfs_state::{Image, Opened};
use rustix::fs::OFlags;
use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
};

mod codec;

const FILE: &str = ".glidenfs-state";
const TEMP: &str = ".glidenfs-state.tmp";
/// Longer than the state of full tables; a longer file is not ours.
const MAX_FILE: u64 = 64 << 20;

/// The hash of a saved file, as the launcher holds it.
pub(crate) type Token = blake3::Hash;

pub(crate) struct Saved {
    /// The instance that wrote it.
    pub epoch: u64,
    /// How the export acted for its callers ([`Volume::policy_digest`]).
    pub policy: [u8; 32],
    /// What marks that instance's stateids.
    pub boot: [u8; 4],
    pub image: Image<<Server as glidenfs_state::Types>::Object>,
}

/// The owner's write bit of a mode.
const OWNER_WRITE: u32 = 0o200;
/// The access bit of each of an open's two descriptors: read, write.
const SLOTS: [u32; 2] = [1, 2];

/// The export's policy for its callers and `security`, the flavors it takes,
/// as one hash. The peers it admits are not part of it: state is kept for
/// those still admitted.
pub(in crate::volume) fn digest(policy: &Policy, security: &[u8]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(&policy.window.to_be_bytes());
    hash.update(&[u8::from(policy.root_squash)]);
    if let Some(forced) = &policy.forced {
        for id in [forced.uid, forced.gid].iter().chain(&forced.groups) {
            hash.update(&id.to_be_bytes());
        }
    }
    hash.update(&[0]).update(security);
    *hash.finalize().as_bytes()
}

impl Volume {
    /// The saved state this instance may serve with, its stateids then marked
    /// as that instance marked them only by [`Volume::keep_stateids`]. The
    /// file is removed either way.
    pub(crate) fn saved(
        &self,
        token: Option<&Token>,
        security: &[u8],
    ) -> io::Result<Option<Saved>> {
        let Some(index) = &self.recovery else {
            return Ok(None);
        };
        let policy = digest(&self.identity, security);
        load(&index.private, token, self.epoch, &policy)
    }

    /// Answer to stateids as the instance that wrote `saved` marked them: only
    /// with the State that was resumed from it.
    pub(crate) fn keep_stateids(&mut self, saved: [u8; 4]) {
        self.boot = saved;
    }

    /// Save `image` for the next instance.
    pub(crate) fn save(
        &self,
        image: Image<ObjectId>,
        security: &[u8],
    ) -> io::Result<Option<Token>> {
        let Some(index) = &self.recovery else {
            return Ok(None);
        };
        let saved = Saved {
            epoch: self.epoch,
            policy: digest(&self.identity, security),
            boot: self.boot,
            image,
        };
        store(&index.private, &saved).map(Some)
    }

    /// Open `id` again for an open that reads, writes or both, as the server
    /// itself: the kernel was asked when the client opened it. `None` when the
    /// object is gone; an error when it cannot be opened for another reason.
    pub(crate) fn reopen_open(
        &self,
        id: ObjectId,
        wanted: [bool; 2],
    ) -> Result<Option<Opened<Server>>> {
        // A handle that does not verify is not one this export saved.
        let native = object::verified(&self.identity_key, &id).ok_or(crate::status::SERVERFAULT)?;
        let pinned = match self.reopen(&native) {
            Ok(pinned) => pinned,
            Err(STALE) => return Ok(None),
            Err(other) => return Err(other),
        };
        if pinned.id != id || pinned.metadata.nlink() == 0 {
            return Ok(None);
        }
        let key = Key::from(&pinned.metadata);
        // A file made with a mode that admits no writer keeps its right to
        // COMMIT with the descriptor that writes.
        let read_only = pinned.metadata.mode() & OWNER_WRITE == 0;
        let mut fds: [Option<std::sync::Arc<data::Descriptor>>; 2] = [None, None];
        for ((slot, access), wanted) in fds.iter_mut().zip(SLOTS).zip(wanted) {
            if wanted {
                let file = disk::server::open_allowed(&AsServer::server(), &pinned.file, access)?;
                let made_read_only = read_only && access == SLOTS[1];
                *slot = Some(
                    self.data_slots
                        .retain_as(file, key, access, made_read_only)?,
                );
            }
        }
        Ok(Some(Opened {
            entry: pinned.entry(),
            fds,
        }))
    }
}

/// Write `saved` in `private` and answer its token.
pub(super) fn store(private: &File, saved: &Saved) -> io::Result<Token> {
    let bytes = codec::encode(saved)
        .map_err(|status| io::Error::other(format!("state not encoded: {}", status.0)))?;
    let length = u64::try_from(bytes.len()).map_err(io::Error::other)?;
    if length > MAX_FILE {
        return Err(io::Error::other("state too large to save"));
    }
    Directory::of(private)?.replace(FILE, TEMP, &bytes)?;
    Ok(blake3::hash(&bytes))
}

/// Make the saved file's two files, if a volume does not have them yet.
pub(super) fn provision(private: &File) -> io::Result<()> {
    Directory::of(private)?.provision(FILE, TEMP)
}

/// Read the saved file, if there is one, and empty it for good: both of its
/// files stay, for the stop that saves again.
fn take(private: &File) -> io::Result<Option<Vec<u8>>> {
    let dir = Directory::of(private)?;
    let Some(file) = dir.existing(FILE, OFlags::RDONLY | OFlags::NONBLOCK)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if bytes == NONE {
        // An earlier emptying may not have reached the disk.
        dir.sync()?;
        return Ok(None);
    }
    dir.replace(FILE, TEMP, NONE)?;
    // Gives back the blocks of what `temp` now holds.
    dir.stage(FILE, TEMP, NONE)?;
    Ok(Some(bytes))
}

/// The saved state the instance of `epoch` may serve with: the file the last
/// stop wrote, under the same policy, with no instance in between. The file
/// is emptied whatever the answer.
pub(super) fn load(
    private: &File,
    token: Option<&Token>,
    epoch: u64,
    policy: &[u8; 32],
) -> io::Result<Option<Saved>> {
    let Some(bytes) = take(private)? else {
        return Ok(None);
    };
    let Some(token) = token else {
        return Ok(None);
    };
    let ours = blake3::hash(&bytes) == *token;
    let saved = match codec::decode(&bytes) {
        Ok(saved) => saved,
        Err(status) => {
            crate::report::report(format_args!("saved state unreadable: {}", status.0));
            return Ok(None);
        }
    };
    Ok(
        match admit(ours, saved.epoch, epoch, saved.policy == *policy) {
            Start::Load => Some(saved),
            Start::Grace => {
                crate::report::report(format_args!("saved state is not current: grace"));
                None
            }
        },
    )
}
