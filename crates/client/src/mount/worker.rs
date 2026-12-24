//! The two processes of a mount: [`attach`] makes what the supervisor holds,
//! [`work`] is a worker from it, and may die at any instant.
use super::Mount;
use crate::{
    cache,
    fuse::{self, Device},
    holder::Owned,
    kept::{Geometry, Kept, Medium, NfsStore},
    nfs::{self, Client, Route},
    owner::Owner,
    ring::Ring,
    tree::Tree,
};
use glidenfs_kernels::ownership::{
    Boot, CAP_BYTES, CAP_ENTRIES, LEASE, LEND, OwnerId, holder::Holder,
};
use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

/// What a mount's tables hold at most. Only what is used takes memory.
const GEOMETRY: Geometry = Geometry {
    slots: 32,
    opens: 1 << 16,
    locks: 1 << 14,
    nodes: 1 << 20,
};

/// What is mounted, and how.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The server.
    pub route: Route,
    /// The folder of the export the mount shows, from the pseudo root down.
    pub folder: Vec<Vec<u8>>,
    /// Where on the guest's disk the log is kept.
    pub ring: PathBuf,
    /// How long a call waits for a server that does not answer.
    pub patience: Duration,
}

/// The FUSE configuration of every mount.
pub const FUSE: fuse::Config = fuse::Config {
    slots: 32,
    max_write: 1 << 20,
    flags: cache::INIT_FLAGS,
};

/// The bytes of the memory file from `base` on.
struct Reserved {
    file: File,
    base: u64,
}

impl Medium for Reserved {
    fn read_at(&self, into: &mut [u8], at: u64) -> io::Result<()> {
        self.file.read_exact_at(into, self.base.saturating_add(at))
    }

    fn write_at(&self, from: &[u8], at: u64) -> io::Result<()> {
        self.file.write_all_at(from, self.base.saturating_add(at))
    }
}

fn medium(device: &Device) -> io::Result<Arc<dyn Medium>> {
    let (file, base) = device.reserved(FUSE)?;
    Ok(Arc::new(Reserved { file, base }))
}

/// Mount at `target` and lay out what outlives the workers.
pub fn attach(target: &Path) -> io::Result<Device> {
    let device = fuse::attach(target, FUSE)?;
    device.reserve(FUSE, Kept::length(GEOMETRY))?;
    Kept::create(medium(&device)?, GEOMETRY)?;
    Ok(device)
}

/// Sixteen bytes of `file`, made once of fresh randomness.
fn identity(file: &Path) -> io::Result<u128> {
    match std::fs::read(file) {
        Ok(found) => {
            let bytes = found.try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "an owner id of another length")
            })?;
            Ok(u128::from_le_bytes(bytes))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut bytes = [0; 16];
            File::open("/dev/urandom")?.read_exact(&mut bytes)?;
            let staged = file.with_extension("new");
            std::fs::write(&staged, bytes)?;
            std::fs::rename(&staged, file)?;
            Ok(u128::from_le_bytes(bytes))
        }
        Err(e) => Err(e),
    }
}

/// This boot's name and number: the number rises at every boot the folder has
/// seen.
fn boot(folder: &Path) -> io::Result<(u64, Boot)> {
    let name = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let hash = blake3::hash(name.trim().as_bytes());
    let name = hash
        .as_bytes()
        .first_chunk()
        .map_or(0, |b| u64::from_le_bytes(*b));
    let file = folder.join("boot");
    let before = match std::fs::read(&file) {
        Ok(found) => found.first_chunk::<16>().map(|b| {
            let (name, number) = b.split_at(8);
            (
                u64::from_le_bytes(name.try_into().unwrap_or_default()),
                u64::from_le_bytes(number.try_into().unwrap_or_default()),
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let number = match before {
        Some((last, number)) if last == name => number,
        before => {
            let number = before.map_or(1, |(_, number)| number + 1);
            let staged = file.with_extension("new");
            std::fs::write(&staged, [name.to_le_bytes(), number.to_le_bytes()].concat())?;
            std::fs::rename(&staged, &file)?;
            number
        }
    };
    Ok((name, Boot(number)))
}

/// Serve the mount of `device` until it is unmounted or something fails; the
/// successor is the recovery.
pub fn work(device: Device, settings: &Settings) -> io::Result<()> {
    std::fs::create_dir_all(&settings.ring)?;
    let owner = identity(&settings.ring.join("owner"))?;
    let (verifier, boot) = boot(&settings.ring)?;
    let kept = Kept::open(medium(&device)?, GEOMETRY)?;
    let ring = Ring::open(&settings.ring, OwnerId(owner))?;
    let fresh = Holder::new(LEASE, LEND, CAP_ENTRIES, CAP_BYTES, boot);
    let tree = Tree::open(&kept)?;
    let held = Arc::new(NfsStore::open(&kept)?);
    let unanswered = device.unanswered(FUSE)?;
    let config = nfs::Config {
        route: settings.route,
        owner: [b"glidenfs-", owner.to_le_bytes().as_slice()].concat(),
        verifier,
        slots: GEOMETRY.slots,
        patience: settings.patience,
        unanswered: unanswered.into_iter().map(nfs::Unique).collect(),
    };
    let client = Arc::new(Client::connect(config, held).map_err(io::Error::other)?);
    let clock = glidenfs_kernels::ownership::holder::Clock {
        now: Default::default(),
        generation: 0,
    };
    let owned = Owned::open(&kept, ring, fresh, clock)?;
    let owner_state = Arc::new(Owner::new(owned, tree)?);
    let folder: Vec<&[u8]> = settings.folder.iter().map(Vec::as_slice).collect();
    let mount = Mount::new(client, owner_state, &folder)?;
    mount.lend(settings.route, owner)?;
    fuse::serve(device, FUSE, mount)
}
