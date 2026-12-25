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
    ring::{self, Ring},
    tree::Tree,
};
use glidenfs_kernels::ownership::{
    CAP_BYTES, CAP_ENTRIES, CrossId, LEASE, LEND, OwnerId,
    holder::{Event, Holder},
};
use std::{
    fs::File,
    io,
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
    /// The file that names this boot of the guest: [`BOOT_ID`] but in a test.
    pub boot_id: PathBuf,
}

/// Where Linux names the boot.
pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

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

/// The owner id of a log that has none: the mount's, so that every worker of
/// it says the same while the disk has no room to keep one.
fn first_owner(mount: ring::Mount) -> OwnerId {
    let hash = blake3::hash(&mount.0.to_le_bytes());
    let id = hash
        .as_bytes()
        .first_chunk()
        .map_or(0, |b| u128::from_le_bytes(*b));
    OwnerId(id)
}

/// Serve the mount of `device` until it is unmounted or something fails; the
/// successor is the recovery.
pub fn work(device: Device, settings: &Settings) -> io::Result<()> {
    ring::folder(&settings.ring)?;
    let kept = Kept::open(medium(&device)?, GEOMETRY)?;
    let name = kept.mount()?;
    let owner = ring::identity(&settings.ring, first_owner(name))?;
    let mut ring = Ring::open(&settings.ring, owner)?;
    let booted = ring::Booted::of(&settings.ring, &settings.boot_id, name, ring.latest_boot())?;
    ring.booted(booted);
    let fresh = Holder::new(LEASE, LEND, CAP_ENTRIES, CAP_BYTES, booted.number);
    let tree = Tree::open(&kept)?;
    let held = Arc::new(NfsStore::open(&kept)?);
    let unanswered = device.unanswered(FUSE)?;
    let config = nfs::Config {
        route: settings.route,
        // Not the log's id of now: the same for the life of the mount.
        owner: [b"glidenfs-", kept.named(owner.0)?.to_le_bytes().as_slice()].concat(),
        // New at every mount: a mount that died without its goodbye left a
        // session under this client's name, and one of a new verifier ends it.
        verifier: name.0,
        slots: GEOMETRY.slots,
        patience: settings.patience,
        unanswered: unanswered.iter().copied().map(nfs::Unique).collect(),
    };
    // Up: what it waits for from here on is the server, however long.
    fuse::up(&device)?;
    let client = Arc::new(Client::connect(config, held).map_err(io::Error::other)?);
    let clock = glidenfs_kernels::ownership::holder::Clock {
        now: Default::default(),
        generation: 0,
    };
    let owned = Owned::open(&kept, ring, fresh, clock)?;
    let owner_state = Arc::new(Owner::new(owned, tree)?);
    owner_state.resume(name, unanswered.iter().copied());
    // Before any request is served: one the guest kernel no longer has open
    // is over, and so is what it had at the server.
    let held = unanswered.into_iter().map(CrossId).collect();
    owner_state.event(Event::Unanswered { held }, owner_state.clock())?;
    let folder: Vec<&[u8]> = settings.folder.iter().map(Vec::as_slice).collect();
    let notifier = fuse::Notifier::new(&device)?;
    let mount = Mount::new(client, owner_state, name, notifier)?;
    mount.lend(settings.route, owner)?;
    mount.find_root(&folder)?;
    fuse::serve(device, FUSE, Arc::clone(&mount))?;
    mount.leave();
    Ok(())
}
