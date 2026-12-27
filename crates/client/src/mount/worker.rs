//! The two processes of a mount: [`attach`] makes what the supervisor holds,
//! [`work`] is a worker from it, and may die at any instant.
use super::Mount;
use crate::{
    cache,
    fuse::{self, Device},
    holder::Owned,
    kept::{Geometry, Kept, Medium, NfsStore},
    log,
    nfs::{self, Client, Route},
    owner::Owner,
    platform::{self, Counter, Platform, Snapshots, VmClock},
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

/// How long [`unserved`] answers what has queued.
const DRAIN: Duration = Duration::from_secs(1);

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
    /// Whether the machine may be snapshotted, and how that is noticed.
    pub snapshots: Snapshots,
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
    let (_, base) = device.reserved(FUSE)?;
    let end = platform_at(base).saturating_add(platform::PAGE as u64);
    device.reserve(FUSE, end - base)?;
    Kept::create(medium(&device)?, GEOMETRY)?;
    Ok(device)
}

/// Where in the memory file the platform's page is: past what is kept, and on
/// a page of any size.
fn platform_at(base: u64) -> u64 {
    base.saturating_add(Kept::length(GEOMETRY))
        .next_multiple_of(1 << 16)
}

/// How the process holding `device` tells its workers of sleeps and copies.
/// Taken before [`crate::supervisor::supervise`], which takes the device.
pub fn platform(device: &Device) -> io::Result<Platform> {
    let (memory, base) = device.reserved(FUSE)?;
    Platform::open(&memory, platform_at(base))
}

fn counter(snapshots: &Snapshots) -> Counter {
    let Snapshots::Told(path) = snapshots else {
        return Counter::Still;
    };
    match VmClock::open(path) {
        Ok(page) => Counter::Page(page),
        Err(e) => {
            log(format_args!(
                "no folder is borrowed: {}: {e} (a machine that is never snapshotted says Snapshots::Never)",
                path.display()
            ));
            Counter::Unreadable
        }
    }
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
    let platform = platform(&device)?;
    let counter = counter(&settings.snapshots);
    let borrows = !matches!(counter, Counter::Unreadable);
    let mut fresh = Holder::new(LEASE, LEND, CAP_ENTRIES, CAP_BYTES, booted.number);
    fresh.generation = counter.generation();
    let tree = Tree::open(&kept)?;
    let held = Arc::new(NfsStore::open(&kept)?);
    let unanswered = device.unanswered(FUSE)?;
    let called = match ring::client_name(&settings.ring)? {
        Some(called) => called,
        None => kept.named(owner.0)?.to_le_bytes(),
    };
    let config = nfs::Config {
        route: settings.route,
        // Not the log's id of now: the same for the life of the mount. A copy
        // of the machine takes its own name instead.
        owner: [b"glidenfs-", called.as_slice()].concat(),
        // New at every mount: a mount that died without its goodbye left a
        // session under this client's name, and one of a new verifier ends it.
        verifier: name.0,
        slots: GEOMETRY.slots,
        patience: settings.patience,
        unanswered: unanswered.iter().copied().map(nfs::Unique).collect(),
    };
    // Up: what it waits for from here on is the server, however long.
    fuse::up(&device)?;
    let clock = glidenfs_kernels::ownership::holder::Clock {
        now: Default::default(),
        generation: fresh.generation,
    };
    let owned = Owned::open(&kept, ring, fresh, clock)?;
    let unworded = counter.again(owned.holder().generation) != owned.holder().generation;
    let client = match Client::connect_while(config, held, unworded) {
        Ok(client) => client,
        Err(e) => return unserved(&device, io::Error::other(e)),
    };
    let client = Arc::new(client);
    let owner_state = Arc::new(Owner::new(owned, tree)?.counting(counter));
    owner_state.resume(name, unanswered.iter().copied());
    // Before any request is served: one the guest kernel no longer has open
    // is over, and so is what it had at the server.
    let held = unanswered.into_iter().map(CrossId).collect();
    owner_state.event(Event::Unanswered { held }, owner_state.clock())?;
    let folder: Vec<&[u8]> = settings.folder.iter().map(Vec::as_slice).collect();
    let notifier = fuse::Notifier::new(&device)?;
    let mount = Mount::new(client, owner_state, name, notifier)?;
    mount.hears(platform, borrows, settings.ring.clone());
    mount.lend(settings.route, owner)?;
    mount.listen()?;
    if let Err(e) = mount.find_root(&folder) {
        return unserved(&device, e);
    }
    fuse::serve(device, FUSE, Arc::clone(&mount))?;
    mount.leave();
    Ok(())
}

/// The server gave no session, or no folder to mount, within the patience: what
/// programs have asked meanwhile gets EIO. Left queued, it would wait for the
/// next worker, which fails the same way, for ever. Ends well once the mount is
/// gone, so that its supervisor ends too.
fn unserved(device: &Device, why: io::Error) -> io::Result<()> {
    log(format_args!("what was asked of the mount gets EIO: {why}"));
    if fuse::refuse(device, FUSE, DRAIN)? {
        Err(why)
    } else {
        Ok(())
    }
}
