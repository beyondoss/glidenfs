//! One mount: [`attach`] makes what outlives a process, [`work`] serves it,
//! and may be ended at any instant.
use super::Mount;
use crate::{
    cache,
    fuse::{self, Device},
    holder::Owned,
    kept::{Geometry, Kept, Medium, NfsStore},
    log,
    nfs::{self, Client, Route},
    owner::Owner,
    platform::{Counter, Platform, Snapshots, VmClock, Words},
    pool::{self, End, Lane, Pool},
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
    os::{fd::BorrowedFd, unix::fs::FileExt},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, Weak, atomic::Ordering},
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
    /// The node counts, mapped.
    counts: Words,
}

impl Medium for Reserved {
    fn read_at(&self, into: &mut [u8], at: u64) -> io::Result<()> {
        self.file.read_exact_at(into, self.base.saturating_add(at))
    }

    fn write_at(&self, from: &[u8], at: u64) -> io::Result<()> {
        self.file.write_all_at(from, self.base.saturating_add(at))
    }

    fn word(&self, at: u64) -> io::Result<u64> {
        let word = self.counts.at(self.base.saturating_add(at))?;
        Ok(u64::from_le(word.load(Ordering::Acquire)))
    }

    fn set_word(&self, at: u64, value: u64) -> io::Result<()> {
        let word = self.counts.at(self.base.saturating_add(at))?;
        word.store(value.to_le(), Ordering::Release);
        Ok(())
    }
}

fn medium(device: &Device) -> io::Result<Arc<dyn Medium>> {
    let (file, base) = device.reserved(FUSE)?;
    let (at, len) = Kept::counted(GEOMETRY);
    let counts = Words::map(&file, base.saturating_add(at), len)?;
    Ok(Arc::new(Reserved { file, base, counts }))
}

/// Mount at `target` and lay out what outlives a process.
pub fn attach(target: &Path) -> io::Result<Device> {
    lay_out(fuse::attach(target, FUSE)?)
}

/// [`attach`] for a device that is no mount.
#[cfg(feature = "fixture")]
pub fn unmounted(fuse: std::os::fd::OwnedFd) -> io::Result<Device> {
    lay_out(Device::unmounted(fuse, FUSE)?)
}

/// Serve `device` until its other end goes, as [`crate::mounts`] would.
#[cfg(feature = "fixture")]
pub fn serve(device: &Arc<Device>, settings: &Settings) -> io::Result<()> {
    let (over, told) = std::sync::mpsc::channel();
    let end = End::new(move |why| drop(over.send(why)));
    match work(device, settings, || (), &end, &Arc::default()) {
        Ok(()) => told.recv().map_err(io::Error::other)?,
        Err(Failed::Starting(e) | Failed::Serving(e)) => Err(e),
    }
}

/// Make room in `device`'s memory file for what outlives a process.
fn lay_out(device: Device) -> io::Result<Device> {
    let (_, base) = device.reserved(FUSE)?;
    let end = spec_at(base).saturating_add(SPEC);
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

/// Where in the memory file the mount's own description is, after the page.
pub(crate) fn spec_at(base: u64) -> u64 {
    platform_at(base).saturating_add(1 << 16)
}

/// The most bytes of it.
const SPEC: u64 = 1 << 16;

/// How `device`'s mount is told of sleeps and copies.
/// `memory` is the mount's memory file, which its service manager keeps.
pub fn platform(memory: BorrowedFd<'_>, snapshots: &Snapshots) -> io::Result<Platform> {
    let memory = File::from(memory.try_clone_to_owned()?);
    let page = Platform::open(&memory, platform_at(Device::kept_base(FUSE)?))?;
    // A mount whose page cannot be read says so as it starts.
    let counter = match snapshots {
        Snapshots::Never => Counter::Still,
        Snapshots::Told(path) => VmClock::open(path).map_or(Counter::Unreadable, Counter::Page),
    };
    Ok(page.counting(counter))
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

/// Why [`work`] ended before its mount was unmounted.
#[derive(Debug)]
pub enum Failed {
    /// Nothing was served yet: it may be tried again.
    Starting(io::Error),
    /// Something failed while serving, and the mount is to end.
    Serving(io::Error),
}

/// Have the mount of `device` served until it is unmounted or something
/// fails, which `over` then hears. `serving` is called once what a program asks
/// is about to be answered. The mount is put in `leaving` once it is made.
pub(crate) fn work(
    device: &Arc<Device>,
    settings: &Settings,
    serving: impl FnOnce(),
    over: &Arc<End>,
    leaving: &Arc<OnceLock<Arc<Mount>>>,
) -> Result<(), Failed> {
    let (left, over) = (Arc::clone(leaving), Arc::clone(over));
    let end = End::new(move |why: io::Result<()>| {
        if why.is_ok()
            && let Some(mount) = left.get()
        {
            mount.leave();
        }
        over.raise(why);
    });
    let mount = start(device, settings, &end)?;
    // Set here only.
    let _ = leaving.set(Arc::clone(&mount));
    serving();
    fuse::start(device, FUSE, mount, &end).map_err(Failed::Serving)
}

/// The mount as a process takes it up: its session, its log and its folder.
fn start(device: &Arc<Device>, settings: &Settings, end: &Arc<End>) -> Result<Arc<Mount>, Failed> {
    let (client, owned, borrows, owner) = connect(device, settings).map_err(Failed::Starting)?;
    // What fails from here on has work of its own behind it, and is not tried
    // again.
    finish(device, settings, client, owned, borrows, owner, end).map_err(Failed::Serving)
}

/// The session with the server, and what is kept read back.
fn connect(
    device: &Device,
    settings: &Settings,
) -> io::Result<(Arc<Client>, Arc<Owner>, bool, OwnerId)> {
    ring::folder(&settings.ring)?;
    let kept = Kept::open(medium(device)?, GEOMETRY)?;
    let name = kept.mount()?;
    let owner = ring::identity(&settings.ring, first_owner(name))?;
    let mut ring = Ring::open(&settings.ring, owner)?;
    let booted = ring::Booted::of(&settings.ring, &settings.boot_id, name, ring.latest_boot())?;
    ring.booted(booted);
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
    let clock = glidenfs_kernels::ownership::holder::Clock {
        now: Default::default(),
        generation: fresh.generation,
    };
    let owned = Owned::open(&kept, ring, fresh, clock)?;
    let unworded = counter.again(owned.holder().generation) != owned.holder().generation;
    let client = Client::connect_while(config, held, unworded).map_err(io::Error::other)?;
    let client = Arc::new(client);
    let owner_state = Arc::new(Owner::new(owned, tree)?.counting(counter));
    owner_state.resume(name, unanswered.iter().copied());
    // Before any request is served: one the guest kernel no longer has open
    // is over, and so is what it had at the server.
    let held = unanswered.into_iter().map(CrossId).collect();
    owner_state.event(Event::Unanswered { held }, owner_state.clock())?;
    Ok((client, owner_state, borrows, owner))
}

/// The mount over its session, its link and its folder.
fn finish(
    device: &Arc<Device>,
    settings: &Settings,
    client: Arc<Client>,
    owner_state: Arc<Owner>,
    borrows: bool,
    owner: OwnerId,
    end: &Arc<End>,
) -> io::Result<Arc<Mount>> {
    let name = Kept::open(medium(device)?, GEOMETRY)?.mount()?;
    let platform = platform(device.descriptors().1, &settings.snapshots)?;
    let folder: Vec<&[u8]> = settings.folder.iter().map(Vec::as_slice).collect();
    let notifier = fuse::Notifier::new(device)?;
    let mount = Mount::new(client, owner_state, name, notifier, device, end)?;
    mount.hears(platform, borrows, settings.ring.clone());
    mount.lend(settings.route, owner)?;
    mount.listen(end)?;
    mount.find_root(&folder)?;
    keep_lease(&mount, end)?;
    Ok(mount)
}

/// Keep the lease of a mount no program calls on, for as long as there is a
/// mount.
fn keep_lease(mount: &Arc<Mount>, end: &Arc<End>) -> io::Result<()> {
    let lease = Lane::new(1, end)?;
    renew_after(pool::pool()?, lease, Arc::downgrade(mount), Duration::ZERO);
    Ok(())
}

fn renew_after(pool: &'static Pool, lease: Arc<Lane>, mount: Weak<Mount>, pause: Duration) {
    pool.after(pause, move || {
        let again = Arc::clone(&lease);
        // It waits for the server, and one that panics ends the mount.
        lease.run(move || {
            let Some(held) = mount.upgrade() else { return };
            let next = held.client.keep_lease();
            drop(held);
            renew_after(pool, again, mount, next);
        });
    });
}
