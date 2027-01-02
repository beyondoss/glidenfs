//! Every mount of one process. Each is served by threads of its own, and ends
//! alone: a mount that fails or panics is aborted, and the others go on.
//!
//! Of each, the service manager keeps the device, the memory file and the root
//! folder ([`Store`]). A process started with them serves the mounts on from
//! where the last one stopped, whether it was killed, or replaced by a newer
//! binary. Without a store a process that ends takes its mounts with it.
use crate::metrics::{Build, Now, Part};
use crate::{
    fuse::{self, Device},
    log, mount,
    mount::{FUSE, Failed, Mount, Settings, Snapshots},
    nfs::Route,
    platform::Platform,
    pool::{self, End},
    service::{self, Store},
    sync::lock,
};
use glidenfs_wire::metrics::Text;
use glidenfs_wire::{
    codec::Xdr,
    xdr::{Coded, Input, Malformed, Output},
};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsStr,
    io::{self, Write},
    net::SocketAddr,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::FileExt, net::UnixStream},
    },
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, atomic::AtomicBool, mpsc},
    thread,
    time::{Duration, Instant, SystemTime},
};

/// How long a mount taken up again, with no server to be had, answers what is
/// asked of it with EIO before it tries the server again.
const RETRY: Duration = Duration::from_secs(10);
/// The longest a stopping process goes on sending its logs, however well the
/// server takes them. Shorter than the lease, and than a unit's stop.
const STOP: Duration = Duration::from_secs(60);
/// The longest a stop waits for a mount that was unmounted to end.
const UNMOUNTED: Duration = Duration::from_secs(10);
/// The most bytes of a path or a name in a mount's description.
const WORD: usize = 4096;
/// The most names of a folder.
const DEPTH: u32 = 256;
/// What each descriptor kept of a mount is, after `gnfs-<mount>-`.
pub(crate) const KINDS: [&str; 3] = ["device", "memory", "folder"];

/// One mount: where, and of what.
#[derive(Clone, Debug)]
pub struct Spec {
    /// The folder of the guest it is mounted on.
    pub target: PathBuf,
    /// What is mounted, and how.
    pub settings: Settings,
}

/// A mount and the compaction setting it found, as the memory file keeps them.
pub(crate) struct Described {
    pub(crate) spec: Spec,
    pub(crate) compaction: Option<String>,
}

fn put(out: &mut Output, bytes: &[u8]) -> Coded<()> {
    out.opaque(bytes)
}

fn path(x: &mut Input<'_>) -> Coded<PathBuf> {
    Ok(PathBuf::from(OsStr::from_bytes(x.opaque(WORD)?)))
}

fn millis(of: Duration) -> Coded<u64> {
    u64::try_from(of.as_millis()).map_err(|_| Malformed)
}

impl<'a> Xdr<'a> for Described {
    fn encode(&self, out: &mut Output) -> Coded<()> {
        let Spec { target, settings } = &self.spec;
        put(out, target.as_os_str().as_bytes())?;
        put(out, settings.route.server.to_string().as_bytes())?;
        out.word(u32::from(settings.route.privileged_port));
        out.quad(millis(settings.route.stall)?);
        out.word(u32::try_from(settings.folder.len()).map_err(|_| Malformed)?);
        for name in &settings.folder {
            put(out, name)?;
        }
        put(out, settings.ring.as_os_str().as_bytes())?;
        out.quad(millis(settings.patience)?);
        put(out, settings.boot_id.as_os_str().as_bytes())?;
        match &settings.snapshots {
            Snapshots::Never => out.word(0),
            Snapshots::Told(page) => {
                out.word(1);
                put(out, page.as_os_str().as_bytes())?;
            }
        }
        out.word(u32::from(self.compaction.is_some()));
        match &self.compaction {
            Some(before) => put(out, before.as_bytes()),
            None => Ok(()),
        }
    }

    fn decode(x: &mut Input<'a>) -> Coded<Self> {
        let target = path(x)?;
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).map_err(|_| Malformed);
        let server: SocketAddr = text(x.opaque(WORD)?)?.parse().map_err(|_| Malformed)?;
        let privileged_port = x.boolean()?;
        let stall = Duration::from_millis(x.quad()?);
        let names = x.word()?;
        if names > DEPTH {
            return Err(Malformed);
        }
        let folder = (0..names)
            .map(|_| x.opaque(WORD).map(<[u8]>::to_vec))
            .collect::<Coded<_>>()?;
        let ring = path(x)?;
        let patience = Duration::from_millis(x.quad()?);
        let boot_id = path(x)?;
        let snapshots = match x.word()? {
            0 => Snapshots::Never,
            1 => Snapshots::Told(path(x)?),
            _ => return Err(Malformed),
        };
        let compaction = x.boolean()?.then(|| text(x.opaque(WORD)?)).transpose()?;
        Ok(Self {
            spec: Spec {
                target,
                settings: Settings {
                    route: Route {
                        server,
                        privileged_port,
                        stall,
                    },
                    folder,
                    ring,
                    patience,
                    boot_id,
                    snapshots,
                },
            },
            compaction,
        })
    }
}

/// Where `device` keeps its description: its length, then its XDR.
fn description(device: &Device) -> io::Result<(std::fs::File, u64)> {
    let (file, base) = device.reserved(FUSE)?;
    Ok((file, mount::spec_at(base)))
}

fn write_description(device: &Device, described: &Described) -> io::Result<()> {
    let mut out = Output::default();
    described
        .encode(&mut out)
        .map_err(|_| io::Error::other("a mount that cannot be described"))?;
    let (file, at) = description(device)?;
    let length = u32::try_from(out.0.len()).map_err(io::Error::other)?;
    file.write_all_at(&out.0, at + 4)?;
    file.write_all_at(&length.to_le_bytes(), at)
}

fn read_description(memory: &OwnedFd) -> io::Result<Described> {
    let file = std::fs::File::from(memory.try_clone()?);
    let base = Device::kept_base(FUSE)?;
    let at = mount::spec_at(base);
    let mut length = [0; 4];
    file.read_exact_at(&mut length, at)?;
    let mut bytes = vec![0; (u32::from_le_bytes(length) as usize).min(1 << 16)];
    file.read_exact_at(&mut bytes, at + 4)?;
    let mut input = Input(&bytes);
    Described::decode(&mut input)
        .and_then(|d| input.end().map(|()| d))
        .map_err(|_| io::Error::other("a mount's description does not decode"))
}

/// A mount being served.
struct Live {
    spec: Spec,
    device: Arc<Device>,
    /// Its `major:minor`, by which the mount table is looked in.
    id: String,
    /// The name its descriptors are kept under.
    name: String,
    done: Arc<Done>,
    /// The mount itself, once it serves.
    mount: Arc<OnceLock<Arc<Mount>>>,
}

/// Set once a mount is served no more.
#[derive(Default)]
struct Done(Mutex<bool>, Condvar);

impl Done {
    fn set(&self) {
        *lock(&self.0) = true;
        self.1.notify_all();
    }

    fn is_set(&self) -> bool {
        *lock(&self.0)
    }

    fn wait(&self) {
        let held = lock(&self.0);
        let _held = self
            .1
            .wait_while(held, |done| !*done)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// The mounts of this process.
pub struct Mounts {
    store: Arc<Store>,
    live: Mutex<HashMap<PathBuf, Live>>,
    /// Targets being mounted on.
    adding: Mutex<HashSet<PathBuf>>,
    /// Held while the platform's word is said: a mount's page takes one thing
    /// at a time.
    saying: Mutex<()>,
    /// A byte for each mount thread that ends.
    ended: (UnixStream, UnixStream),
    /// When the process started.
    started: Instant,
}

/// Have a mount served. `over` hears when it is not. `first` hears whether it
/// came to serve, and then a failure to start ends it; a mount taken up again
/// has no `first`, and waits for its server.
fn run(
    device: &Arc<Device>,
    settings: &Settings,
    mut first: Option<mpsc::Sender<io::Result<()>>>,
    over: &Arc<End>,
    mount: &Arc<OnceLock<Arc<Mount>>>,
) {
    loop {
        let added = first.clone();
        let serving = || {
            if let Some(added) = &added {
                // Nobody waits for one already given up.
                let _ = added.send(Ok(()));
            }
        };
        match mount::work(device, settings, serving, over, mount) {
            Ok(()) => return,
            Err(Failed::Serving(e)) => return over.raise(Err(e)),
            Err(Failed::Starting(e)) => {
                if let Some(first) = first.take() {
                    let _ = first.send(Err(io::Error::new(e.kind(), e.to_string())));
                    return over.raise(Err(e));
                }
                log(format_args!("what is asked of the mount gets EIO: {e}"));
                match fuse::refuse(device, FUSE, RETRY) {
                    Ok(true) => {}
                    Ok(false) => return over.raise(Ok(())),
                    Err(e) => return over.raise(Err(e)),
                }
            }
        }
    }
}

impl Mounts {
    /// No mounts, kept by `store`.
    pub fn new(store: Store) -> io::Result<Self> {
        let ended = UnixStream::pair()?;
        ended.0.set_nonblocking(true)?;
        more_descriptors();
        if !store.keeps() {
            log(format_args!(
                "no descriptor store: the mounts end when this process does"
            ));
        }
        Ok(Self {
            store: Arc::new(store),
            live: Mutex::default(),
            adding: Mutex::default(),
            saying: Mutex::default(),
            ended,
            started: Instant::now(),
        })
    }

    /// Take up every mount the manager started this process with.
    pub fn adopt(&self) -> io::Result<()> {
        self.take_up(service::taken()?)
    }

    /// Serve on from the descriptors of another process's mounts, each named
    /// `gnfs-<mount>-<kind>` ([`Mounts::descriptors`]).
    pub(crate) fn take_up(&self, fds: Vec<(String, OwnedFd)>) -> io::Result<()> {
        let mut kept: BTreeMap<String, [Option<OwnedFd>; 3]> = BTreeMap::new();
        for (name, fd) in fds {
            let found = name
                .rsplit_once('-')
                .and_then(|(mount, kind)| Some((mount, KINDS.iter().position(|k| *k == kind)?)));
            let Some((mount, kind)) = found else {
                continue;
            };
            if let Some(at) = kept.entry(mount.to_owned()).or_default().get_mut(kind) {
                *at = Some(fd);
            }
        }
        for (name, fds) in kept {
            let [Some(device), Some(memory), Some(folder)] = fds else {
                // The process died while it was storing them.
                log(format_args!("{name} was kept in part, and is let go"));
                self.forget(&name);
                continue;
            };
            let described = match read_description(&memory) {
                Ok(described) => described,
                Err(e) => {
                    log(format_args!(
                        "mount_ended_total: {name} cannot be taken up: {e}"
                    ));
                    self.forget(&name);
                    continue;
                }
            };
            let device = Device::kept(device, memory, Some(folder), described.compaction);
            let id = fuse::device_at(&described.spec.target)?.unwrap_or_default();
            self.start(Arc::new(device), described.spec, id, name, None)?;
        }
        Ok(())
    }

    /// Call `each` with the name and the three descriptors of every mount.
    pub(crate) fn descriptors(
        &self,
        mut each: impl FnMut(&str, [BorrowedFd<'_>; 3]) -> io::Result<()>,
    ) -> io::Result<()> {
        lock(&self.live).values().try_for_each(|live| {
            // Without its folder a mount is unmounted, and on its way out.
            let Some(folder) = live.device.folder() else {
                return Ok(());
            };
            let (fuse, memory) = live.device.descriptors();
            each(&live.name, [fuse, memory, folder.as_fd()])
        })
    }

    /// The text of every mount's metrics, and the process's.
    pub(crate) fn metrics(&self) -> Text {
        let process = Now::default();
        if let Some(build) = process.build.of(Build::This) {
            build.set(1_u64);
        }
        let started = SystemTime::now()
            .checked_sub(self.started.elapsed())
            .and_then(|at| at.duration_since(SystemTime::UNIX_EPOCH).ok());
        if let Some(started) = started {
            process.started.set(started.as_secs());
        }
        // A mount being added or removed may hold the list for as long as a
        // server takes to answer it.
        let served: Vec<_> = match self.live.try_lock() {
            Ok(live) => live
                .values()
                .filter_map(|live| Some((live.id.clone(), Arc::clone(live.mount.get()?))))
                .collect(),
            Err(_) => {
                process.unread(Part::Mounts);
                Vec::new()
            }
        };
        let measured: Vec<_> = served
            .iter()
            // By the device number, which `/proc/self/mountinfo` puts beside
            // the path: no path is a label.
            .map(|(device, mount)| {
                let now = Now::default();
                mount.measure(&now);
                (format!("mount=\"{device}\""), Some(mount.stats()), now)
            })
            .collect();
        crate::metrics::text(&measured, &process)
    }

    /// Mount `spec`, and return once programs are answered on it. A target
    /// that has this very mount is left as it is.
    pub fn add(&self, spec: Spec) -> io::Result<()> {
        let target = spec.target.clone();
        if !lock(&self.adding).insert(target.clone()) {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "a mount is being added there",
            ));
        }
        let added = self.add_alone(spec);
        lock(&self.adding).remove(&target);
        added
    }

    fn add_alone(&self, spec: Spec) -> io::Result<()> {
        if let Some(there) = lock(&self.live).get(&spec.target) {
            let same = there.spec.settings.folder == spec.settings.folder
                && there.spec.settings.route.server == spec.settings.route.server;
            return if same {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "another mount is there",
                ))
            };
        }
        let device = Arc::new(mount::attach(&spec.target)?);
        let made = self.keep(&device, &spec);
        let (name, id) = match made {
            Ok(made) => made,
            Err(e) => {
                abort(&spec.target);
                return Err(e);
            }
        };
        let (served, told) = mpsc::channel();
        let target = spec.target.clone();
        self.start(device, spec, id, name, Some(served))?;
        let outcome = told
            .recv()
            .unwrap_or_else(|_| Err(io::Error::other("the mount ended as it began")));
        if outcome.is_err() {
            self.remove(&target)?;
        }
        outcome
    }

    /// Describe `device`'s mount and hand it to the store. Nothing has been
    /// asked of it that a death here would leave unanswered.
    fn keep(&self, device: &Device, spec: &Spec) -> io::Result<(String, String)> {
        write_description(
            device,
            &Described {
                spec: spec.clone(),
                compaction: device.compaction().map(str::to_owned),
            },
        )?;
        let id = fuse::device_at(&spec.target)?
            .ok_or_else(|| io::Error::other("the mount is not in the mount table"))?;
        let mut random = [0; 8];
        io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut random)?;
        let name = format!("gnfs-{:016x}", u64::from_le_bytes(random));
        let folder = device
            .folder()
            .ok_or_else(|| io::Error::other("a new mount without its folder"))?;
        let (fuse, memory) = device.descriptors();
        let fds = [fuse, memory, folder.as_fd()];
        for (kind, fd) in KINDS.iter().zip(fds) {
            if let Err(e) = self.store.keep(&format!("{name}-{kind}"), fd) {
                self.forget(&name);
                return Err(e);
            }
        }
        Ok((name, id))
    }

    fn forget(&self, name: &str) {
        for kind in KINDS {
            if let Err(e) = self.store.forget(&format!("{name}-{kind}")) {
                log(format_args!("{name}-{kind} stays stored: {e}"));
            }
        }
    }

    /// Serve `device` on the pool's threads.
    fn start(
        &self,
        device: Arc<Device>,
        spec: Spec,
        id: String,
        name: String,
        first: Option<mpsc::Sender<io::Result<()>>>,
    ) -> io::Result<()> {
        let mut ended = self.ended.1.try_clone()?;
        let (serving, settings, target) = (
            Arc::clone(&device),
            spec.settings.clone(),
            spec.target.clone(),
        );
        let ours = id.clone();
        let done = Arc::new(Done::default());
        let finished = Arc::clone(&done);
        let over = End::new(move |why: io::Result<()>| {
            if let Err(why) = why {
                log(format_args!(
                    "mount_ended_total: {} is aborted: {why}",
                    target.display()
                ));
            }
            // Over with its mount still there: it failed, or was aborted by
            // hand. Its programs are not left waiting.
            serving.let_go();
            if fuse::device_at(&target).is_ok_and(|id| id.is_some_and(|id| id == ours)) {
                abort(&target);
            }
            finished.set();
            if let Err(e) = ended.write_all(&[0]) {
                log(format_args!("a mount's end is not heard: {e}"));
            }
        });
        let (serving, settings) = (Arc::clone(&device), settings);
        let mount = Arc::new(OnceLock::new());
        let made = Arc::clone(&mount);
        pool::pool()?.run(move || {
            let ran = catch_unwind(AssertUnwindSafe(|| {
                run(&serving, &settings, first, &over, &made);
            }));
            if ran.is_err() {
                over.raise(Err(io::Error::other("it panicked")));
            }
        });
        let target = spec.target.clone();
        let live = Live {
            spec,
            device,
            id,
            name,
            done,
            mount,
        };
        lock(&self.live).insert(target, live);
        Ok(())
    }

    /// Have every mount send what it holds and borrow no more
    /// ([`Platform::prepare_sleep`]): the targets of those that did not within
    /// `patience`. A mount added afterwards has not heard of it.
    pub fn prepare_sleep(&self, patience: Duration) -> io::Result<Vec<PathBuf>> {
        self.say_all(|platform| platform.prepare_sleep(patience))
    }

    /// Tell every mount the machine resumed, as the one that slept or as a copy
    /// ([`Platform::woke`]): the targets of those that did not take the word.
    pub fn woke(&self, copy: bool) -> io::Result<Vec<PathBuf>> {
        self.say_all(|platform| platform.woke(copy).map(|()| true))
    }

    /// `say` to every mount at once, and the targets of those that did not say
    /// yes.
    fn say_all(
        &self,
        say: impl Fn(&Platform) -> io::Result<bool> + Sync,
    ) -> io::Result<Vec<PathBuf>> {
        let _one = lock(&self.saying);
        let mounts: Vec<(PathBuf, Arc<Device>, Snapshots)> = lock(&self.live)
            .iter()
            .map(|(target, live)| {
                let snapshots = live.spec.settings.snapshots.clone();
                (target.clone(), Arc::clone(&live.device), snapshots)
            })
            .collect();
        let one = |(target, device, snapshots): &(PathBuf, Arc<Device>, Snapshots)| {
            let said = mount::platform(device.descriptors().1, snapshots).and_then(|p| say(&p));
            match said {
                Ok(true) => None,
                Ok(false) => Some(target.clone()),
                Err(e) => {
                    log(format_args!("{}: {e}", target.display()));
                    Some(target.clone())
                }
            }
        };
        let one = &one;
        thread::scope(|scope| {
            let asked = mounts
                .iter()
                .map(|mount| thread::Builder::new().spawn_scoped(scope, move || one(mount)))
                .collect::<io::Result<Vec<_>>>()?;
            let mut refused = Vec::new();
            for answer in asked {
                let answer = answer.join();
                refused.extend(answer.map_err(|_| io::Error::other("a mount's word panicked"))?);
            }
            refused.sort();
            Ok(refused)
        })
    }

    /// Unmount `target`, send and give back what it holds, and forget it. One
    /// that is not there is done.
    pub fn remove(&self, target: &Path) -> io::Result<()> {
        let Some(live) = lock(&self.live).remove(target) else {
            return Ok(());
        };
        if fuse::device_at(target)?.as_deref() == Some(live.id.as_str()) {
            // It may have ended and been unmounted meanwhile.
            if let Err(e) = fuse::detach(target)
                && fuse::device_at(target)?.is_some_and(|id| id == live.id)
            {
                lock(&self.live).insert(target.to_owned(), live);
                return Err(e);
            }
        }
        self.over(live);
        Ok(())
    }

    /// Take every mount of this process out of the mount table, and no other.
    /// One still in use goes as its last file is closed. Nothing is waited for:
    /// each ends as at any unmount, or is given back as the process stops.
    pub fn unmount(&self) -> io::Result<()> {
        let mut mounted: Vec<(PathBuf, String)> = lock(&self.live)
            .iter()
            .map(|(target, live)| (target.clone(), live.id.clone()))
            .collect();
        // Deepest first: one may be inside another.
        mounted.sort_by_key(|(target, _)| std::cmp::Reverse(target.components().count()));
        let mut failed = Ok(());
        for (target, id) in &mounted {
            if fuse::device_at(target)?.as_ref() == Some(id)
                && let Err(e) = fuse::detach(target)
            {
                log(format_args!("{} stays mounted: {e}", target.display()));
                failed = Err(e);
            }
        }
        failed
    }

    /// Close the folder of a mount that left the mount table, the store's
    /// copy first: its file system ends when the last one is closed.
    fn release(&self, live: &Live) {
        if live.device.folder().is_none() {
            return;
        }
        if let Err(e) = self.store.forget(&format!("{}-{}", live.name, KINDS[2])) {
            log(format_args!("{}'s folder stays stored: {e}", live.name));
        }
        live.device.let_go();
    }

    fn over(&self, live: Live) {
        self.release(&live);
        live.done.wait();
        self.forget(&live.name);
    }

    /// Whether no mount is left.
    pub fn is_empty(&self) -> bool {
        lock(&self.live).is_empty()
    }

    /// The process is to end: every mount sends its log and gives its grants
    /// back, all at once, and stays mounted for the next process. One that was
    /// unmounted meanwhile is let end, as at any unmount. The `O_APPEND` writes
    /// already sent are answered first. Then no more calls
    /// are read, and those being answered are finished.
    fn stop(&self) -> io::Result<()> {
        self.look()?;
        let by = Instant::now() + STOP;
        let mounts: Vec<Arc<Mount>> = lock(&self.live)
            .values()
            .filter_map(|live| live.mount.get().cloned())
            .collect();
        thread::scope(|scope| {
            for mount in &mounts {
                let one = thread::Builder::new().spawn_scoped(scope, || mount.give_all_back(by));
                if let Err(e) = one {
                    log(format_args!("no thread to give a mount back on: {e}"));
                    mount.give_all_back(by);
                }
            }
        });
        let by = Instant::now() + UNMOUNTED;
        while Instant::now() < by {
            self.look()?;
            let table = std::fs::read_to_string("/proc/self/mountinfo")?;
            let ending = |live: &Live| !fuse::listed(&table, &live.id);
            if !lock(&self.live).values().any(ending) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let by = Instant::now() + UNMOUNTED;
        let left: usize = mounts.iter().map(|mount| mount.finish_appends(by)).sum();
        if left > 0 {
            log(format_args!(
                "stopped_unfinished: {left} O_APPEND writes are unanswered; their programs get EIO"
            ));
        }
        Ok(())
    }

    /// Serve until every mount is unmounted, or for good if `stay`: the folder
    /// of one that left the mount table is closed, which ends its file system.
    /// SIGTERM or SIGINT ends it too, with the mounts given back what they
    /// held and left mounted; a second one ends the process where it is.
    pub fn wait(&self, stay: bool) -> io::Result<()> {
        let table = std::fs::File::open("/proc/self/mountinfo")?;
        let stopped = stop_asked()?;
        while stay || !self.is_empty() {
            let mut fds = [
                // The kernel says a mount table changed as an error.
                PollFd::new(&table, PollFlags::PRI),
                PollFd::new(&self.ended.0, PollFlags::IN),
                PollFd::new(&stopped, PollFlags::IN),
            ];
            let look = Timespec {
                tv_sec: 1,
                tv_nsec: 0,
            };
            match poll(&mut fds, Some(&look)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
            if fds.get(2).is_some_and(|fd| !fd.revents().is_empty()) {
                return self.stop();
            }
            self.look()?;
        }
        Ok(())
    }

    /// Close the folders of mounts that have been unmounted, and forget the
    /// mounts whose threads have ended.
    pub fn look(&self) -> io::Result<()> {
        let mut bytes = [0; 64];
        while matches!(io::Read::read(&mut &self.ended.0, &mut bytes), Ok(1..)) {}
        let table = std::fs::read_to_string("/proc/self/mountinfo")?;
        let done: Vec<Live> = {
            let mut live = lock(&self.live);
            for mount in live.values() {
                if !fuse::listed(&table, &mount.id) {
                    self.release(mount);
                }
            }
            let ended: Vec<PathBuf> = live
                .iter()
                .filter(|(_, mount)| mount.done.is_set())
                .map(|(target, _)| target.clone())
                .collect();
            ended.iter().filter_map(|t| live.remove(t)).collect()
        };
        done.into_iter().for_each(|mount| self.over(mount));
        Ok(())
    }
}

/// Readable once the process is asked to stop. A signal that follows one ends
/// the process at once: what it holds is in the memory files and the logs, as
/// at any death.
fn stop_asked() -> io::Result<UnixStream> {
    let (told, tell) = UnixStream::pair()?;
    let asked = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        // In this order: the first signal only arms the next.
        signal_hook::flag::register_conditional_shutdown(signal, 0, Arc::clone(&asked))?;
        signal_hook::flag::register(signal, Arc::clone(&asked))?;
        signal_hook::low_level::pipe::register(signal, tell.try_clone()?)?;
    }
    Ok(told)
}

/// Each mount holds a dozen descriptors, and the usual soft limit is 1,024:
/// take what the hard limit allows.
fn more_descriptors() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    let mut limit = getrlimit(Resource::Nofile);
    limit.current = limit.maximum;
    if let Err(e) = setrlimit(Resource::Nofile, limit) {
        log(format_args!("the descriptor limit stays: {e}"));
    }
}

/// Abort what is mounted at `target`: its programs get an error at once.
fn abort(target: &Path) {
    use rustix::mount::{UnmountFlags, unmount};
    if let Err(e) = unmount(target, UnmountFlags::FORCE | UnmountFlags::DETACH)
        && e != rustix::io::Errno::INVAL
        && e != rustix::io::Errno::NOENT
    {
        log(format_args!("{} stays mounted: {e}", target.display()));
    }
}

/// The product's process: take up what the manager kept, add each of `specs`
/// not among it, and serve until none is mounted.
pub fn serve(specs: Vec<Spec>) -> io::Result<()> {
    let mounts = Mounts::new(Store::from_env())?;
    mounts.adopt()?;
    for spec in specs {
        mounts.add(spec)?;
    }
    mounts.wait(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unit test: the description is what a newer binary reads of an older
    /// one's mount, field by field.
    #[test]
    fn a_description_reads_back() -> Coded<()> {
        let described = Described {
            spec: Spec {
                target: "/mnt/a b".into(),
                settings: Settings {
                    route: Route {
                        server: SocketAddr::from(([10, 0, 0, 1], 2049)),
                        privileged_port: true,
                        stall: Duration::from_millis(20_001),
                    },
                    folder: vec![b"v000".to_vec(), b"deep".to_vec()],
                    ring: "/var/lib/ring".into(),
                    patience: Duration::from_secs(120),
                    boot_id: "/boot".into(),
                    snapshots: Snapshots::Told("/dev/vmclock0".into()),
                },
            },
            compaction: Some("1\n".into()),
        };
        let mut out = Output::default();
        described.encode(&mut out)?;
        let mut input = Input(&out.0);
        let back = Described::decode(&mut input)?;
        input.end()?;
        assert_eq!(format!("{:?}", back.spec), format!("{:?}", described.spec));
        assert_eq!(back.compaction, described.compaction);
        Ok(())
    }
}
