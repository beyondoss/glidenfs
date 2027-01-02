//! Carry out a plan of programs on mounts: the server, two machines with the real client and a link each, and what fails.

use crate::aim;
use crate::history::History;
use crate::kernel::{self, DIED, Handle, Kernel, NEVER, ROOT};
use crate::server;
use crate::story::{PORT, machine, start};
use sim_link::Link;
use sim_story::mount::{Act, BLOCKS, Event, FDS, FOLDERS, Fault, MACHINES, NAMES, Op, Outcome, PROGRAMS, State, Wake, What};
use sim_story::plan::{LinkState, Plan};
use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

type LayOut = unsafe extern "C" fn(i32) -> i32;
type Run = unsafe extern "C" fn(i32, i32, u16, u8) -> i32;

const LINKS: u16 = 3000;
/// The most blocks a looker reads of a file: more than a story appends.
const MOST: u64 = 200;

/// `sim_client_watch` of `client-node`.
type Watch = unsafe extern "C" fn(glidenfs_client::probe::Lending, glidenfs_client::probe::Watch);

struct Image(LayOut, Run, Watch);

fn load(lib: &Path, n: usize) -> Result<Image, String> {
    let found = server::own_copy(lib, &format!("client-{n}"), &[c"sim_client_lay_out", c"sim_client_run", c"sim_client_watch"])?;
    // SAFETY: those symbols have these signatures.
    Ok(unsafe {
        Image(
            std::mem::transmute::<*mut c_void, LayOut>(found[0]),
            std::mem::transmute::<*mut c_void, Run>(found[1]),
            std::mem::transmute::<*mut c_void, Watch>(found[2]),
        )
    })
}

/// One machine: its kernel, and the client's side of the mount, which outlives the client's processes.
struct Machine {
    number: u8,
    kernel: Arc<Kernel>,
    device: OwnedFd,
    memory: i32,
    up: Arc<Up>,
    boots: u32,
    starts: u32,
    runs: bool,
}

/// What a program finds on its machine, new at every boot.
#[derive(Clone)]
struct Booted {
    kernel: Arc<Kernel>,
    locks: Arc<Locks>,
}

struct Up(Mutex<Booted>, Condvar);

impl Up {
    /// The machine, once it is up.
    fn wait(&self) -> Booted {
        let booted = self.0.lock().expect("no panic");
        self.1.wait_while(booted, |b| b.kernel.is_down()).expect("no panic").clone()
    }
}

/// What Linux holds while it asks: a folder's lock, shared to look a name up in it and alone to change it, and a file's to write it.
#[derive(Default)]
struct Locks {
    folders: [RwLock<()>; FOLDERS as usize],
    files: Mutex<HashMap<u64, Arc<Mutex<()>>>>,
}

impl Machine {
    fn new(number: u8, image: &Image) -> Result<Self, String> {
        std::fs::create_dir(format!("machine-{number}")).map_err(|e| e.to_string())?;
        let (kernel, device, memory) = Self::boot(number, 1, image)?;
        let up = Arc::new(Up(Mutex::new(Booted { kernel: Arc::clone(&kernel), locks: Arc::default() }), Condvar::new()));
        Ok(Self { number, kernel, device, memory, up, boots: 1, starts: 0, runs: false })
    }

    /// A kernel, a mount laid out in memory, and a name for the boot.
    fn boot(number: u8, boot: u32, image: &Image) -> Result<(Arc<Kernel>, OwnedFd, i32), String> {
        std::fs::write(format!("machine-{number}/vmclock"), vmclock()).map_err(|e| e.to_string())?;
        std::fs::write(format!("machine-{number}/boot"), format!("machine {number} boot {boot}\n")).map_err(|e| e.to_string())?;
        let (kernel, device) = Kernel::new(&format!("fuse-{number}-{boot}.sock")).map_err(|e| format!("the device: {e}"))?;
        // SAFETY: the device is open.
        let memory = unsafe { image.0(device.as_raw_fd()) };
        if memory < 0 {
            return Err("no mount".into());
        }
        Ok((kernel, device, memory))
    }

    fn boot_again(&mut self, image: Image) -> Result<(), String> {
        crate::replay::woke(usize::from(self.number));
        crate::replay::booted(usize::from(self.number));
        self.boots += 1;
        (self.kernel, self.device, self.memory) = Self::boot(self.number, self.boots, &image)?;
        self.serve(image);
        *self.up.0.lock().expect("no panic") = Booted { kernel: Arc::clone(&self.kernel), locks: Arc::default() };
        self.up.1.notify_all();
        Ok(())
    }

    /// The process that serves the mount now.
    fn proc(&self) -> simos::Proc {
        simos::Proc(2000 + 1000 * u32::from(self.number) + self.starts)
    }

    fn serve(&mut self, image: Image) {
        self.starts += 1;
        self.runs = true;
        let (run, device, memory, number) = (image.1, self.device.as_raw_fd(), self.memory, self.number);
        let (lending, point) = crate::replay::MACHINES[usize::from(number)];
        // SAFETY: the watchers' types are of one build.
        unsafe { (image.2)(lending, point) };
        simos::spawn_in(self.proc(), move || {
            // SAFETY: the mount outlives the story.
            let ended = unsafe { run(device, memory, LINKS + u16::from(number), number) };
            panic!("the client ended with {ended}");
        });
    }
}

/// Where in a VMClock page its generation counter is.
const GENERATION: usize = 104;

/// Who says the platform's word to the mount of `machine`, whose memory file is `memory`.
fn platform(machine: usize, memory: std::os::fd::RawFd) -> std::io::Result<glidenfs_client::platform::Platform> {
    // SAFETY: the mount's memory outlives the story.
    let memory = unsafe { std::os::fd::BorrowedFd::borrow_raw(memory) };
    let counter = glidenfs_client::mount::Snapshots::Told(format!("machine-{machine}/vmclock").into());
    glidenfs_client::mount::platform(memory, &counter)
}

/// The VMClock page a machine boots with, as far as a mount reads it.
fn vmclock() -> Vec<u8> {
    let mut page = vec![0; 4096];
    page[0..4].copy_from_slice(&0x4b4c_4356_u32.to_le_bytes());
    page[8..10].copy_from_slice(&1_u16.to_le_bytes());
    // It has a generation counter.
    page[24..32].copy_from_slice(&(1_u64 << 8).to_le_bytes());
    page[GENERATION..GENERATION + 8].copy_from_slice(&1_u64.to_le_bytes());
    page
}

/// The machine is a snapshot restored from now on: its counter has moved.
fn copy(machine: usize) {
    use std::os::unix::fs::FileExt as _;
    let path = format!("machine-{machine}/vmclock");
    let page = std::fs::OpenOptions::new().read(true).write(true).open(path).expect("the page is there");
    let mut count = [0; 8];
    page.read_exact_at(&mut count, GENERATION as u64).expect("the page is whole");
    page.write_all_at(&(u64::from_le_bytes(count) + 1).to_le_bytes(), GENERATION as u64).expect("the page is written");
}

/// Why a program goes no further.
enum End {
    /// A call was never answered: its story is over.
    Hung,
    /// Its machine went down: another begins once it is up.
    Died,
}

struct Program {
    number: u8,
    kernel: Arc<Kernel>,
    locks: Arc<Locks>,
    up: Arc<Up>,
    history: History,
    fds: [Option<(Handle, u64)>; FDS as usize],
    /// Whether it may hold a lock: it then waits for none.
    holds: bool,
}

fn folder(name: u8) -> usize {
    usize::from(name / NAMES)
}

fn named(name: u8) -> String {
    format!("n{}", name % NAMES)
}

impl Program {
    fn new(number: u8, machine: &Machine, history: &History) -> Self {
        Self::on(number, Arc::clone(&machine.up), history)
    }

    fn on(number: u8, up: Arc<Up>, history: &History) -> Self {
        let Booted { kernel, locks } = up.wait();
        Self { number, kernel, locks, up, history: history.clone(), fds: [None; FDS as usize], holds: false }
    }

    /// Ask, and write down the question, and the answer when it comes.
    fn call<T>(
        &self,
        op: impl FnOnce(u64) -> Op,
        ask: impl FnOnce(&Kernel, u64) -> Result<T, i32>,
        told: impl FnOnce(&T) -> Outcome,
    ) -> Result<(u64, Result<T, i32>), End> {
        let (program, id) = (self.number, self.history.id());
        self.history.tell(Event::Asked { program, id, at_us: self.history.now(), op: op(id) });
        kernel::sent();
        let answer = ask(&self.kernel, id);
        let by = crate::replay::by(usize::from(program % MACHINES), &kernel::sent());
        let at_us = self.history.now();
        let outcome = match &answer {
            Ok(a) => told(a),
            Err(NEVER) => {
                self.history.tell(Event::Unanswered { program, id, at_us });
                return Err(End::Hung);
            }
            Err(DIED) => return Err(End::Died),
            Err(e) => Outcome::Errno(*e),
        };
        self.history.tell(Event::Answered { program, id, at_us, outcome, by });
        Ok((id, answer))
    }

    /// The node of a folder, which is there from before the story to its end.
    fn folder(&self, n: usize) -> Result<u64, End> {
        // Once more after EIO: a call that was out at three deaths of the client is not made again.
        let ask = || self.kernel.lookup(ROOT, &format!("d{n}"));
        match ask().or_else(|e| if e == 5 { ask() } else { Err(e) }) {
            Ok(node) => Ok(node),
            Err(NEVER) => {
                self.history.tell(Event::Unanswered { program: self.number, id: 0, at_us: self.history.now() });
                Err(End::Hung)
            }
            Err(DIED) => Err(End::Died),
            Err(e) => panic!("the folder d{n} is there, and its lookup says {e}"),
        }
    }

    fn lookup(&self, at: u64, name: u8) -> Result<Option<u64>, End> {
        let (_, found) = self.call(|_| Op::Lookup { name }, |k, _| k.lookup(at, &named(name)), |n| Outcome::Node(*n))?;
        Ok(found.ok())
    }

    fn open_node(&self, node: u64, append: bool) -> Result<Option<(Handle, u64)>, End> {
        let flags = if append { libc::O_APPEND } else { 0 };
        let (id, made) = self.call(|_| Op::Open { node, append }, |k, _| k.open(node, flags), |_| Outcome::Ok)?;
        Ok(made.ok().map(|h| (h, id)))
    }

    fn close(&self, (handle, open): (Handle, u64)) -> Result<(), End> {
        self.call(|_| Op::Flush { open }, |k, _| k.flush(handle, u64::from(self.number) + 1), |()| Outcome::Ok)?;
        self.call(|_| Op::Close { open }, |k, _| k.release(handle), |()| Outcome::Ok).map(drop)
    }

    fn read(&self, (handle, open): (Handle, u64), block: u8) -> Result<(), End> {
        let told = |bytes: &Vec<u8>| match bytes[..] {
            [] => Outcome::End,
            _ => Outcome::Value(u64::from_ne_bytes(bytes[..].try_into().expect("a block or the end"))),
        };
        self.call(|_| Op::Read { open, block }, |k, _| k.read(handle, u64::from(block) * 8, 8), told).map(drop)
    }

    fn size(&self, node: u64, by: Option<(Handle, u64)>) -> Result<Option<u64>, End> {
        let told = |&(len, links): &(u64, u32)| {
            assert_eq!(len % 8, 0, "a length of {len} bytes, of files written by eight");
            Outcome::Size { blocks: len / 8, links }
        };
        let (_, seen) = self.call(|_| Op::Size { open: by.map(|b| b.1), node }, |k, _| k.stat(node, by.map(|b| b.0)), told)?;
        Ok(seen.ok().map(|s| s.0 / 8))
    }

    fn list(&self, n: u8) -> Result<(), End> {
        let at = self.folder(usize::from(n))?;
        let told = |names: &Vec<String>| Outcome::Names((0..NAMES).filter(|m| names.contains(&named(*m))).fold(0, |b, m| b | 1 << m));
        self.call(|_| Op::List { folder: n }, |k, _| k.list(at), told).map(drop)
    }

    fn file(&self, node: u64) -> Arc<Mutex<()>> {
        Arc::clone(self.locks.files.lock().expect("no panic").entry(node).or_default())
    }

    /// False: there was nothing to act on.
    fn act(&mut self, act: Act) -> Result<bool, End> {
        let at = |fd: u8| self.fds[usize::from(fd)];
        let locks = Arc::clone(&self.locks);
        let alone = |n: usize| locks.folders[n].write().expect("no panic");
        let shared = |n: usize| locks.folders[n].read().expect("no panic");
        match act {
            Act::Open { fd, name, create, exclusive, append } => {
                if at(fd).is_some() {
                    return Ok(false);
                }
                let (reading, writing) = if create { (None, Some(alone(folder(name)))) } else { (Some(shared(folder(name))), None) };
                let parent = self.folder(folder(name))?;
                let made = match self.lookup(parent, name)? {
                    Some(_) if create && exclusive => None,
                    Some(node) => {
                        drop((reading, writing));
                        self.open_node(node, append)?
                    }
                    None if create => {
                        let flags = if append { libc::O_APPEND } else { 0 } | if exclusive { libc::O_EXCL } else { 0 };
                        let (id, made) = self.call(
                            |_| Op::Create { name, exclusive, append },
                            |k, _| k.create(parent, &named(name), flags),
                            |h| Outcome::Node(h.node),
                        )?;
                        made.ok().map(|h| (h, id))
                    }
                    None => None,
                };
                self.fds[usize::from(fd)] = made;
            }
            Act::Close { fd } => {
                let Some(open) = self.fds[usize::from(fd)].take() else { return Ok(false) };
                self.close(open)?;
            }
            Act::Write { fd, block } => {
                let Some((handle, open)) = at(fd) else { return Ok(false) };
                let file = self.file(handle.node);
                let _held = file.lock().expect("no panic");
                // For an append the kernel says where it believes the end is, so it asks.
                let from = if handle.appends() { self.kernel.stat(handle.node, Some(handle)).map_or(0, |s| s.0) } else { u64::from(block) * 8 };
                let told = |n: &u32| if *n == 8 { Outcome::Ok } else { panic!("{n} of 8 bytes written") };
                self.call(|tag| Op::Write { open, block, tag }, |k, tag| k.write(handle, from, &tag.to_ne_bytes()), told)?;
            }
            Act::Read { fd, block } => {
                let Some(open) = at(fd) else { return Ok(false) };
                self.read(open, block)?;
            }
            Act::Fsync { fd } => {
                let Some((handle, open)) = at(fd) else { return Ok(false) };
                self.call(|_| Op::Fsync { open }, |k, _| k.fsync(handle), |()| Outcome::Ok)?;
            }
            Act::Size { fd } => {
                let Some(open) = at(fd) else { return Ok(false) };
                self.size(open.0.node, Some(open))?;
            }
            Act::Resize { fd, blocks } => {
                let Some((handle, open)) = at(fd) else { return Ok(false) };
                let file = self.file(handle.node);
                let _held = file.lock().expect("no panic");
                self.call(|_| Op::Resize { open, blocks }, |k, _| k.resize(handle, u64::from(blocks) * 8), |()| Outcome::Ok)?;
            }
            Act::Lock { fd, from, to, exclusive, wait } => {
                let Some((handle, open)) = at(fd) else { return Ok(false) };
                let wait = wait && !self.holds;
                let ask = |k: &Kernel, _| k.lock(handle, u64::from(self.number) + 1, bytes(from, to), u32::from(exclusive), wait);
                let (_, had) = self.call(|_| Op::Lock { open, from, to, exclusive, wait }, ask, |()| Outcome::Ok)?;
                self.holds |= had.is_ok();
            }
            Act::Unlock { fd, from, to } => {
                let Some((handle, open)) = at(fd) else { return Ok(false) };
                let ask = |k: &Kernel, _| k.lock(handle, u64::from(self.number) + 1, bytes(from, to), 2, false);
                self.call(|_| Op::Unlock { open, from, to }, ask, |()| Outcome::Ok)?;
            }
            Act::Stat { name } => {
                let held = shared(folder(name));
                let parent = self.folder(folder(name))?;
                let node = self.lookup(parent, name)?;
                drop(held);
                if let Some(node) = node {
                    self.size(node, None)?;
                }
            }
            Act::Unlink { name } => {
                let _held = alone(folder(name));
                let parent = self.folder(folder(name))?;
                if self.lookup(parent, name)?.is_some() {
                    self.call(|_| Op::Unlink { name }, |k, _| k.unlink(parent, &named(name)), |()| Outcome::Ok)?;
                }
            }
            Act::Rename { name, to } => {
                let (a, b) = (folder(name), folder(to));
                let _held = (alone(a.min(b)), (a != b).then(|| alone(a.max(b))));
                let (parent, other) = (self.folder(a)?, self.folder(b)?);
                let (from, over) = (self.lookup(parent, name)?, self.lookup(other, to)?);
                // Two names of one file: Linux does nothing.
                if from.is_some() && from != over {
                    self.call(|_| Op::Rename { name, to }, |k, _| k.rename(parent, &named(name), other, &named(to)), |()| Outcome::Ok)?;
                }
            }
            Act::Link { name, to } => {
                let held = shared(folder(name));
                let parent = self.folder(folder(name))?;
                let node = self.lookup(parent, name)?;
                drop(held);
                let Some(node) = node else { return Ok(true) };
                let _held = alone(folder(to));
                let other = self.folder(folder(to))?;
                if self.lookup(other, to)?.is_none() {
                    self.call(|_| Op::Link { node, name: to }, |k, _| k.link(node, other, &named(to)), |()| Outcome::Ok)?;
                }
            }
            Act::List { folder } => self.list(folder)?,
            Act::Fold { folder } => {
                let _held = alone(usize::from(folder));
                let parent = self.folder(usize::from(folder))?;
                let owner = u64::from(self.number) + 1;
                self.call(|_| Op::Fold { folder }, |k, _| fold(k, parent, owner), |()| Outcome::Ok)?;
            }
        }
        Ok(true)
    }

    fn perform(mut self, acts: Vec<(Instant, Act)>) -> Result<(), End> {
        for (at, act) in acts {
            std::thread::sleep(at.saturating_duration_since(Instant::now()));
            match self.act(act) {
                Ok(true) => {}
                Ok(false) => {
                    let act = format!("{act:?}").split(' ').next().unwrap_or_default().to_string();
                    self.history.tell(Event::Skipped { program: self.number, act });
                }
                Err(End::Died) => self = Self::on(self.number, Arc::clone(&self.up), &self.history),
                Err(End::Hung) => return Err(End::Hung),
            }
        }
        match self.fds.iter().flatten().try_for_each(|open| self.close(*open)) {
            Err(End::Hung) => Err(End::Hung),
            _ => Ok(()),
        }
    }

    /// Look at everything there is.
    fn look(&self) -> Result<(), End> {
        for name in 0..FOLDERS * NAMES {
            let parent = self.folder(folder(name))?;
            let Some(node) = self.lookup(parent, name)? else { continue };
            let Some(open) = self.open_node(node, false)? else { continue };
            let blocks = self.size(node, Some(open))?.unwrap_or(0);
            // One past the end.
            (0..=blocks.min(MOST)).try_for_each(|b| self.read(open, b as u8))?;
            self.close(open)?;
        }
        (0..FOLDERS).try_for_each(|n| self.list(n))
    }
}

/// The next thing done to the folder inside `parent`: it is made with a file
/// in it, moved, and removed. What another program did first is no failure.
fn fold(k: &Kernel, parent: u64, owner: u64) -> Result<(), i32> {
    let done = (|| {
        if let Ok(moved) = k.lookup(parent, "t") {
            k.unlink(moved, "f")?;
            k.rmdir(parent, "t")
        } else if k.lookup(parent, "s").is_ok() {
            k.rename(parent, "s", parent, "t")
        } else {
            let made = k.mkdir(parent, "s")?;
            let file = k.create(made, "f", 0)?;
            k.flush(file, owner)?;
            k.release(file)
        }
    })();
    match done {
        Err(e @ (NEVER | DIED)) => Err(e),
        _ => Ok(()),
    }
}

/// The bytes of the blocks `from..to`, the last included; to the end of any file if `to` is past [`BLOCKS`].
fn bytes(from: u8, to: u8) -> (u64, u64) {
    (u64::from(from) * 8, if to > BLOCKS { i64::MAX as u64 } else { u64::from(to) * 8 - 1 })
}

enum Turn {
    Begin(usize, Fault),
    /// Wait for the state; the number is the step's.
    Arm(usize, usize, State, Fault),
    Disarm(usize),
    StartClient(usize),
    Boot(usize),
    StartServer,
    Heal(usize),
}

/// The turns to come, by time and then by when each was added.
#[derive(Default)]
struct Turns {
    queue: BTreeMap<(Instant, u64), Turn>,
    added: u64,
}

impl Turns {
    fn add(&mut self, at: Instant, turn: Turn) {
        self.added += 1;
        self.queue.insert((at, self.added), turn);
    }

    fn after(&mut self, ms: u32, turn: Turn) {
        self.add(Instant::now() + Duration::from_millis(ms.into()), turn);
    }
}

/// What a turn acts on.
struct World<'a> {
    history: History,
    machines: Vec<Machine>,
    links: Vec<Link>,
    server: Option<server::Server>,
    server_starts: u32,
    /// Starts the server with what a stop saved.
    start_server: Box<dyn Fn(server::Image, u32, &str) -> Result<server::Server, String> + 'a>,
    servers: std::vec::IntoIter<server::Image>,
    clients: std::vec::IntoIter<Image>,
    sleeps: Vec<std::thread::JoinHandle<()>>,
    turns: Turns,
}

impl World<'_> {
    fn client(&mut self) -> Result<Image, String> {
        self.clients.next().ok_or_else(|| "no image left".into())
    }

    fn start(&mut self, words: &str) -> Result<(), String> {
        let image = self.servers.next().ok_or("no image left")?;
        self.server = Some((self.start_server)(image, self.server_starts, words)?);
        Ok(())
    }

    fn run(&mut self, turn: Turn) -> Result<(), String> {
        let at_us = self.history.now();
        match turn {
            Turn::Begin(n, fault) => self.begin(n, fault, None)?,
            Turn::Arm(id, n, state, fault) => aim::arm(id, n as u8, state, fault),
            Turn::Disarm(id) => aim::disarm(id),
            Turn::StartClient(n) => {
                if !self.machines[n].runs && !self.machines[n].kernel.is_down() {
                    self.history.tell(Event::ClientStarted { machine: n as u8, at_us });
                    let image = self.client()?;
                    self.machines[n].serve(image);
                }
            }
            Turn::Boot(n) => {
                if self.machines[n].kernel.is_down() {
                    self.history.tell(Event::Booted { machine: n as u8, at_us });
                    let image = self.client()?;
                    self.machines[n].boot_again(image)?;
                }
            }
            Turn::StartServer => {
                if self.server.is_none() {
                    self.server_starts += 1;
                    self.history.tell(Event::ServerStarted { at_us });
                    self.start("")?;
                }
            }
            Turn::Heal(n) => {
                self.history.tell(Event::Link { machine: n as u8, state: LinkState::Healthy, at_us });
                self.links[n].heal();
            }
        }
        Ok(())
    }

    /// `fault` begins, if there is something for it to do. `hit`: the state it was aimed at, and who waits for it to have begun.
    fn begin(&mut self, n: usize, fault: Fault, hit: Option<aim::Hit>) -> Result<(), String> {
        let facts = std::array::from_fn(|m| {
            let mut facts = crate::replay::facts(m);
            facts.calls_out = self.machines[m].kernel.unanswered() as u32;
            facts
        });
        let at_us = self.history.now();
        let said = Event::Fault { machine: n as u8, fault, state: hit.as_ref().map(|h| h.state), facts, at_us };
        let history = self.history.clone();
        match fault {
            Fault::KillClient { down_ms } => {
                let machine = &mut self.machines[n];
                if std::mem::take(&mut machine.runs) {
                    history.tell(said);
                    history.tell(Event::ClientKilled { machine: n as u8, waiting: machine.kernel.unanswered() as u32, at_us });
                    simos::kill(machine.proc());
                    self.turns.after(down_ms, Turn::StartClient(n));
                }
            }
            Fault::Reboot { down_ms } => {
                let machine = &mut self.machines[n];
                if !machine.kernel.is_down() {
                    history.tell(said);
                    if std::mem::take(&mut machine.runs) {
                        simos::kill(machine.proc());
                    }
                    history.tell(Event::WentDown { machine: n as u8, at_us });
                    machine.kernel.go_down();
                    self.turns.after(down_ms, Turn::Boot(n));
                }
            }
            Fault::KillServer { down_ms } => {
                if self.server.take().is_some() {
                    history.tell(said);
                    history.tell(Event::ServerKilled { at_us });
                    simos::kill(simos::Proc(1000 + self.server_starts));
                    self.turns.after(down_ms, Turn::StartServer);
                }
            }
            Fault::StopServer { down_ms } => {
                if let Some(stopping) = self.server.take() {
                    history.tell(said);
                    // A stop waits for the server's threads, one of which may wait for this.
                    drop(hit);
                    let saved = stopping.stop()?;
                    // One that saved everything is no death to who reads the history.
                    match saved {
                        Some(_) => history.tell(Event::ServerStopped { at_us: history.now() }),
                        None => history.tell(Event::ServerKilled { at_us: history.now() }),
                    }
                    std::thread::sleep(Duration::from_millis(down_ms.into()));
                    self.server_starts += 1;
                    match saved {
                        Some(_) => history.tell(Event::ServerResumed { at_us: history.now() }),
                        None => history.tell(Event::ServerStarted { at_us: history.now() }),
                    }
                    self.start(&saved.unwrap_or_default())?;
                }
            }
            Fault::Sleep { ms, wake } => {
                history.tell(said);
                let memory = self.machines[n].memory;
                self.sleeps.push(std::thread::spawn(move || {
                    let Ok(platform) = platform(n, memory) else { return };
                    // No client to hear it, or no end to what it gives back: it did not sleep.
                    let slept = matches!(platform.prepare_sleep(Duration::from_secs(20)), Ok(true));
                    if slept {
                        crate::replay::slept(n);
                        history.tell(Event::Slept { machine: n as u8, at_us: history.now() });
                    }
                    std::thread::sleep(Duration::from_millis(ms.into()));
                    crate::replay::woke(n);
                    if slept && wake != Wake::Same {
                        history.tell(Event::Copied { machine: n as u8, slept: true, at_us: history.now() });
                        copy(n);
                    }
                    match wake {
                        Wake::CopyUntold if slept => {}
                        _ => drop(platform.woke(slept && wake == Wake::Copy)),
                    }
                }));
            }
            Fault::Snapshot { told } => {
                history.tell(said);
                let memory = self.machines[n].memory;
                self.sleeps.push(std::thread::spawn(move || {
                    let Ok(platform) = platform(n, memory) else { return };
                    history.tell(Event::Copied { machine: n as u8, slept: false, at_us: history.now() });
                    copy(n);
                    if told {
                        drop(platform.woke(true));
                    }
                }));
            }
            Fault::Link { state, ms } => {
                history.tell(said);
                history.tell(Event::Link { machine: n as u8, state, at_us });
                match state {
                    LinkState::Healthy => self.links[n].heal(),
                    LinkState::Cut => self.links[n].cut(),
                    LinkState::Silent => self.links[n].silence(),
                    LinkState::LoseReplies => self.links[n].lose_replies(),
                }
                self.turns.after(ms, Turn::Heal(n));
            }
        }
        Ok(())
    }

    /// Every turn in its time, and every aimed fault when its state is met.
    fn turn(&mut self) -> Result<(), String> {
        while let Some((&(at, _), _)) = self.turns.queue.first_key_value() {
            if let Some(hit) = aim::wait(at) {
                self.begin(hit.machine.into(), hit.fault, Some(hit))?;
            } else if let Some((_, turn)) = self.turns.queue.pop_first() {
                self.run(turn)?;
            }
        }
        Ok(())
    }
}

/// The faults a plan may begin.
fn faults(plan: &Plan<What>) -> impl Iterator<Item = Fault> + '_ {
    plan.steps.iter().filter_map(|s| match s.what {
        What::Fault { fault, .. } | What::When { fault, .. } => Some(fault),
        What::Act { .. } => None,
    })
}

fn tell(plan: &Plan<What>, servers: Vec<server::Image>, clients: Vec<Image>) -> Result<(), String> {
    let root = PathBuf::from("volume");
    server::fresh_volume(&root).map_err(|e| format!("the volume: {e}"))?;
    machine(&root)?;
    // No program's write waits in a cache here: this kernel has none.
    simos::machine_file("/proc/sys/vm/stat_refresh", String::new());
    simos::machine_file("/proc/meminfo", "WritebackTmp:          0 kB\n".to_string());
    let (mut servers, mut clients) = (servers.into_iter(), clients.into_iter());
    // One story in four on a server that does not lend, as it is without `--owners`.
    let lends = plan.seed % 4 != 0;
    // A launcher drives the server where the plan stops one; elsewhere a kill can also land while it starts.
    let launched = faults(plan).any(|f| matches!(f, Fault::StopServer { .. }));
    let begin = move |image, n: u32, words: &str| match launched {
        true => server::Server::launch(image, simos::Proc(1000 + n), words, plan.lease_s, lends),
        false => Ok(start(image, n, plan.lease_s, lends)),
    };
    let server = Some(begin(servers.next().ok_or("no image")?, 0, "")?);
    server::wait_until_serving(PORT)?;
    let links: Vec<Link> = (0..MACHINES).map(|_| Link::default()).collect();
    let mut machines = Vec::new();
    for (n, link) in (0..MACHINES).zip(&links) {
        link.serve(LINKS + u16::from(n), PORT).map_err(|e| format!("a link: {e}"))?;
        let image = clients.next().ok_or("no image")?;
        let mut machine = Machine::new(n, &image)?;
        machine.serve(image);
        machines.push(machine);
    }
    for n in 0..FOLDERS {
        machines[0].kernel.mkdir(ROOT, &format!("d{n}")).map_err(|e| format!("a folder: {e}"))?;
    }

    let history = History::new();
    crate::replay::begin(&history);
    let begun = Instant::now();
    let at = |ms: u32| begun + Duration::from_millis(u64::from(ms));
    let programs: Vec<_> = (0..PROGRAMS)
        .map(|n| {
            let acts: Vec<_> = plan
                .steps
                .iter()
                .filter_map(|s| match s.what {
                    What::Act { program, act } if program == n => Some((at(s.at_ms), act)),
                    _ => None,
                })
                .collect();
            let program = Program::new(n, &machines[usize::from(n % MACHINES)], &history);
            std::thread::spawn(move || program.perform(acts))
        })
        .collect();
    let mut turns = Turns::default();
    for (id, s) in plan.steps.iter().enumerate() {
        match s.what {
            What::Fault { machine, fault } => turns.add(at(s.at_ms), Turn::Begin(machine.into(), fault)),
            What::When { machine, state, fault, within_ms } => {
                turns.add(at(s.at_ms), Turn::Arm(id, machine.into(), state, fault));
                turns.add(at(s.at_ms + within_ms), Turn::Disarm(id));
            }
            What::Act { .. } => {}
        }
    }
    let mut world = World {
        history: history.clone(),
        machines,
        links,
        server,
        server_starts: 0,
        start_server: Box::new(begin),
        servers,
        clients,
        sleeps: Vec::new(),
        turns,
    };
    world.turn()?;
    let World { machines, links, server: _server, sleeps, .. } = world;
    links.iter().for_each(Link::heal);
    // A machine still asleep is woken before anyone looks.
    for sleep in sleeps {
        sleep.join().map_err(|_| "the platform panicked")?;
    }
    let mut hung = false;
    for program in programs {
        hung |= program.join().map_err(|_| "a program panicked")?.is_err();
    }
    if !hung {
        history.tell(Event::Looking { at_us: history.now() });
        hung = machines.iter().any(|m| Program::new(PROGRAMS + m.number, m, &history).look().is_err());
    }
    if !hung {
        history.tell(Event::Over { at_us: history.now() });
    }
    Ok(())
}

pub(crate) fn play(server: &Path, client: &Path, plan: Plan<What>) -> ! {
    let deaths = |dies: fn(Fault) -> bool| faults(&plan).filter(|f| dies(*f)).count();
    let starts = deaths(|f| matches!(f, Fault::KillServer { .. } | Fault::StopServer { .. }));
    let servers = server::load(server, 1 + starts).expect("the server");
    let clients = usize::from(MACHINES) + deaths(|f| matches!(f, Fault::KillClient { .. } | Fault::Reboot { .. }));
    let clients: Vec<_> = (0..clients).map(|n| load(client, n).expect("the client")).collect();
    let seed = plan.seed;
    let config = crate::schedule(seed);
    let (told, report) = simos::run(config, move || tell(&plan, servers, clients));
    server::covered(seed);
    crate::end(told, report.fingerprint)
}
