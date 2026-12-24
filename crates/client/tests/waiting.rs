//! More programs wait on locks, and on writes that a taking back holds up,
//! than there are slots. Everything else is still answered, a killed program
//! is gone within a second, a successor still holds the waiters, and all of
//! them get their lock and every byte arrives: no request is refused for want
//! of a place to wait.
//!
//! Roles of this binary as in `restart.rs`: the parent mounts, each server is
//! a child, and each waiting program is one too.
#[allow(dead_code, reason = "each test uses what it needs")]
mod guest;
use glidenfs_client::fuse::{
    self, Call, Config, Device, Filesystem, Request, Waiting, flag,
    reply::{self, Stat},
};
use rustix::{
    fs::{FlockOperation, Mode, OFlags},
    io::Errno,
    mm::{MapFlags, MsyncFlags, ProtFlags},
};
use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{Arc, Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

const CONFIG: Config = Config {
    slots: 4,
    max_write: 128 << 10,
    flags: flag::FLOCK_LOCKS | flag::ASYNC_READ,
};
const WAITERS: usize = 16;
/// Programs writing a file of their own with `O_DIRECT`, one request each.
const DIRECT: usize = 24;
/// Programs writing through a mapping, whose pages the kernel writes back.
const MAPPED: usize = 4;
/// What each writes: one request with `O_DIRECT`, several written back.
const DIRECT_BYTES: usize = 128 << 10;
const MAPPED_BYTES: usize = 1 << 20;
/// The files `w0`.. are nodes from here, and as far apart in the backing file.
const FIRST_NODE: u64 = 100;
const ROLE: &str = "GNFS_FUSE_ROLE";
const DIR: &str = "GNFS_FUSE_DIR";
const NUMBER: &str = "GNFS_FUSE_NUMBER";

/// The file whose lock is given to nobody until the gate opens, and then to
/// everybody, and the files whose writes wait for it as they do for a folder
/// being taken back: what is tested is the waiting.
struct Gate {
    open: PathBuf,
    /// Where the written bytes go.
    backing: File,
    waiting: Mutex<Vec<Waiting>>,
}

impl Gate {
    fn waiting(&self) -> std::sync::MutexGuard<'_, Vec<Waiting>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn watch(&self) {
        loop {
            thread::sleep(Duration::from_millis(20));
            if !self.open.exists() {
                continue;
            }
            for waiting in self.waiting().drain(..) {
                if let Some(request) = waiting.resume() {
                    self.finish(request);
                }
            }
        }
    }

    /// Answer a request that waited. A WRITE's bytes are read only now, from
    /// wherever it waited.
    fn finish(&self, request: Request) {
        let node = request.header().nodeid;
        let written = match request.call() {
            Some(Call::Write { offset, data, .. }) => {
                let at = (node - FIRST_NODE) * MAPPED_BYTES as u64 + offset;
                let kept = self.backing.write_all_at(data, at);
                kept.ok().and_then(|()| u32::try_from(data.len()).ok())
            }
            _ => return request.reply(&[]),
        };
        match written {
            Some(written) => request.reply(&reply::size(written)),
            None => request.fail(Errno::IO),
        }
    }
}

impl Filesystem for Gate {
    fn handle(&self, request: Request) {
        let attr = |ino: u64| Stat {
            ino,
            mode: if ino == 1 { 0o040_777 } else { 0o100_666 },
            size: if ino >= FIRST_NODE {
                MAPPED_BYTES as u64
            } else {
                0
            },
            nlink: 1,
            ..Stat::default()
        };
        let node = request.header().nodeid;
        let Some(call) = request.call() else {
            return request.fail(Errno::NOSYS);
        };
        match call {
            Call::Lookup { name: b"f" } => {
                request.reply(&reply::entry(2, 0, Duration::ZERO, &attr(2)));
            }
            Call::Lookup { name } => match written_node(name) {
                Some(node) => {
                    request.reply(&reply::entry(node, 0, Duration::ZERO, &attr(node)));
                }
                None => request.fail(Errno::NOENT),
            },
            Call::Getattr { .. } => {
                request.reply(&reply::attributes(Duration::ZERO, &attr(node)));
            }
            Call::Open { .. } => request.reply(&reply::opened(1, 0)),
            Call::Setlk { wait: true, .. } | Call::Write { .. } => {
                if let Some(waiting) = request.wait() {
                    self.waiting().push(waiting);
                }
            }
            Call::Forget { .. } | Call::BatchForget { .. } => request.done(),
            // A page is read before a mapping writes to it, and a short answer
            // would say the file ends there.
            Call::Read { size, .. } => request.reply(&vec![0; size as usize]),
            // Asked before a write; an empty answer would be refused.
            Call::Getxattr { .. } => request.fail(Errno::NOSYS),
            _ => request.reply(&[]),
        }
    }
}

/// The node of the file `w<n>`.
fn written_node(name: &[u8]) -> Option<u64> {
    let number = std::str::from_utf8(name.strip_prefix(b"w")?).ok()?;
    Some(FIRST_NODE + number.parse::<u64>().ok()?)
}

fn again(role: &str) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env(ROLE, role);
    Ok(command)
}

fn server(dir: &Path) -> io::Result<()> {
    let device = Device::inherited()?;
    let gate = Arc::new(Gate {
        open: dir.join("open"),
        backing: OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("backing"))?,
        waiting: Mutex::default(),
    });
    let watched = Arc::clone(&gate);
    thread::spawn(move || watched.watch());
    fuse::serve(device, CONFIG, gate)
}

fn start(device: &Device, dir: &Path) -> io::Result<Child> {
    let mut server = again("server")?;
    server.env(DIR, dir);
    device.hand_over(&mut server)?;
    server.spawn()
}

fn locker(dir: &Path) -> io::Result<()> {
    let file = File::open(dir.join("mnt/f"))?;
    Ok(rustix::fs::flock(&file, FlockOperation::LockExclusive)?)
}

/// What writer `n` puts at byte `at` of its file.
fn byte(n: usize, at: usize) -> u8 {
    u8::try_from((n * 31 + at / 4096 + at) % 251).unwrap_or_default()
}

fn pattern(n: usize, len: usize) -> impl Iterator<Item = u8> {
    (0..len).map(move |at| byte(n, at))
}

/// Write file `w<n>` as one `O_DIRECT` call, from a page-aligned buffer.
fn direct(dir: &Path, n: usize) -> io::Result<()> {
    let flags = OFlags::WRONLY | OFlags::DIRECT;
    let file = rustix::fs::open(dir.join(format!("mnt/w{n}")), flags, Mode::empty())?;
    let mut room = vec![0; DIRECT_BYTES + 4096];
    let start = room.as_ptr().align_offset(4096);
    let buffer = room
        .get_mut(start..start + DIRECT_BYTES)
        .ok_or(io::ErrorKind::InvalidInput)?;
    for (to, from) in buffer.iter_mut().zip(pattern(n, DIRECT_BYTES)) {
        *to = from;
    }
    let wrote = rustix::io::pwrite(&file, buffer, 0)?;
    if wrote != DIRECT_BYTES {
        return Err(io::Error::other(format!("a short write of {wrote}")));
    }
    Ok(())
}

/// Write file `w<n>` through a mapping and have the kernel write it back.
#[allow(unsafe_code, reason = "a mapping is what makes the kernel write back")]
fn mapped(dir: &Path, n: usize) -> io::Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join(format!("mnt/w{n}")))?;
    let prot = ProtFlags::READ | ProtFlags::WRITE;
    // SAFETY: a new mapping at an address the kernel picks, unmapped below;
    // the slice over it is the only reference and ends before that.
    unsafe {
        let null = std::ptr::null_mut();
        let at = rustix::mm::mmap(null, MAPPED_BYTES, prot, MapFlags::SHARED, &file, 0)?;
        let bytes = std::slice::from_raw_parts_mut(at.cast::<u8>(), MAPPED_BYTES);
        for (to, from) in bytes.iter_mut().zip(pattern(n, MAPPED_BYTES)) {
            *to = from;
        }
        let synced = rustix::mm::msync(at, MAPPED_BYTES, MsyncFlags::SYNC);
        rustix::mm::munmap(at, MAPPED_BYTES)?;
        synced?;
    }
    file.sync_all()
}

/// The system calls the programs wait in, on x86-64.
const FLOCK: &str = "73 ";
const PWRITE: &str = "18 ";
const MSYNC: &str = "26 ";

/// Whether the process is in the system call `number`.
fn blocked(child: &Child, number: &str) -> bool {
    let call = std::fs::read_to_string(format!("/proc/{}/syscall", child.id()));
    call.is_ok_and(|s| s.starts_with(number))
}

/// The programs that wait for the gate.
#[derive(Default)]
struct Programs {
    locking: Vec<Child>,
    /// `w0` up to `w<DIRECT - 1>`.
    direct: Vec<Child>,
    mapped: Vec<Child>,
}

impl Programs {
    fn start(&mut self, dir: &Path) -> io::Result<()> {
        let run = |role: &str, n: usize| {
            again(role)?
                .env(DIR, dir)
                .env(NUMBER, n.to_string())
                .spawn()
        };
        for n in 0..WAITERS {
            self.locking.push(run("locker", n)?);
        }
        for n in 0..DIRECT {
            self.direct.push(run("direct", n)?);
        }
        for n in DIRECT..DIRECT + MAPPED {
            self.mapped.push(run("mapped", n)?);
        }
        Ok(())
    }

    fn all_wait(&self) -> bool {
        let each = |all: &[Child], call| all.iter().all(|c| blocked(c, call));
        each(&self.locking, FLOCK) && each(&self.direct, PWRITE) && each(&self.mapped, MSYNC)
    }

    /// Where each program that does not wait is, for a failure.
    fn astray(&mut self) -> String {
        let calls = std::iter::repeat_n(FLOCK, self.locking.len())
            .chain(std::iter::repeat_n(PWRITE, self.direct.len()))
            .chain(std::iter::repeat_n(MSYNC, self.mapped.len()));
        let mut all = String::new();
        for (n, (program, call)) in self.all().zip(calls.collect::<Vec<_>>()).enumerate() {
            if !blocked(program, call) {
                let at = std::fs::read_to_string(format!("/proc/{}/syscall", program.id()));
                let ended = program.try_wait();
                all.push_str(&format!("{n}: {call}not {at:?} {ended:?}; "));
            }
        }
        all
    }

    fn all(&mut self) -> impl Iterator<Item = &mut Child> {
        let locking = self.locking.iter_mut();
        locking.chain(&mut self.direct).chain(&mut self.mapped)
    }
}

fn until(what: &str, mut done: impl FnMut() -> bool) -> io::Result<()> {
    let began = Instant::now();
    while !done() {
        if began.elapsed() > Duration::from_secs(10) {
            return Err(io::Error::other(format!("never: {what}")));
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// SIGKILL a waiting program: it must be gone within a second.
fn killed(child: Option<Child>) -> io::Result<u128> {
    let mut child = child.ok_or(io::ErrorKind::NotFound)?;
    child.kill()?;
    let began = Instant::now();
    until("a killed waiter ends", || {
        child.try_wait().is_ok_and(|s| s.is_some())
    })?;
    let took = began.elapsed();
    if took > Duration::from_secs(1) {
        return Err(io::Error::other(format!("a killed waiter took {took:?}")));
    }
    Ok(took.as_millis())
}

/// Another program's requests are answered while they all wait.
fn answered(dir: &Path) -> io::Result<()> {
    let mut stat = again("stat")?.env(DIR, dir).spawn()?;
    until("a stat beside the waiters", || {
        stat.try_wait().is_ok_and(|s| s.is_some())
    })
}

/// Every byte of every file that was not killed is in the backing file.
fn arrived(dir: &Path, direct: usize) -> io::Result<()> {
    let backing = File::open(dir.join("backing"))?;
    let lens = (0..direct)
        .map(|n| (n, DIRECT_BYTES))
        .chain((DIRECT..DIRECT + MAPPED).map(|n| (n, MAPPED_BYTES)));
    for (n, len) in lens {
        let mut found = vec![0; len];
        backing.read_exact_at(&mut found, (n * MAPPED_BYTES) as u64)?;
        if !found.iter().copied().eq(pattern(n, len)) {
            return Err(io::Error::other(format!("w{n} did not arrive whole")));
        }
    }
    Ok(())
}

fn cells(
    device: &Device,
    dir: &Path,
    server: &mut Child,
    programs: &mut Programs,
) -> io::Result<()> {
    programs.start(dir)?;
    until("all wait", || programs.all_wait())
        .map_err(|e| io::Error::other(format!("{e}: {}", programs.astray())))?;
    answered(dir)?;
    let first = killed(programs.locking.pop())?;
    // A write that waits is interrupted as a lock is.
    let written = killed(programs.direct.pop())?;
    server.kill()?;
    server.wait()?;
    *server = start(device, dir)?;
    answered(dir)?;
    let second = killed(programs.locking.pop())?;
    if !programs.all_wait() {
        return Err(io::Error::other("a waiter did not survive its server"));
    }
    File::create(dir.join("open"))?;
    until("all done", || {
        programs
            .all()
            .all(|p| p.try_wait().is_ok_and(|s| s.is_some()))
    })?;
    for program in programs.all() {
        if !program.wait()?.success() {
            return Err(io::Error::other("a waiter saw an error"));
        }
    }
    arrived(dir, programs.direct.len())?;
    println!(
        "FUSE waiting: {WAITERS} locks, {DIRECT} direct and {MAPPED} mapped writers on {} slots; killed in {first}, {written} and {second} ms",
        CONFIG.slots
    );
    Ok(())
}

fn parent() -> io::Result<()> {
    let dir = PathBuf::from(format!("/tmp/gnfs-waiting-{}", std::process::id()));
    let mount = dir.join("mnt");
    std::fs::create_dir_all(&mount)?;
    let device = fuse::attach(&mount, CONFIG)?;
    let mut server = start(&device, &dir)?;
    let mut programs = Programs::default();
    let result = cells(&device, &dir, &mut server, &mut programs);
    // Unmounting and killing the server ends anything still stuck.
    fuse::detach(&mount)?;
    server.kill()?;
    server.wait()?;
    drop(device);
    std::fs::remove_dir_all(&dir)?;
    result
}

fn main() -> io::Result<()> {
    // No named tests: a runner that lists finds none, and nothing runs.
    if std::env::args().any(|arg| arg == "--list") {
        return Ok(());
    }
    let dir = || {
        std::env::var_os(DIR)
            .map(PathBuf::from)
            .ok_or(io::ErrorKind::NotFound)
    };
    let number = || {
        let given = std::env::var(NUMBER).ok().and_then(|n| n.parse().ok());
        given.ok_or(io::ErrorKind::NotFound)
    };
    match std::env::var(ROLE).as_deref() {
        Ok("server") => server(&dir()?),
        Ok("locker") => locker(&dir()?),
        Ok("direct") => direct(&dir()?, number()?),
        Ok("mapped") => mapped(&dir()?, number()?),
        Ok("stat") => std::fs::metadata(dir()?.join("mnt/f")).map(drop),
        Ok("parent") => parent(),
        _ if guest::is_init() => guest::init(|| again("parent")),
        _ => {
            // Fails, never skips, where there is no sudo.
            let status = Command::new("sudo")
                .args(["-n", "env", &format!("{ROLE}=parent")])
                .arg(std::env::current_exe()?)
                .status()?;
            if !status.success() {
                return Err(io::Error::other(format!("the parent failed: {status}")));
            }
            Ok(())
        }
    }
}
