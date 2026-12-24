//! More programs wait on locks than there are slots. Everything
//! else is still answered, a killed program is gone within a second, a
//! successor still holds the waiters, and all of them get their lock.
//!
//! Roles of this binary as in `restart.rs`: the parent mounts, each server is
//! a child, and each waiting program is one too.
#[allow(dead_code, reason = "each test uses what it needs")]
mod guest;
use glidenfs_client::fuse::{
    self, Call, Config, Device, Filesystem, Request, Waiting, flag,
    reply::{self, Stat},
};
use rustix::{fs::FlockOperation, io::Errno};
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{Arc, Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

const CONFIG: Config = Config {
    slots: 4,
    max_write: 128 << 10,
    flags: flag::FLOCK_LOCKS,
};
const WAITERS: usize = 16;
const ROLE: &str = "GNFS_FUSE_ROLE";
const DIR: &str = "GNFS_FUSE_DIR";

/// One file whose lock is given to nobody until the gate opens, and then to
/// everybody: what is tested is the waiting.
struct Gate {
    open: PathBuf,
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
                    request.reply(&[]);
                }
            }
        }
    }
}

impl Filesystem for Gate {
    fn handle(&self, request: Request) {
        let attr = |ino: u64| Stat {
            ino,
            mode: if ino == 1 { 0o040_777 } else { 0o100_666 },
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
            Call::Lookup { .. } => request.fail(Errno::NOENT),
            Call::Getattr { .. } => {
                request.reply(&reply::attributes(Duration::ZERO, &attr(node)));
            }
            Call::Open { .. } => request.reply(&reply::opened(1, 0)),
            Call::Setlk { wait: true, .. } => {
                if let Some(waiting) = request.wait() {
                    self.waiting().push(waiting);
                }
            }
            Call::Forget { .. } | Call::BatchForget { .. } => request.done(),
            _ => request.reply(&[]),
        }
    }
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

fn waiter(dir: &Path) -> io::Result<()> {
    let file = File::open(dir.join("mnt/f"))?;
    Ok(rustix::fs::flock(&file, FlockOperation::LockExclusive)?)
}

/// Whether the process is in `flock` (x86-64 system call 73).
fn blocked(child: &Child) -> bool {
    let call = std::fs::read_to_string(format!("/proc/{}/syscall", child.id()));
    call.is_ok_and(|s| s.starts_with("73 "))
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

fn cells(
    device: &Device,
    dir: &Path,
    server: &mut Child,
    waiters: &mut Vec<Child>,
) -> io::Result<()> {
    for _ in 0..WAITERS {
        waiters.push(again("waiter")?.env(DIR, dir).spawn()?);
    }
    until("all wait", || waiters.iter().all(blocked))?;
    answered(dir)?;
    let first = killed(waiters.pop())?;
    server.kill()?;
    server.wait()?;
    *server = start(device, dir)?;
    answered(dir)?;
    let second = killed(waiters.pop())?;
    if !waiters.iter().all(blocked) {
        return Err(io::Error::other("a waiter did not survive its server"));
    }
    File::create(dir.join("open"))?;
    until("all locked", || {
        waiters
            .iter_mut()
            .all(|w| w.try_wait().is_ok_and(|s| s.is_some()))
    })?;
    for waiter in waiters {
        if !waiter.wait()?.success() {
            return Err(io::Error::other("a waiter saw an error"));
        }
    }
    println!(
        "FUSE waiting: {WAITERS} on {} slots; killed in {first} and {second} ms",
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
    let mut waiters = Vec::new();
    let result = cells(&device, &dir, &mut server, &mut waiters);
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
    match std::env::var(ROLE).as_deref() {
        Ok("server") => server(&dir()?),
        Ok("waiter") => waiter(&dir()?),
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
