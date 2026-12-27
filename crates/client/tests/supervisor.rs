//! The supervisor against servers that die, a request that kills them and
//! servers that do not start, hang while starting or die as soon as they serve;
//! and a mount's own worker whose NFS server refuses it.
//!
//! Roles of this binary as in `restart.rs`. The parent runs the supervisor on
//! a thread; everything that touches the mount is a child process, because a
//! server's `exec` would close a file the supervisor's process held on it.
#[allow(dead_code, reason = "each test uses what it needs")]
mod guest;
use glidenfs_client::{
    fuse::{
        self, Call, Config, Device, Filesystem, Request,
        reply::{self, Stat},
    },
    mount,
    nfs::Route,
    supervisor::{self, Event},
};
use rustix::io::Errno;
use std::{
    io,
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

const CONFIG: Config = Config {
    slots: 4,
    max_write: 128 << 10,
    flags: 0,
};
const COMPACTION: &str = "/proc/sys/vm/compact_unevictable_allowed";
const ROLE: &str = "GNFS_FUSE_ROLE";
const DIR: &str = "GNFS_FUSE_DIR";
/// A checker's exit code for EIO.
const EIO: i32 = 5;
/// The mount's patience: longer than a server must last not to count as a
/// failed start, or the supervisor's own EIO would answer.
const PATIENCE: Duration = Duration::from_secs(3);

/// One file, `f`, and a name whose lookup kills the server. Nothing is kept
/// by the kernel, so that every `stat` asks.
struct Toy;

impl Filesystem for Toy {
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
            Call::Lookup { name: b"poison" } => std::process::abort(),
            Call::Lookup { .. } => request.fail(Errno::NOENT),
            Call::Getattr { .. } => {
                request.reply(&reply::attributes(Duration::ZERO, &attr(node)));
            }
            Call::Forget { .. } | Call::BatchForget { .. } => request.done(),
            _ => request.reply(&[]),
        }
    }
}

fn again(role: &str, dir: &Path) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env(ROLE, role).env(DIR, dir);
    Ok(command)
}

/// Exits without serving while `refuse-start` exists, hangs without serving
/// while `hang-start` does, and dies soon after it serves while `die-serving`
/// does.
fn server(dir: &Path) -> io::Result<()> {
    if let Ok(address) = std::fs::read_to_string(dir.join("refused-by")) {
        return worker(dir, &address);
    }
    if dir.join("refuse-start").exists() {
        return Err(io::Error::other("told not to start"));
    }
    if dir.join("hang-start").exists() {
        std::fs::write(dir.join("hung"), "")?;
        // Longer than any limit; not for ever, so that a failed run ends.
        thread::sleep(Duration::from_secs(60));
        return Err(io::Error::other("hung"));
    }
    if dir.join("die-serving").exists() {
        thread::spawn(|| {
            thread::sleep(Duration::from_millis(100));
            std::process::abort();
        });
    }
    let device = Device::inherited()?;
    std::fs::write(dir.join("pid.new"), std::process::id().to_string())?;
    std::fs::rename(dir.join("pid.new"), dir.join("pid"))?;
    fuse::serve(device, CONFIG, Arc::new(Toy))
}

/// A real worker of a mount of the server at `address`.
fn worker(dir: &Path, address: &str) -> io::Result<()> {
    let settings = mount::Settings {
        route: Route {
            server: address.parse().map_err(io::Error::other)?,
            privileged_port: false,
            stall: Duration::from_secs(5),
        },
        folder: Vec::new(),
        ring: dir.join("ring"),
        patience: PATIENCE,
        boot_id: mount::BOOT_ID.into(),
        snapshots: mount::Snapshots::Never,
    };
    mount::work(Device::inherited()?, &settings)
}

/// A server that closes every connection unanswered, as ours does to a source
/// that holds its share of them. Its address is left for the worker.
fn refuser(dir: &Path) -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    std::fs::write(dir.join("refused-by"), listener.local_addr()?.to_string())?;
    thread::spawn(move || listener.incoming().for_each(drop));
    Ok(())
}

/// Ask about `name` on the mount in a process of its own, which must end
/// within `limit`: 0, [`EIO`] or another failure.
fn stat(dir: &Path, name: &str, limit: Duration) -> io::Result<i32> {
    let mut child = again("stat", dir)?.arg(name).spawn()?;
    let began = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.code().unwrap_or(-1));
        }
        if began.elapsed() > limit {
            child.kill()?;
            return Err(io::Error::other(format!("stat of {name} hangs")));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn check_stat(dir: &Path, name: &str, want: i32) -> io::Result<()> {
    let got = stat(dir, name, Duration::from_secs(5))?;
    check(
        &format!("stat of {name} ended {got}, want {want}"),
        got == want,
    )
}

fn check(what: &str, held: bool) -> io::Result<()> {
    held.then_some(())
        .ok_or_else(|| io::Error::other(what.to_owned()))
}

fn until(
    what: &str,
    limit: Duration,
    mut done: impl FnMut() -> io::Result<bool>,
) -> io::Result<()> {
    let began = Instant::now();
    while !done()? {
        check(&format!("never: {what}"), began.elapsed() < limit)?;
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

/// The serving process, once there is one other than `after`.
fn server_after(dir: &Path, after: &str) -> io::Result<String> {
    let mut pid = String::new();
    until("another server", Duration::from_secs(10), || {
        pid = std::fs::read_to_string(dir.join("pid")).unwrap_or_default();
        Ok(!pid.is_empty() && pid != after)
    })?;
    Ok(pid)
}

fn kill(pid: &str) -> io::Result<()> {
    let pid = pid.parse().ok().and_then(rustix::process::Pid::from_raw);
    let pid = pid.ok_or(io::ErrorKind::InvalidData)?;
    Ok(rustix::process::kill_process(
        pid,
        rustix::process::Signal::KILL,
    )?)
}

/// The mount's read-ahead, from the table and sysfs.
fn read_ahead(dir: &Path) -> io::Result<String> {
    let table = std::fs::read_to_string("/proc/self/mountinfo")?;
    let point = dir.join("mnt");
    let device = table
        .lines()
        .find(|l| l.split(' ').nth(4) == point.to_str())
        .and_then(|l| l.split(' ').nth(2))
        .ok_or(io::ErrorKind::NotFound)?;
    std::fs::read_to_string(format!("/sys/class/bdi/{device}/read_ahead_kb"))
}

/// Let a server live long enough that its death is one of a working server.
fn settle() {
    thread::sleep(Duration::from_millis(1500));
}

fn count(events: &Mutex<Vec<Event>>, want: fn(&Event) -> bool) -> usize {
    let events = events.lock().unwrap_or_else(PoisonError::into_inner);
    events.iter().filter(|e| want(e)).count()
}

/// A start that never serves is ended, and another is made.
fn hangs(dir: &Path, events: &Mutex<Vec<Event>>) -> io::Result<()> {
    let pid = server_after(dir, "")?;
    std::fs::write(dir.join("hang-start"), "")?;
    settle();
    kill(&pid)?;
    until("a start that hangs", Duration::from_secs(5), || {
        Ok(dir.join("hung").exists())
    })?;
    std::fs::remove_file(dir.join("hang-start"))?;
    let got = stat(dir, "f", Duration::from_secs(20))?;
    check(&format!("stat ended {got} after a hung start"), got == 0)?;
    check(
        "reported broken",
        count(events, |e| *e == Event::Broken) == 0,
    )
}

/// Servers that serve and die at once are not restarted without end: programs
/// get EIO, and nothing says it works until one lasts.
fn dies(dir: &Path, events: &Mutex<Vec<Event>>) -> io::Result<()> {
    let pid = server_after(dir, "")?;
    std::fs::write(dir.join("die-serving"), "")?;
    settle();
    kill(&pid)?;
    until("reported broken", Duration::from_secs(10), || {
        Ok(count(events, |e| *e == Event::Broken) == 1)
    })?;
    check_stat(dir, "f", EIO)?;
    // Past the next try, which dies too.
    thread::sleep(Duration::from_secs(12));
    check_stat(dir, "f", EIO)?;
    check(
        "reported broken again",
        count(events, |e| *e == Event::Broken) == 1,
    )?;
    check(
        "reported working",
        count(events, |e| *e == Event::Working) == 0,
    )?;
    std::fs::remove_file(dir.join("die-serving"))?;
    until("reported working", Duration::from_secs(30), || {
        Ok(count(events, |e| *e == Event::Working) == 1)
    })?;
    check_stat(dir, "f", 0)
}

fn cells(dir: &Path, events: &Mutex<Vec<Event>>) -> io::Result<()> {
    let count = |want: fn(&Event) -> bool| count(events, want);
    let mut pid = server_after(dir, "")?;
    check_stat(dir, "f", 0)?;
    check(
        "read-ahead is not 16 MiB",
        read_ahead(dir)?.trim() == "16384",
    )?;
    let compaction = std::fs::read_to_string(COMPACTION)?;
    check(
        "compaction still moves locked memory",
        compaction.trim() == "0",
    )?;
    for _ in 0..3 {
        settle();
        kill(&pid)?;
        check_stat(dir, "f", 0)?;
        pid = server_after(dir, &pid)?;
    }
    settle();
    check_stat(dir, "poison", EIO)?;
    check_stat(dir, "f", 0)?;
    let died = count(|e| matches!(e, Event::Died { .. }));
    check(&format!("{died} deaths, want 6"), died == 6)?;

    std::fs::write(dir.join("refuse-start"), "")?;
    settle();
    kill(&server_after(dir, "")?)?;
    check_stat(dir, "f", EIO)?;
    check_stat(dir, "f", EIO)?;
    check("not reported broken", count(|e| *e == Event::Broken) == 1)?;
    std::fs::remove_file(dir.join("refuse-start"))?;
    until("working again", Duration::from_secs(30), || {
        Ok(stat(dir, "f", Duration::from_secs(5))? == 0)
    })?;
    until("reported working", Duration::from_secs(5), || {
        Ok(count(|e| *e == Event::Working) == 1)
    })?;
    check("reported broken twice", count(|e| *e == Event::Broken) == 1)
}

/// A call on a mount that was never connected fails; it does not wait for a
/// server without end.
fn refused(dir: &Path, events: &Mutex<Vec<Event>>) -> io::Result<()> {
    let got = stat(dir, "f", Duration::from_secs(20))?;
    check(&format!("stat ended {got}, want {EIO}"), got == EIO)?;
    check(
        "reported broken",
        count(events, |e| *e == Event::Broken) == 0,
    )
}

type Scenario = fn(&Path, &Mutex<Vec<Event>>) -> io::Result<()>;

/// Each on a mount and a supervisor of its own: failed starts are counted over
/// a minute.
fn parent() -> io::Result<()> {
    let mut failed = 0;
    let all: [(&str, Scenario); 4] = [
        ("deaths", cells),
        ("hangs", hangs),
        ("dies", dies),
        ("refused", refused),
    ];
    for (name, scenario) in all {
        match supervised(name, scenario) {
            Ok(()) => println!("SUPERVISOR {name}: ok"),
            Err(e) => {
                println!("SUPERVISOR {name}: {e}");
                failed += 1;
            }
        }
    }
    check(&format!("{failed} scenarios failed"), failed == 0)
}

fn supervised(name: &str, scenario: Scenario) -> io::Result<()> {
    let dir = PathBuf::from(format!(
        "/tmp/gnfs-supervisor-{}-{name}",
        std::process::id()
    ));
    let mount = dir.join("mnt");
    std::fs::create_dir_all(&mount)?;
    let before = std::fs::read_to_string(COMPACTION)?;
    std::fs::write(COMPACTION, "1")?;
    let events = Arc::new(Mutex::new(Vec::new()));
    let real = name == "refused";
    if real {
        refuser(&dir)?;
    }
    let supervisor = {
        let (dir, mount, events) = (dir.clone(), mount.clone(), Arc::clone(&events));
        thread::spawn(move || {
            let (device, config) = if real {
                (mount::attach(&mount)?, mount::FUSE)
            } else {
                (fuse::attach(&mount, CONFIG)?, CONFIG)
            };
            supervisor::supervise(
                device,
                config,
                || again("server", &dir),
                |event| {
                    let mut events = events.lock().unwrap_or_else(PoisonError::into_inner);
                    events.push(event);
                },
            )
        })
    };
    let result = scenario(&dir, &events);
    // The server finds the mount gone and ends well, and so does `supervise`.
    fuse::detach(&mount)?;
    let ended = until("the supervisor ends", Duration::from_secs(20), || {
        Ok(supervisor.is_finished())
    });
    let restored = std::fs::read_to_string(COMPACTION)?;
    std::fs::write(COMPACTION, before)?;
    result?;
    ended?;
    supervisor
        .join()
        .map_err(|_| io::Error::other("the supervisor panicked"))??;
    check("compaction was not put back", restored.trim() == "1")?;
    std::fs::remove_dir_all(&dir)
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
        Ok("stat") => {
            let name = std::env::args_os().nth(1).ok_or(io::ErrorKind::NotFound)?;
            match std::fs::metadata(dir()?.join("mnt").join(name)) {
                Ok(_) => Ok(()),
                Err(e) if e.raw_os_error() == Some(Errno::IO.raw_os_error()) => {
                    std::process::exit(EIO)
                }
                Err(e) => Err(e),
            }
        }
        Ok("parent") => parent(),
        _ if guest::is_init() => guest::init(|| again("parent", Path::new("/tmp"))),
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
