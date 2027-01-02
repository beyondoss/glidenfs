//! A guest that holds a folder is snapshotted, another mount takes the folder
//! and writes, and the snapshot is restored: nothing is answered alone before
//! the server has. Run by `restored.sh`, as PID 1 of a Firecracker guest.
//!
//! Three processes: init, the holder of the mounts, which is the platform's way
//! to them, and the program, which holds files on them. The program and the
//! host talk over the console: `@` lines are for the host, `!` lines for the
//! holder.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#[path = "../guest/mod.rs"]
mod guest;

#[path = "../manager/mod.rs"]
mod manager;
use glidenfs_client::{mount, mounts, nfs::Route, service::Store};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Write},
    net::SocketAddr,
    os::{fd::AsRawFd, unix::fs::FileExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const ROLE: &str = "RESTORED_ROLE";
const OLD: &str = "old\n";
const NEW: &str = "written by the other mount\n";

fn check(what: &str, held: bool) -> io::Result<()> {
    held.then_some(())
        .ok_or_else(|| io::Error::other(what.to_owned()))
}

fn again(role: &str) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env(ROLE, role);
    Ok(command)
}

fn worker(name: &str) -> io::Result<()> {
    let server: SocketAddr = std::env::var("SERVER")
        .map_err(io::Error::other)?
        .parse()
        .map_err(io::Error::other)?;
    fs::write(format!("/tmp/pid-{name}"), std::process::id().to_string())?;
    let mounts = mounts::Mounts::new(Store::from_env())?;
    mounts.adopt()?;
    mounts.add(mounts::Spec {
        target: PathBuf::from(format!("/tmp/{name}")),
        settings: mount::Settings {
            route: Route {
                server,
                privileged_port: true,
                stall: Duration::from_secs(20),
            },
            folder: vec![b"v000".to_vec()],
            ring: PathBuf::from(format!("/var/tmp/ring-{name}")),
            patience: Duration::from_secs(600),
            boot_id: mount::BOOT_ID.into(),
            snapshots: snapshots(name),
        },
    })?;
    mounts.wait(false)
}

/// Where the mount `name` reads the generation: `none` has no page to read.
fn snapshots(name: &str) -> mount::Snapshots {
    let page = if name == "none" {
        "/dev/no-vmclock"
    } else {
        mount::VMCLOCK
    };
    mount::Snapshots::Told(page.into())
}

/// Mount at `/tmp/<name>` and keep a worker of it running.
fn mounted(name: &'static str) -> io::Result<mount::Platform> {
    let target = PathBuf::from(format!("/tmp/{name}"));
    fs::create_dir_all(&target)?;
    let (heard, platform) = mpsc::channel();
    thread::spawn(move || {
        let mut heard = Some(heard);
        let served = manager::keep_running(
            Path::new("/tmp"),
            || Ok((again(name)?, None)),
            |kept| {
                let memory = kept.iter().find(|(n, _)| n.ends_with("-memory"));
                if let (Some((_, memory)), Some(to)) = (memory, heard.as_ref()) {
                    // Nobody listens once it has its page.
                    let _ = to.send(mount::platform(memory.as_fd(), &snapshots(name)));
                    heard = None;
                }
            },
        );
        println!("the manager of {name} ended: {served:?}");
    });
    let platform = platform.recv().map_err(io::Error::other)??;
    Ok(platform)
}

fn holder() -> io::Result<()> {
    let _none = mounted("none")?;
    let platform = mounted("main")?;
    let mut program = again("program")?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut to = program.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let from = program.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let (say, said) = mpsc::channel::<String>();
    let host = say.clone();
    thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if host.send(line).is_err() {
                break;
            }
        }
    });
    thread::spawn(move || {
        for line in said {
            if writeln!(to, "{line}").is_err() {
                break;
            }
        }
    });
    for line in BufReader::new(from).lines() {
        let line = line?;
        let answer = match line.as_str() {
            "!sleep" => platform.prepare_sleep(Duration::from_secs(60))?,
            "!woke" => platform.woke(false).map(|()| true)?,
            other => {
                println!("{other}");
                continue;
            }
        };
        say.send(format!("ok {answer}")).map_err(io::Error::other)?;
    }
    check("the program failed", program.wait()?.success())
}

/// Say `line` and wait for the answer.
fn ask(line: &str) -> io::Result<String> {
    println!("{line}");
    answered()
}

fn answered() -> io::Result<String> {
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(answer.trim().to_owned())
}

/// A call on a thread of its own, which may wait for the server.
struct Out<T>(thread::JoinHandle<io::Result<T>>);

impl<T: Send + 'static> Out<T> {
    fn start(call: impl FnOnce() -> io::Result<T> + Send + 'static) -> Self {
        Self(thread::spawn(call))
    }

    fn within(&self, most: Duration) -> bool {
        let began = Instant::now();
        while !self.0.is_finished() && began.elapsed() < most {
            thread::sleep(Duration::from_millis(10));
        }
        self.0.is_finished()
    }

    fn done(self) -> io::Result<T> {
        check("a call hangs", self.within(Duration::from_secs(300)))?;
        self.0
            .join()
            .map_err(|_| io::Error::other("a call panicked"))?
    }
}

/// Whether `name` can be made in `folder` with the server stopped.
fn alone(folder: &Path, name: &str) -> io::Result<bool> {
    let path = folder.join(name);
    ask("@stop")?;
    let made = path.clone();
    let write = Out::start(move || fs::write(made, b"probe"));
    let alone = write.within(Duration::from_secs(2));
    ask("@cont")?;
    write.done()?;
    fs::remove_file(path)?;
    Ok(alone)
}

/// Work in `folder` until it is lent.
fn borrow(folder: &Path) -> io::Result<()> {
    for attempt in 0..60 {
        if alone(folder, &format!("probe{attempt}"))? {
            return Ok(());
        }
        thread::sleep(Duration::from_secs(2));
    }
    Err(io::Error::other("never lent"))
}

/// The worker of `main` dies; returns once its successor serves.
fn kill_worker(folder: &Path) -> io::Result<()> {
    let pid = fs::read_to_string("/tmp/pid-main")?;
    let found = pid.parse().ok().and_then(rustix::process::Pid::from_raw);
    rustix::process::kill_process(
        found.ok_or(io::ErrorKind::InvalidData)?,
        rustix::process::Signal::KILL,
    )?;
    let began = Instant::now();
    while fs::read_to_string("/tmp/pid-main")? == pid {
        check("no successor", began.elapsed() < Duration::from_secs(30))?;
        thread::sleep(Duration::from_millis(20));
    }
    fs::write(folder.join("successor"), b"served")?;
    fs::remove_file(folder.join("successor"))
}

/// A folder, held open: the path to it asks nothing about the folders above.
fn held(folder: &str) -> io::Result<(File, PathBuf)> {
    let held = File::open(folder)?;
    let path = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
    Ok((held, path))
}

fn generation(page: &File) -> io::Result<u64> {
    let mut counter = [0; 8];
    page.read_exact_at(&mut counter, 104)?;
    Ok(u64::from_le_bytes(counter))
}

fn program() -> io::Result<()> {
    // Until both mounts serve.
    let began = Instant::now();
    while fs::read_to_string("/tmp/main/d/f").ok().as_deref() != Some(OLD)
        || fs::read_to_string("/tmp/none/d/f").ok().as_deref() != Some(OLD)
    {
        check("no mount", began.elapsed() < Duration::from_secs(60))?;
        thread::sleep(Duration::from_millis(100));
    }
    // With no VMClock page to read, and no word that there need be none.
    let (_open, none) = held("/tmp/none/d")?;
    for attempt in 0..4 {
        let lent = alone(&none, &format!("none{attempt}"))?;
        check("a mount that cannot notice a restore borrowed", !lent)?;
        thread::sleep(Duration::from_secs(1));
    }
    println!("RESTORED no page, nothing borrowed");

    let (open, folder) = held("/tmp/main/d")?;
    borrow(&folder)?;
    kill_worker(&folder)?;
    check(
        "a successor lost the folder",
        alone(&folder, "after-death")?,
    )?;
    println!("RESTORED a successor holds the folder");
    check("not ready to sleep", ask("!sleep")? == "ok true")?;
    kill_worker(&folder)?;
    for attempt in 0..2 {
        let lent = alone(&folder, &format!("asleep{attempt}"))?;
        check("a successor forgot the sleep", !lent)?;
        thread::sleep(Duration::from_secs(1));
    }
    ask("!woke")?;
    borrow(&folder)?;
    println!("RESTORED slept, stayed asleep in a successor, woke");

    let file = folder.join("f");
    check("the old contents", fs::read_to_string(&file)? == OLD)?;
    check("the old contents again", fs::read_to_string(&file)? == OLD)?;
    open.sync_all()?;
    let page = File::open(mount::VMCLOCK)?;
    let before = generation(&page)?;
    println!("@held");
    while generation(&page)? == before {
        thread::sleep(Duration::from_millis(10));
    }

    // Restored. What the guest kernel kept of names has run out by now.
    thread::sleep(Duration::from_millis(500));
    let read = Out::start({
        let file = file.clone();
        move || fs::read_to_string(file)
    });
    let write = Out::start({
        let made = folder.join("after");
        move || fs::write(made, b"after")
    });
    let early = (
        read.within(Duration::from_secs(2)),
        write.within(Duration::ZERO),
    );
    let word = ask(&format!("@early read={} wrote={}", early.0, early.1))?;
    if word == "same" {
        ask("!woke")?;
    }
    let read = read.done()?;
    let wrote = write.done();
    println!("RESTORED word={word} read={read:?} wrote={wrote:?}");
    check("answered before the server had", early == (false, false))?;
    check("read the old contents", read == NEW)?;
    wrote
}

fn main() -> io::Result<()> {
    if guest::is_init() {
        return guest::init(|| again("holder"));
    }
    match std::env::var(ROLE).as_deref() {
        Ok("holder") => holder(),
        Ok("program") => program(),
        Ok(name) => worker(name),
        Err(_) => Err(io::Error::other("run through tests/restored.sh")),
    }
}
