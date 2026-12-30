//! Random file programs run by two processes on our client's real mounts and
//! on a plain folder of the local file system (ext4): every result, every
//! errno and the final tree are the same, on the mounts and on the server's
//! disk. Between calls the client is killed (`kill -9`, with a descriptor
//! store), a new server takes over, or nothing is called for three leases.
//!
//! `plain` serves a folder that is never lent; `lent` one that the server
//! lends, so that the two mounts trade it back and forth.
//!
//! What is not compared, and why (ARCHITECTURE, "The client's mount"):
//! - times: "A lent file's ctime is not the one others see";
//! - inode numbers: "A file made in a lent folder therefore changes number";
//! - blocks (`du`): "Holes of a lent file take no blocks";
//! - which lock `F_GETLK` names and its pid: "Another sandbox's lock has pid 0"
//!   and "touching runs of one kind joined";
//! - a folder's size and link count: the local file system's own;
//! - `flock` against record locks: they are one on an NFS client (flock(2),
//!   "NFS details"; ARCHITECTURE does not say so), so a program takes one kind;
//! - `flock` or a probe refused just after a close: "`close` does not wait for
//!   the lock it ends ... Another sandbox can see it too", so it is asked
//!   again for up to [`CLOSING`].
//!
//! - a `flock` the open mode does not allow is EBADF, as over Linux NFS, where
//!   ext4 takes it (ARCHITECTURE: "A `flock` the open mode does not allow"):
//!   the plain folder's process answers it so.
//!
//! `fallocate` is not offered, and is not called.
//!
//! One process per role: the test runs itself under `sudo -n`; that one serves,
//! mounts and draws programs, and runs itself as each mount's client. The
//! processes of a program are `actor.py`, which never starts another process,
//! so no descriptor it holds on a mount is closed by an `exec`.
//!
//! `HEGEL_TEST_CASES` and `HEGEL_SEED` as in `properties/`;
//! `GNFS_PROGRAMS=plain|lent` runs one.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "../../../client/tests/manager/mod.rs"]
mod manager;
#[path = "../wirefx/port.rs"]
mod port;
#[allow(dead_code, reason = "shared with the lent test")]
#[path = "../client/served.rs"]
mod served;
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "../client/server.rs"]
mod server;
mod steps;

use glidenfs_client::{fuse, mount, mounts, nfs::Route, service::Store};
use hegel::{Hegel, TestCase};
use rustix::process::{Pid, Signal, kill_process};
use served::{Line, Served};
use std::{
    cell::RefCell,
    fs,
    io::{self, BufRead, BufReader, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use steps::{NAMES, Program, Step};

const ROLE: &str = "GNFS_PROGRAMS_ROLE";
const DIR: &str = "GNFS_PROGRAMS_DIR";
const SERVER: &str = "GNFS_PROGRAMS_SERVER";
const MOUNT: &str = "GNFS_PROGRAMS_MOUNT";
/// The fixture's lease, in seconds: an idle step waits out three.
const LEASE: u64 = 2;
/// The longest any one call may take, events around it included.
const PATIENCE: Duration = Duration::from_secs(90);
/// How long a lock ended by a `close` may still be seen.
const CLOSING: Duration = Duration::from_secs(2);
const MOUNTS: [&str; 2] = ["a", "b"];

fn check(what: impl FnOnce() -> String, held: bool) -> io::Result<()> {
    held.then_some(()).ok_or_else(|| io::Error::other(what()))
}

/// One process of a program.
struct Actor {
    child: Child,
    calls: ChildStdin,
    replies: mpsc::Receiver<String>,
}

impl Actor {
    fn start(root: &Path, args: &[&str]) -> io::Result<Self> {
        let mut child = Command::new("python3")
            .args(["-u", "-c", include_str!("actor.py")])
            .arg(root)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let calls = child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let out = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let (said, replies) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if said.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            calls,
            replies,
        })
    }

    fn call(&mut self, words: &str) -> io::Result<String> {
        writeln!(self.calls, "{words}")?;
        self.replies.recv_timeout(PATIENCE).map_err(|e| {
            let tasks = format!("/proc/{}/stack", self.child.id());
            let stack = fs::read_to_string(tasks).unwrap_or_default();
            io::Error::other(format!("`{words}` was not answered: {e}\n{stack}"))
        })
    }

    /// Its descriptors closed, as a program's exit closes them.
    fn end(mut self) -> io::Result<()> {
        drop(self.calls);
        let began = Instant::now();
        while self.child.try_wait()?.is_none() {
            if began.elapsed() > PATIENCE {
                self.child.kill()?;
                return Err(io::Error::other("a program did not exit"));
            }
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }
}

/// The same call by the same process on our mount and on the plain folder.
struct Pair {
    ours: Actor,
    plain: Actor,
}

impl Pair {
    fn start(ours: &Path, plain: &Path) -> io::Result<Self> {
        Ok(Self {
            ours: Actor::start(ours, &[])?,
            plain: Actor::start(plain, &["as-nfs"])?,
        })
    }

    fn same(&mut self, words: &str) -> io::Result<()> {
        let wanted = self.plain.call(words)?;
        let began = Instant::now();
        loop {
            let got = self.ours.call(words)?;
            if got == wanted {
                return Ok(());
            }
            let closing = (words.starts_with("flock") && got == "E EAGAIN" && wanted == "ok")
                || (words.ends_with("flock") && got == "EAGAIN" && wanted == "free");
            check(
                || format!("`{words}`: ours {got:?}, ext4 {wanted:?}"),
                closing && began.elapsed() < CLOSING,
            )?;
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn end(self) -> io::Result<()> {
        self.ours.end()?;
        self.plain.end()
    }
}

/// `words` as the program's kind of lock says them.
fn spoken(words: &str, flocks: bool) -> String {
    let mut parts = words.split(' ');
    match (parts.next(), flocks) {
        (Some("lock"), true) => {
            let [slot, kind] = [parts.next(), parts.next()].map(Option::unwrap_or_default);
            format!("flock {slot} {kind}")
        }
        // ext4 keeps no `flock` among the record locks `F_GETLK` looks at.
        (Some("getlk"), true) => format!("fstat {}", parts.next().unwrap_or_default()),
        (Some("probe"), _) => {
            let family = if flocks { "flock" } else { "lockf" };
            format!("{words} {family}")
        }
        _ => words.to_owned(),
    }
}

#[derive(Default, Debug)]
struct Seen {
    programs: u32,
    calls: u32,
    kills: u32,
    handovers: u32,
    idles: u32,
}

/// A server, two mounts of it and the plain folder beside them.
struct World {
    server: Served,
    dir: PathBuf,
    export: PathBuf,
    made: u32,
    seen: Seen,
}

impl World {
    fn pid(&self, mount: usize) -> io::Result<String> {
        let name = MOUNTS.get(mount).copied().unwrap_or("a");
        fs::read_to_string(self.dir.join(format!("pid-{name}")))
    }

    fn kill(&mut self, mount: usize) -> io::Result<()> {
        let pid = self.pid(mount)?;
        let found = pid.parse().ok().and_then(Pid::from_raw);
        kill_process(found.ok_or(io::ErrorKind::InvalidData)?, Signal::KILL)?;
        let began = Instant::now();
        // The next one writes its own id once it serves.
        while self.pid(mount)? == pid {
            check(|| "no successor".into(), began.elapsed() < PATIENCE)?;
            thread::sleep(Duration::from_millis(5));
        }
        self.seen.kills += 1;
        Ok(())
    }

    /// Locks, asked about by programs that hold none, one on each mount.
    fn probes(probers: &mut [Pair; 2], flocks: bool) -> io::Result<()> {
        let family = if flocks { "flock" } else { "lockf" };
        for prober in probers.iter_mut().rev() {
            for name in NAMES {
                prober.same(&format!("probe {name} {family}"))?;
            }
        }
        Ok(())
    }

    fn run(&mut self, program: &Program) -> io::Result<()> {
        self.made += 1;
        self.seen.programs += 1;
        let folder = format!("c{}", self.made);
        let plain = self.dir.join("plain").join(&folder);
        fs::create_dir(&plain)?;
        let [a, b] = MOUNTS.map(|name| self.dir.join(name).join(&folder));
        fs::create_dir(&a)?;
        let second = if program.two_mounts { &b } else { &a };
        let mut actors = [Pair::start(&a, &plain)?, Pair::start(second, &plain)?];
        let mut probers = [Pair::start(&a, &plain)?, Pair::start(&b, &plain)?];
        // Something to call on from the first step.
        actors[0].same("open 0 a rw,creat")?;
        actors[1].same("open 0 a rw")?;
        let mut idled = false;
        for (at, step) in program.steps.iter().enumerate() {
            let said = |e: io::Error| io::Error::other(format!("step {at} {step:?}: {e}"));
            match step {
                Step::Call { who, words } => {
                    self.seen.calls += 1;
                    if let Some(actor) = actors.get_mut(*who) {
                        actor.same(&spoken(words, program.flocks)).map_err(said)?;
                    }
                    continue;
                }
                Step::KillClient { mount } => self.kill(*mount).map_err(said)?,
                Step::HandOver => {
                    self.server.hand_over().map_err(said)?;
                    self.seen.handovers += 1;
                }
                // Once a program: it is slow.
                Step::Idle if !idled => {
                    idled = true;
                    thread::sleep(Duration::from_secs(3 * LEASE));
                    self.seen.idles += 1;
                }
                Step::Idle => continue,
            }
            Self::probes(&mut probers, program.flocks).map_err(said)?;
        }
        let at_end = |e: io::Error| io::Error::other(format!("at the end: {e}"));
        Self::probes(&mut probers, program.flocks).map_err(at_end)?;
        // What each held reads the same before it is let go.
        for actor in &mut actors {
            for slot in 0..2 {
                actor.same(&format!("fstat {slot}")).map_err(at_end)?;
                actor
                    .same(&format!("read {slot} 0 20000"))
                    .map_err(at_end)?;
            }
        }
        for actor in actors {
            actor.end().map_err(at_end)?;
        }
        for prober in probers.iter_mut().rev() {
            prober.same("tree").map_err(at_end)?;
        }
        // What `fsync` said is there is at the server.
        for prober in &mut probers {
            prober.same("syncdir").map_err(at_end)?;
        }
        let export = self.export.join("v000").join(&folder);
        let mut server = Pair::start(&export, &plain)?;
        server
            .same("tree")
            .map_err(|e| io::Error::other(format!("the server's disk: {e}")))?;
        server.end()?;
        probers.into_iter().try_for_each(Pair::end)
    }
}

fn again(role: &str) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env(ROLE, role);
    Ok(command)
}

fn variable(name: &str) -> io::Result<String> {
    std::env::var(name).map_err(io::Error::other)
}

/// The client of one mount.
fn worker(dir: &Path) -> io::Result<()> {
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
    let name = variable(MOUNT)?;
    let server: SocketAddr = variable(SERVER)?.parse().map_err(io::Error::other)?;
    let mounts = mounts::Mounts::new(Store::from_env())?;
    mounts.adopt()?;
    mounts.add(mounts::Spec {
        target: dir.join(&name),
        settings: mount::Settings {
            route: Route {
                server,
                privileged_port: false,
                stall: Duration::from_secs(20),
            },
            folder: vec![b"v000".to_vec()],
            ring: dir.join(format!("ring-{name}")),
            patience: Duration::from_secs(60),
            boot_id: mount::BOOT_ID.into(),
            snapshots: mount::Snapshots::Never,
        },
    })?;
    // Only now: who reads it looks at the mount.
    let staged = dir.join(format!("pid-{name}.new"));
    fs::write(&staged, std::process::id().to_string())?;
    fs::rename(staged, dir.join(format!("pid-{name}")))?;
    mounts.wait(false)
}

type Supervised = thread::JoinHandle<io::Result<()>>;

fn mounted(dir: &Path, name: &'static str, server: SocketAddr) -> io::Result<Supervised> {
    fs::create_dir_all(dir.join(name))?;
    let supervisor = {
        let dir = dir.to_owned();
        thread::spawn(move || {
            let said = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(format!("said-{name}")))?;
            manager::keep_running(
                &dir,
                || {
                    let mut command = again("worker")?;
                    command
                        .env(DIR, &dir)
                        .env(SERVER, server.to_string())
                        .env(MOUNT, name);
                    Ok((command, Some(said.try_clone()?)))
                },
                |_| {},
            )
        })
    };
    let began = Instant::now();
    while !dir.join(format!("pid-{name}")).exists() {
        check(
            || "no client".into(),
            began.elapsed() < Duration::from_secs(30) && !supervisor.is_finished(),
        )?;
        thread::sleep(Duration::from_millis(10));
    }
    Ok(supervisor)
}

fn settings(cases: u64) -> hegel::Settings {
    let seed = std::env::var("HEGEL_SEED")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0x91de_c0de);
    let settings = hegel::Settings::new()
        .seed(Some(seed))
        .database(None)
        .report_multiple_failures(false)
        .suppress_health_check([hegel::HealthCheck::TooSlow]);
    match std::env::var("HEGEL_TEST_CASES") {
        Ok(v) if !v.is_empty() => settings,
        _ => settings.test_cases(cases),
    }
}

/// Every program of one kind of server.
fn property(name: &str, lends: bool, cases: u64) -> io::Result<()> {
    let export = server::fresh_root(&format!("programs-{name}"))?;
    server::provision(&export)?;
    let dir = export.with_extension("mount");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("plain"))?;
    let mut flags = vec!["--recovery".to_owned()];
    let mut env = vec![("GLIDENFS_FIXTURE_LEASE", LEASE.to_string())];
    if lends {
        flags.extend(["--attested".to_owned(), "--owners".to_owned()]);
        env.push(("GLIDENFS_FIXTURE_AS_CLAIMED", "1".into()));
        env.push(("GLIDENFS_FIXTURE_IDS", server::IDS.to_string()));
    }
    // Short: a socket's path has 107 bytes.
    let socket = std::env::temp_dir().join(format!("gnfs-programs-{name}-{}", std::process::id()));
    let server = Served::start(socket, dir.join("server-said"), Line { flags, env })?;
    let port = port::free_port()?;
    server.add(&export, port)?;
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let supervisors = [mounted(&dir, "a", address)?, mounted(&dir, "b", address)?];
    let world = RefCell::new(World {
        server,
        dir: dir.clone(),
        export: export.clone(),
        made: 0,
        seen: Seen::default(),
    });
    let began = Instant::now();
    // What a random program once found, run every time.
    for (mode, kind) in [("wo", "sh"), ("ro", "ex")] {
        let words = [format!("open 0 a {mode}"), format!("lock 0 {kind} 0 0")];
        world.borrow_mut().run(&Program {
            two_mounts: false,
            flocks: true,
            steps: words.map(|words| Step::Call { who: 0, words }).to_vec(),
        })?;
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Hegel::new(|tc: TestCase| {
            let program = tc.draw(steps::program());
            let result = world.borrow_mut().run(&program);
            // A panic is how a property fails.
            assert!(result.is_ok(), "{result:?}");
        })
        .settings(settings(cases))
        .run();
    }));
    let world = world.into_inner();
    println!("PROGRAMS {name}: {:?} in {:?}", world.seen, began.elapsed());
    let said = |mount: &str| fs::read_to_string(dir.join(format!("said-{mount}")));
    let (mut lent, mut asked_back) = (0, 0);
    for mount in MOUNTS {
        let said = said(mount)?;
        lent += said.matches("lent: grant").count();
        asked_back += said.matches("is asked back").count();
        if result.is_err() {
            for line in said.lines().rev().take(40).collect::<Vec<_>>().iter().rev() {
                println!("PROGRAMS client {mount}: {line}");
            }
        }
    }
    println!("PROGRAMS {name}: {lent} grants lent, {asked_back} asked back");
    for (mount, supervisor) in MOUNTS.into_iter().zip(supervisors) {
        fuse::detach(&dir.join(mount))?;
        supervisor
            .join()
            .map_err(|_| io::Error::other("the manager panicked"))??;
    }
    drop(world);
    check(|| format!("{name}: a program differed"), result.is_ok())?;
    check(
        || format!("{name}: the folder was lent {lent} times, asked back {asked_back}"),
        !lends || (lent > 0 && asked_back > 0),
    )?;
    fs::remove_dir_all(&dir)?;
    fs::remove_dir_all(&export)
}

fn parent() -> io::Result<()> {
    let only = std::env::var("GNFS_PROGRAMS").unwrap_or_default();
    let mut failed = Vec::new();
    for (name, lends, cases) in [("plain", false, 20), ("lent", true, 8)] {
        if (only.is_empty() || only == name)
            && let Err(e) = property(name, lends, cases)
        {
            println!("PROGRAMS {name} FAILED: {e}");
            failed.push(name);
        }
    }
    check(|| format!("failed: {failed:?}"), failed.is_empty())
}

fn main() -> io::Result<()> {
    // No named tests: a runner that lists finds none, and nothing runs.
    if std::env::args().any(|arg| arg == "--list") {
        return Ok(());
    }
    match std::env::var(ROLE).as_deref() {
        Ok("worker") => worker(Path::new(&variable(DIR)?)),
        Ok("parent") => parent(),
        _ => {
            // Fails, never skips, where there is no sudo.
            let kept = [
                "PATH",
                "HOME",
                "CARGO_HOME",
                "RUSTUP_HOME",
                "RUSTUP_TOOLCHAIN",
                "HEGEL_TEST_CASES",
                "HEGEL_SEED",
                "GNFS_PROGRAMS",
            ]
            .into_iter()
            .filter_map(|name| Some(format!("{name}={}", std::env::var(name).ok()?)));
            let status = Command::new("sudo")
                .args(["-n", "env", &format!("{ROLE}=parent")])
                .args(kept)
                .arg(std::env::current_exe()?)
                .status()?;
            check(|| format!("the parent failed: {status}"), status.success())
        }
    }
}
