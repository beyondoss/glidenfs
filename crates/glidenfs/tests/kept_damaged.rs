//! The client's kept memory, which its next process reads back from the
//! service manager, damaged at random between a kill and the restart. Every
//! call after it answers right or fails, and what was `fsync`ed is at the
//! server: never wrong bytes, a panic, a hang or a process that dies at every
//! start. The product's process, the real server, a real mount. Needs root.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "fixture")]

#[path = "wirefx/port.rs"]
mod port;
#[path = "client/server.rs"]
#[allow(dead_code, reason = "no mount here restarts its server")]
mod server;
#[path = "properties/settings.rs"]
#[allow(dead_code, reason = "one property, at the slow budget")]
mod settings;

#[path = "../../client/tests/manager/mod.rs"]
mod manager;
use glidenfs_client::{mount, mounts, nfs::Route};
use hegel::{Hegel, TestCase, generators as gs};
use rustix::{
    fs::{FlockOperation, SeekFrom, fcntl_lock, seek},
    mount::{UnmountFlags, unmount},
    process::{Pid, Signal, kill_process},
};
use server::Server;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::SocketAddr,
    os::{
        fd::OwnedFd,
        unix::fs::{FileExt, MetadataExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const ROLE: &str = "GNFS_KEPT_ROLE";
const DIR: &str = "GNFS_KEPT_DIR";
const SERVER: &str = "GNFS_KEPT_SERVER";
const FOLDER: &str = "GNFS_KEPT_FOLDER";
const PATIENCE: Duration = Duration::from_secs(60);
/// Starts of one mount's process after which it is dying at every start.
const STARTS: u32 = 5;

#[derive(Clone, Copy, Debug)]
enum Harm {
    /// A bit of the byte `at` ten-thousandths of the way through those that
    /// are not zero: what is not written is not read.
    Flip { at: usize, bit: u8 },
    /// `len` bytes from there, zeroed.
    Zero { at: usize, len: usize },
    /// The file cut at `at` ten-thousandths of the last byte written.
    Cut { at: usize },
}

#[hegel::composite]
fn harm(tc: &TestCase) -> Harm {
    let at = tc.draw(gs::integers::<usize>().max_value(9999));
    match tc.draw(gs::integers::<u8>().max_value(9)) {
        0..=6 => Harm::Flip {
            at,
            bit: tc.draw(gs::integers::<u8>().max_value(7)),
        },
        7 | 8 => Harm::Zero {
            at,
            len: tc.draw(gs::integers::<usize>().min_value(1).max_value(64)),
        },
        _ => Harm::Cut { at },
    }
}

/// Where each byte of `file` that is not zero is, and what it holds. The file
/// is sparse, and far longer than what is written of it.
fn written(file: &File) -> io::Result<Vec<(u64, u8)>> {
    let mut all = Vec::new();
    let mut from = 0;
    loop {
        let data = match seek(file, SeekFrom::Data(from)) {
            Ok(data) => data,
            Err(rustix::io::Errno::NXIO) => return Ok(all),
            Err(e) => return Err(e.into()),
        };
        from = seek(file, SeekFrom::Hole(data))?;
        let mut bytes = vec![0; usize::try_from(from - data).map_err(io::Error::other)?];
        file.read_exact_at(&mut bytes, data)?;
        all.extend((data..).zip(bytes).filter(|&(_, b)| b != 0));
    }
}

fn damage(memory: &OwnedFd, harm: &[Harm]) -> io::Result<()> {
    let file = File::from(memory.try_clone()?);
    for harm in harm {
        let written = written(&file)?;
        let Some(&(last, _)) = written.last() else {
            return Ok(());
        };
        let place = |at: usize| {
            let there = written.get(at * written.len() / 10000);
            there.copied().unwrap_or((last, 0))
        };
        match *harm {
            Harm::Flip { at, bit } => {
                let (i, byte) = place(at);
                file.write_all_at(&[byte ^ (1 << bit)], i)?;
            }
            Harm::Zero { at, len } => file.write_all_at(&vec![0; len], place(at).0)?,
            Harm::Cut { at } => file.set_len(at as u64 * last / 10000)?,
        }
    }
    Ok(())
}

fn check(what: impl FnOnce() -> String, held: bool) -> io::Result<()> {
    held.then_some(()).ok_or_else(|| io::Error::other(what()))
}

fn variable(name: &str) -> io::Result<String> {
    std::env::var(name).map_err(io::Error::other)
}

fn client() -> io::Result<()> {
    let dir = PathBuf::from(variable(DIR)?);
    let server: SocketAddr = variable(SERVER)?.parse().map_err(io::Error::other)?;
    fs::write(dir.join("pid.new"), std::process::id().to_string())?;
    fs::rename(dir.join("pid.new"), dir.join("pid"))?;
    mounts::serve(vec![mounts::Spec {
        target: dir.join("mnt"),
        settings: mount::Settings {
            route: Route {
                server,
                privileged_port: false,
                stall: Duration::from_secs(20),
            },
            folder: vec![b"v000".to_vec()],
            ring: dir.join("ring"),
            patience: PATIENCE,
            boot_id: mount::BOOT_ID.into(),
            snapshots: mount::Snapshots::Never,
        },
    }])
}

fn pid(dir: &Path) -> Option<Pid> {
    let text = fs::read_to_string(dir.join("pid")).ok()?;
    text.parse().ok().and_then(Pid::from_raw)
}

fn mounted(dir: &Path) -> bool {
    let Ok(above) = fs::metadata(dir).map(|m| m.dev()) else {
        return false;
    };
    fs::metadata(dir.join("mnt")).is_ok_and(|m| m.dev() != above)
}

fn until(what: &str, mut done: impl FnMut() -> bool) -> io::Result<()> {
    let began = Instant::now();
    while !done() {
        check(|| format!("never: {what}"), began.elapsed() < PATIENCE)?;
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

/// What the calls after the restart found.
enum Found {
    Right,
    /// A call failed: the mount, or that open, is gone.
    Failed(String),
    Wrong(String),
}

/// The calls of a program that was there before the kill.
fn after(folder: &Path, held: &File) -> Found {
    let step = |what: &str, done: io::Result<bool>| match done {
        Ok(true) => Ok(()),
        Ok(false) => Err(Found::Wrong(what.to_owned())),
        Err(e) => Err(Found::Failed(format!("{what}: {e}"))),
    };
    let is = |name: &str, bytes: &[u8]| fs::read(folder.join(name)).map(|got| got == bytes);
    let run = || {
        step(
            "a write on the held file",
            held.write_all_at(b"held-2", 6).map(|()| true),
        )?;
        step("fsync of the held file", held.sync_all().map(|()| true))?;
        step("the held file", is("held", b"held-1held-2"))?;
        step("the synced file", is("synced", b"synced"))?;
        step(
            "a new file",
            fs::write(folder.join("new"), b"new").and_then(|()| is("new", b"new")),
        )?;
        let names = fs::read_dir(folder).and_then(|all| {
            let mut names = all
                .map(|e| e.map(|e| e.file_name()))
                .collect::<io::Result<Vec<_>>>()?;
            names.sort();
            Ok(names == ["held", "new", "synced"])
        });
        step("the listing", names)
    };
    match run() {
        Ok(()) => Found::Right,
        Err(found) => found,
    }
}

/// What every thread of a process that hangs waits on.
fn stacks(who: &str, pid: Option<u32>) {
    let tasks = pid.and_then(|p| fs::read_dir(format!("/proc/{p}/task")).ok());
    for task in tasks.into_iter().flatten().filter_map(Result::ok) {
        let stack = fs::read_to_string(task.path().join("stack")).unwrap_or_default();
        let stack: Vec<_> = stack
            .lines()
            .filter_map(|line| line.split_whitespace().nth(1))
            .take(7)
            .collect();
        eprintln!("STALL {who}: {}", stack.join(" < "));
    }
}

/// One mount, killed, its memory damaged, and started again.
fn case(base: &Path, server: &Server, harm: &[Harm]) -> io::Result<()> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("{n}"));
    fs::create_dir_all(dir.join("mnt"))?;
    let memory: Arc<Mutex<Option<OwnedFd>>> = Arc::default();
    let stop = Arc::new(AtomicBool::new(false));
    let harmed = Arc::new(Mutex::new(None::<Vec<Harm>>));
    let manager = thread::spawn({
        let (dir, memory, stop, harmed) =
            (dir.clone(), memory.clone(), stop.clone(), harmed.clone());
        let address = server.address();
        let mut starts = 0;
        move || {
            let next = || {
                starts += 1;
                check(|| "dies at every start".into(), starts <= STARTS)?;
                check(|| "stopped".into(), !stop.load(Ordering::Acquire))?;
                let pending = harmed.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some(harm) = pending {
                    let held = memory.lock().unwrap_or_else(PoisonError::into_inner);
                    damage(
                        held.as_ref().ok_or_else(|| io::Error::other("no memory"))?,
                        &harm,
                    )?;
                }
                let mut command = Command::new(std::env::current_exe()?);
                command.env(ROLE, "client").env(DIR, &dir);
                command.env(SERVER, address.to_string());
                let said = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(dir.join("said"))?;
                Ok((command, Some(said)))
            };
            manager::keep_running(&dir, next, |kept| {
                let mut held = memory.lock().unwrap_or_else(PoisonError::into_inner);
                if held.is_none() {
                    *held = kept
                        .iter()
                        .find(|(name, _)| name.ends_with("-memory"))
                        .and_then(|(_, fd)| fd.try_clone().ok());
                }
            })
        }
    });
    until("mounted", || mounted(&dir))?;
    until("the memory kept", || {
        memory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    })?;

    let name = format!("case-{}-{n}", std::process::id());
    let folder = dir.join("mnt").join(&name);
    // The program is a process of its own: the one that starts the client must
    // hold no file of the mount, or its fork waits for the mount.
    let mut command = Command::new(std::env::current_exe()?);
    command
        .env(ROLE, "program")
        .env(DIR, &dir)
        .env(FOLDER, &folder);
    let mut program = command.spawn()?;
    until("the program ready", || {
        dir.join("ready").exists() || program.try_wait().is_ok_and(|s| s.is_some())
    })?;
    check(
        || "the program did not start".into(),
        dir.join("ready").exists(),
    )?;

    *harmed.lock().unwrap_or_else(PoisonError::into_inner) = Some(harm.to_vec());
    kill_process(
        pid(&dir).ok_or_else(|| io::Error::other("no pid"))?,
        Signal::KILL,
    )?;
    File::create(dir.join("go"))?;

    let found = until("the calls", || dir.join("found").exists());
    let said = fs::read_to_string(dir.join("said")).unwrap_or_default();
    let tail: String = {
        let mut lines: Vec<_> = said.lines().rev().take(6).collect();
        lines.reverse();
        lines.join(" | ")
    };
    if found.is_err() {
        stacks(
            "client",
            pid(&dir).map(|p| p.as_raw_nonzero().get().cast_unsigned()),
        );
        stacks("program", Some(program.id()));
        // The mount is taken down, which ends the calls that wait.
        stop.store(true, Ordering::Release);
        let _ = unmount(dir.join("mnt"), UnmountFlags::DETACH | UnmountFlags::FORCE);
        if let Some(pid) = pid(&dir) {
            let _ = kill_process(pid, Signal::KILL);
        }
        let _ = program.kill();
        return Err(io::Error::other(format!("the calls hang; said: {tail}")));
    }
    program.wait()?;
    let found = fs::read_to_string(dir.join("found"))?;

    // Take it all down: the process ends with its last mount.
    let _ = unmount(dir.join("mnt"), UnmountFlags::DETACH);
    let ending = Instant::now();
    while !manager.is_finished() {
        if ending.elapsed() > Duration::from_secs(10) {
            stop.store(true, Ordering::Release);
            if let Some(pid) = pid(&dir) {
                let _ = kill_process(pid, Signal::KILL);
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    let ended = manager
        .join()
        .map_err(|_| io::Error::other("the manager panicked"))?;
    // A process started after the unmount may have mounted again, and left it.
    while unmount(dir.join("mnt"), UnmountFlags::DETACH).is_ok() {}

    check(|| format!("a panic: {tail}"), !said.contains("panicked"))?;
    if let Err(e) = ended {
        let dies = e.to_string().contains("dies at every start");
        check(|| format!("{e}; said: {tail}"), !dies)?;
    }
    let at = server.root().join("v000").join(&name);
    check(
        || "what was fsynced is not at the server".into(),
        fs::read(at.join("synced"))? == b"synced"
            && fs::read(at.join("held"))?.starts_with(b"held-1"),
    )?;
    match found.split_at_checked(1) {
        Some(("W", what)) => Err(io::Error::other(format!("{what} is wrong; said: {tail}"))),
        Some(("F", why)) => {
            // A damaged mount may refuse a call: the program hears of it.
            check(
                || format!("undamaged, yet {why}; said: {tail}"),
                !harm.is_empty(),
            )
        }
        Some(("R", _)) => Ok(()),
        _ => Err(io::Error::other(format!("the program said {found:?}"))),
    }
}

/// The program that uses the mount from before the kill to after it.
fn program() -> io::Result<()> {
    let dir = PathBuf::from(variable(DIR)?);
    let folder = PathBuf::from(variable(FOLDER)?);
    fs::create_dir(&folder)?;
    let mut synced = File::create(folder.join("synced"))?;
    synced.write_all(b"synced")?;
    synced.sync_all()?;
    drop(synced);
    let held = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(folder.join("held"))?;
    held.write_all_at(b"held-1", 0)?;
    fcntl_lock(&held, FlockOperation::NonBlockingLockExclusive)?;
    held.sync_all()?;
    File::create(dir.join("ready"))?;
    until("told to go on", || dir.join("go").exists())?;
    let found = match after(&folder, &held) {
        Found::Right => "R".to_owned(),
        Found::Failed(why) => format!("F{why}"),
        Found::Wrong(what) => format!("W{what}"),
    };
    fs::write(dir.join("found.new"), found)?;
    fs::rename(dir.join("found.new"), dir.join("found"))
}

fn parent() -> io::Result<()> {
    let server = Arc::new(Server::lending("kept")?);
    let base = server.root().with_extension("kept");
    fs::create_dir_all(&base)?;
    let (of, under) = (server.clone(), base.clone());
    Hegel::new(move |tc: TestCase| {
        let harm = tc.draw(gs::vecs(harm()).max_size(2));
        let began = Instant::now();
        let ran = case(&under, &of, &harm).map_err(|e| e.to_string());
        eprintln!("CASE {harm:?} in {:?}: {ran:?}", began.elapsed());
        assert_eq!(ran, Ok(()), "harm: {harm:?}");
    })
    .settings(settings::slow_settings())
    .run();
    fs::remove_dir_all(base)
}

fn main() -> io::Result<()> {
    // No named tests: a runner that lists finds none, and nothing runs.
    if std::env::args().any(|arg| arg == "--list") {
        return Ok(());
    }
    match std::env::var(ROLE).as_deref() {
        Ok("client") => client(),
        Ok("program") => program(),
        Ok("parent") => parent(),
        _ => {
            // Fails, never skips, where there is no sudo.
            let kept = [
                "PATH",
                "HOME",
                "CARGO_HOME",
                "RUSTUP_HOME",
                "HEGEL_TEST_CASES",
                "HEGEL_SEED",
            ]
            .into_iter()
            .filter_map(|name| Some(format!("{name}={}", std::env::var(name).ok()?)));
            let status = Command::new("sudo")
                .args(["-n", "env", &format!("{ROLE}=parent")])
                .args(kept)
                .arg(std::env::current_exe()?)
                .status()?;
            check(|| format!("the test ended: {status}"), status.success())
        }
    }
}
