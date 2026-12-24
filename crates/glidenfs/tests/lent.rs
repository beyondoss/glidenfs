//! Two mounts of one server that lends folders: what one changes the other
//! sees at once, however much of it that one's kernel had cached, and a lent
//! folder is worked in with the server stopped and the worker killed.
//!
//! One process per role, all this binary, as `mounted.rs`.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "../../client/tests/guest/mod.rs"]
mod guest;
#[path = "wirefx/port.rs"]
mod port;
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "client/server.rs"]
mod server;

use glidenfs_client::{fuse, mount, nfs::Route, supervisor};
use rustix::process::{Pid, Signal, kill_process};
use server::Server;
use std::{
    collections::BTreeSet,
    fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const ROLE: &str = "GNFS_LENT_ROLE";
const DIR: &str = "GNFS_LENT_DIR";
const SERVER: &str = "GNFS_LENT_SERVER";
const PID: &str = "GNFS_LENT_SERVER_PID";
/// The longest anything here may take.
const PATIENCE: Duration = Duration::from_secs(60);

fn check(what: impl FnOnce() -> String, held: bool) -> io::Result<()> {
    held.then_some(()).ok_or_else(|| io::Error::other(what()))
}

fn signal(pid: &str, signal: Signal) -> io::Result<()> {
    let pid = pid.parse().ok().and_then(Pid::from_raw);
    Ok(kill_process(
        pid.ok_or(io::ErrorKind::InvalidData)?,
        signal,
    )?)
}

fn variable(name: &str) -> io::Result<String> {
    std::env::var(name).map_err(io::Error::other)
}

/// Wait for `work`, which hangs if a mount does.
fn joined<T>(what: &str, work: JoinHandle<io::Result<T>>) -> io::Result<T> {
    let began = Instant::now();
    while !work.is_finished() {
        check(|| format!("{what} hangs"), began.elapsed() < PATIENCE)?;
        thread::sleep(Duration::from_millis(10));
    }
    work.join()
        .map_err(|_| io::Error::other(format!("{what} panicked")))?
}

/// Run `work` with the server stopped. `None`: it needed the server.
fn without_server<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<Option<T>> {
    let server = variable(PID)?;
    signal(&server, Signal::STOP)?;
    let work = thread::spawn(work);
    let began = Instant::now();
    while !work.is_finished() && began.elapsed() < Duration::from_secs(1) {
        thread::sleep(Duration::from_millis(10));
    }
    let alone = work.is_finished();
    signal(&server, Signal::CONT)?;
    let done = joined("a call on a stopped server", work)?;
    Ok(alone.then_some(done))
}

/// Work in `folder` until it is lent: a file is made with the server stopped.
fn borrow(folder: &Path) -> io::Result<()> {
    for attempt in 0..20 {
        let probe = folder.join(format!("probe{attempt}"));
        let made = probe.clone();
        let alone = without_server(move || fs::write(made, b"probe"))?;
        fs::remove_file(probe)?;
        if alone.is_some() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(500));
    }
    Err(io::Error::other(format!(
        "{} was never lent",
        folder.display()
    )))
}

/// Every name of `folder` with what is in it, but for the probes.
fn contents(folder: &Path) -> io::Result<BTreeSet<(String, Vec<u8>)>> {
    let mut all = BTreeSet::new();
    for entry in fs::read_dir(folder)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if !name.starts_with("probe") {
            let bytes = fs::read(folder.join(&name))?;
            let listed = (name.clone(), bytes);
            check(|| format!("{name} is listed twice"), all.insert(listed))?;
        }
    }
    Ok(all)
}

/// `holder` has the folder and has read all of it; `other` changes it; what
/// `holder` then sees is what `other` made.
fn taken_back(holder: &Path, other: &Path, round: u32) -> io::Result<()> {
    borrow(holder)?;
    let before = contents(holder)?;
    check(
        || "read twice, different".into(),
        before == contents(holder)?,
    )?;
    let changed = format!("round {round}, by the other mount");
    fs::write(other.join("f0"), &changed)?;
    fs::write(other.join(format!("new{round}")), b"new")?;
    fs::rename(other.join("f1"), other.join(format!("moved{round}")))?;
    fs::rename(other.join(format!("moved{round}")), other.join("f1"))?;
    fs::remove_file(other.join(format!("new{round}")))?;
    fs::write(other.join(format!("kept{round}")), b"kept")?;
    check(
        || "a file rewritten elsewhere is read as before".into(),
        fs::read(holder.join("f0"))? == changed.as_bytes(),
    )?;
    let (seen, made) = (contents(holder)?, contents(other)?);
    check(
        || format!("round {round}: {seen:?} is not {made:?}"),
        seen == made,
    )
}

/// The worker of `mount` dies with changes the server has not heard of.
fn killed(dir: &Path, folder: &Path, export: &Path) -> io::Result<()> {
    borrow(folder)?;
    let (made, pid) = (folder.to_path_buf(), dir.join("pid-a"));
    let alone = without_server(move || {
        for i in 0..20 {
            fs::write(made.join(format!("unsent{i}")), format!("{i}"))?;
        }
        fs::rename(made.join("unsent0"), made.join("renamed0"))?;
        signal(&fs::read_to_string(pid)?, Signal::KILL)?;
        // The successor answers from what its predecessor logged.
        fs::write(made.join("after"), b"after")?;
        contents(&made)
    })?;
    let seen = match alone {
        Some(seen) => seen,
        // A successor may need the server before it can serve.
        None => contents(folder)?,
    };
    check(
        || format!("lost or doubled by a killed worker: {seen:?}"),
        seen.iter().filter(|(n, _)| n.starts_with("unsent")).count() == 19
            && seen.iter().any(|(n, _)| n == "renamed0"),
    )?;
    let began = Instant::now();
    loop {
        let there = contents(export)?;
        if there == contents(folder)? {
            return Ok(());
        }
        check(
            || format!("the server never had {seen:?}, only {there:?}"),
            began.elapsed() < PATIENCE,
        )?;
        thread::sleep(Duration::from_millis(100));
    }
}

/// Listings in one mount while the other keeps changing the folder.
fn listed_while_changed(one: &Path, other: &Path) -> io::Result<()> {
    borrow(one)?;
    let (made, listed) = (other.to_path_buf(), one.to_path_buf());
    let writer = thread::spawn(move || {
        for i in 0..100 {
            fs::write(made.join(format!("many{i}")), b"m")?;
        }
        Ok(())
    });
    while !writer.is_finished() {
        let listed = listed.clone();
        joined("a listing", thread::spawn(move || contents(&listed)))?;
    }
    joined("the writer", writer)?;
    let (seen, made) = (contents(one)?, contents(other)?);
    check(
        || format!("listed {} of {}", seen.len(), made.len()),
        seen == made,
    )
}

fn program(dir: &Path) -> io::Result<()> {
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?);
    let (a, b) = (dir.join("a").join("d"), dir.join("b").join("d"));
    fs::create_dir(&a)?;
    for i in 0..10 {
        fs::write(a.join(format!("f{i}")), format!("a{i}"))?;
    }
    for round in 0..3 {
        taken_back(&a, &b, round * 2)?;
        println!("LENT taken back from a, round {round}");
        taken_back(&b, &a, round * 2 + 1)?;
        println!("LENT taken back from b, round {round}");
    }
    listed_while_changed(&a, &b)?;
    println!("LENT listed while changed");
    killed(dir, &a, &export.join("v000").join("d"))?;
    println!("LENT the worker killed with changes unsent");
    Ok(())
}

fn again(role: &str) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env(ROLE, role);
    Ok(command)
}

fn worker(dir: &Path) -> io::Result<()> {
    let device = fuse::Device::inherited()?;
    let name = variable("GNFS_LENT_MOUNT")?;
    let pid = dir.join(format!("pid-{name}"));
    let staged = pid.with_extension("new");
    fs::write(&staged, std::process::id().to_string())?;
    fs::rename(staged, pid)?;
    let server: SocketAddr = variable(SERVER)?.parse().map_err(io::Error::other)?;
    mount::work(
        device,
        &mount::Settings {
            route: Route {
                server,
                privileged_port: false,
                stall: Duration::from_secs(20),
            },
            folder: vec![b"v000".to_vec()],
            ring: dir.join(format!("ring-{name}")),
            patience: Duration::from_secs(120),
        },
    )
}

/// A mount of the server at `dir/name`, its workers supervised.
fn mounted(
    dir: &Path,
    name: &'static str,
    server: SocketAddr,
) -> io::Result<JoinHandle<io::Result<()>>> {
    let target = dir.join(name);
    fs::create_dir_all(&target)?;
    let dir = dir.to_path_buf();
    let serving = thread::spawn({
        let dir = dir.clone();
        move || {
            let device = mount::attach(&target)?;
            let next = || {
                let mut command = again("worker")?;
                command.env(DIR, &dir).env(SERVER, server.to_string());
                command.env("GNFS_LENT_MOUNT", name);
                Ok(command)
            };
            supervisor::supervise(device, mount::FUSE, next, |_| {})?;
            Ok(())
        }
    });
    let began = Instant::now();
    while !dir.join(format!("pid-{name}")).exists() {
        check(
            || "no worker".into(),
            began.elapsed() < PATIENCE && !serving.is_finished(),
        )?;
        thread::sleep(Duration::from_millis(20));
    }
    Ok(serving)
}

fn parent() -> io::Result<()> {
    let server = Server::lending("lent")?;
    let dir = server.root().with_extension("mount");
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("export"),
        server.root().as_os_str().as_encoded_bytes(),
    )?;
    let a = mounted(&dir, "a", server.address())?;
    let b = mounted(&dir, "b", server.address())?;
    let status = again("program")?
        .env(DIR, &dir)
        .env(PID, server.id().to_string())
        .status()?;
    for name in ["a", "b"] {
        fuse::detach(&dir.join(name))?;
    }
    joined("mount a", a)?;
    joined("mount b", b)?;
    check(|| format!("the program ended: {status}"), status.success())?;
    fs::remove_dir_all(&dir)
}

fn main() -> io::Result<()> {
    let dir = || variable(DIR).map(PathBuf::from);
    match std::env::var(ROLE).as_deref() {
        Ok("worker") => worker(&dir()?),
        Ok("program") => program(&dir()?),
        Ok("parent") => parent(),
        _ if guest::is_init() => guest::init(|| {
            Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()?;
            again("parent")
        }),
        _ => {
            // Fails, never skips, where there is no sudo.
            // A server that lends opens by handle through the helper, which
            // a fixture builds when it is not there: with the toolchain.
            let kept = [
                "PATH",
                "HOME",
                "CARGO_HOME",
                "RUSTUP_HOME",
                "RUSTUP_TOOLCHAIN",
            ]
            .into_iter()
            .filter_map(|name| Some(format!("{name}={}", std::env::var(name).ok()?)));
            let status = Command::new("sudo")
                .args(["-n", "env", &format!("{ROLE}=parent")])
                .args(kept)
                .arg(std::env::current_exe()?)
                .status()?;
            check(
                || format!("the mount test ended: {status}"),
                status.success(),
            )
        }
    }
}
