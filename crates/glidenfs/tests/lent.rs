//! Two mounts of one server that lends folders: what one changes the other
//! sees at once, however much of it that one's kernel had cached, and a lent
//! folder is worked in with the server stopped and the worker killed.
//!
//! One process per role, all this binary, as `mounted.rs`.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#[path = "client/counts.rs"]
mod counts;
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "../../client/tests/guest/mod.rs"]
mod guest;
#[path = "wirefx/port.rs"]
mod port;
#[path = "lent/rare.rs"]
mod rare;
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "client/server.rs"]
mod server;

use glidenfs_client::{fuse, mount, nfs::Route, supervisor};
use rustix::process::{Pid, Signal, kill_process};
use server::Server;
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::Command,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const ROLE: &str = "GNFS_LENT_ROLE";
const DIR: &str = "GNFS_LENT_DIR";
const SERVER: &str = "GNFS_LENT_SERVER";
const PID: &str = "GNFS_LENT_SERVER_PID";
/// The longest a folder may take to be lent: more than the server waits after
/// taking one back.
const LENDS: Duration = Duration::from_secs(150);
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

/// Signal the server: its launcher and every process under it, which is where
/// an export is served.
fn signal_server(pid: &str, sent: Signal) -> io::Result<()> {
    let mut all = vec![pid.to_owned()];
    let mut at = 0;
    while let Some(parent) = all.get(at) {
        for task in fs::read_dir(format!("/proc/{parent}/task"))? {
            let children = fs::read_to_string(task?.path().join("children"))?;
            all.extend(children.split_whitespace().map(str::to_owned));
        }
        at += 1;
    }
    all.iter().try_for_each(|pid| signal(pid, sent))?;
    if sent != Signal::STOP {
        return Ok(());
    }
    // Or "with the server stopped" says nothing.
    check(
        || "the export's process was not found".into(),
        all.len() > 1,
    )?;
    let began = Instant::now();
    for pid in &all {
        while !fs::read_to_string(format!("/proc/{pid}/stat"))?.contains(") T ") {
            check(|| format!("{pid} not stopped"), began.elapsed() < PATIENCE)?;
            thread::sleep(Duration::from_millis(1));
        }
    }
    Ok(())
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
    signal_server(&server, Signal::STOP)?;
    let work = thread::spawn(work);
    let began = Instant::now();
    while !work.is_finished() && began.elapsed() < Duration::from_secs(1) {
        thread::sleep(Duration::from_millis(10));
    }
    let alone = work.is_finished();
    signal_server(&server, Signal::CONT)?;
    let done = joined("a call on a stopped server", work)?;
    Ok(alone.then_some(done))
}

/// The mount `folder` is in.
fn mount_of(dir: &Path, folder: &Path) -> io::Result<String> {
    let below = folder.strip_prefix(dir).map_err(io::Error::other)?;
    let name = below.iter().next().ok_or(io::ErrorKind::InvalidInput)?;
    Ok(name.to_string_lossy().into_owned())
}

/// Work in `folder` until it is lent: a file is made with the server stopped,
/// and one written and synced reaches the server by APPLY and no plain way.
fn borrow(folder: &Path) -> io::Result<()> {
    let dir = PathBuf::from(variable(DIR)?);
    let mount = mount_of(&dir, folder)?;
    // A folder just taken back is not lent again for a while.
    let began = Instant::now();
    for attempt in 0.. {
        if began.elapsed() > LENDS {
            break;
        }
        let probe = folder.join(format!("probe{attempt}"));
        let made = probe.clone();
        let alone = without_server(move || fs::write(made, b"probe"))?;
        fs::remove_file(&probe)?;
        if alone.is_some() {
            let before = counts::read(&dir, &mount)?;
            fs::File::create(&probe)?.sync_all()?;
            fs::remove_file(&probe)?;
            let after = counts::read(&dir, &mount)?;
            if after.0 > before.0 && after.1 == before.1 {
                return Ok(());
            }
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
            let new = all.insert(listed);
            check(
                || format!("{name} is listed twice, with {:?}", names(&all)),
                new,
            )?;
        }
    }
    Ok(all)
}

fn names(listed: &BTreeSet<(String, Vec<u8>)>) -> Vec<&str> {
    listed.iter().map(|(name, _)| name.as_str()).collect()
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
    // With the test gone nothing would end this process, and its output pipe
    // with it.
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
    let device = fuse::Device::inherited()?;
    let name = variable("GNFS_LENT_MOUNT")?;
    let pid = dir.join(format!("pid-{name}"));
    let staged = pid.with_extension("new");
    fs::write(&staged, std::process::id().to_string())?;
    fs::rename(staged, pid)?;
    let server: SocketAddr = variable(SERVER)?.parse().map_err(io::Error::other)?;
    rare::watch();
    let boot = dir.join(format!("boot-{name}"));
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
            boot_id: if boot.exists() {
                boot
            } else {
                mount::BOOT_ID.into()
            },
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

/// A way to the server that carries nothing while the file `cut` is there.
fn through(server: SocketAddr, cut: PathBuf) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    fn carry(mut from: TcpStream, mut to: TcpStream, cut: &Path) {
        let mut buffer = vec![0; 1 << 16];
        while let Ok(read) = from.read(&mut buffer)
            && read > 0
        {
            while cut.exists() {
                thread::sleep(Duration::from_millis(50));
            }
            if to
                .write_all(buffer.get(..read).unwrap_or_default())
                .is_err()
            {
                break;
            }
        }
        let _ = to.shutdown(Shutdown::Both);
        let _ = from.shutdown(Shutdown::Both);
    }
    thread::spawn(move || {
        for near in listener.incoming() {
            let (Ok(near), Ok(far)) = (near, TcpStream::connect(server)) else {
                continue;
            };
            let (Ok(near_back), Ok(far_back)) = (near.try_clone(), far.try_clone()) else {
                continue;
            };
            let (out, back) = (cut.clone(), cut.clone());
            thread::spawn(move || carry(near, far, &out));
            thread::spawn(move || carry(far_back, near_back, &back));
        }
    });
    Ok(address)
}

/// What the server keeps of its owners, wherever under `root` it is.
fn forget_owners(root: &Path) -> io::Result<u32> {
    let mut forgotten = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type()?.is_dir() {
            forgotten += forget_owners(&entry.path())?;
        } else if name == "ownership" || name.starts_with("mark-") {
            fs::remove_file(entry.path())?;
            forgotten += 1;
        }
    }
    Ok(forgotten)
}

fn unmounted(dir: &Path, name: &str, serving: JoinHandle<io::Result<()>>) -> io::Result<()> {
    fuse::detach(&dir.join(name))?;
    joined(name, serving)?;
    fs::remove_file(dir.join(format!("pid-{name}")))
}

/// Whether `test` is to run: all of them, or those `GNFS_LENT_ONLY` names.
fn wanted(test: &str) -> bool {
    std::env::var("GNFS_LENT_ONLY").map_or(true, |only| only.split(',').any(|o| o == test))
}

fn parent() -> io::Result<()> {
    let mut server = Server::lending("lent")?;
    let dir = server.root().with_extension("mount");
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("export"),
        server.root().as_os_str().as_encoded_bytes(),
    )?;
    let a = mounted(&dir, "a", server.address())?;
    let b = mounted(&dir, "b", server.address())?;
    if wanted("shared") {
        let status = again("program")?
            .env(DIR, &dir)
            .env(PID, server.id().to_string())
            .status()?;
        check(|| format!("the program ended: {status}"), status.success())?;
    }
    for phase in ["paged", "points", "listed", "mapped", "refused", "names"] {
        if wanted(phase) {
            rare::run(&dir, phase, server.id())?;
        }
    }
    if wanted("silence") {
        let way = through(server.address(), dir.join("cut"))?;
        let c = mounted(&dir, "c", way)?;
        rare::run(&dir, "silence", server.id())?;
        unmounted(&dir, "c", c)?;
    }
    if wanted("reboot") {
        fs::write(dir.join("boot-g"), "the first boot")?;
        let g = mounted(&dir, "g", server.address())?;
        rare::run(&dir, "before-reboot", server.id())?;
        unmounted(&dir, "g", g)?;
        signal_server(&server.id().to_string(), Signal::CONT)?;
        fs::write(dir.join("boot-g"), "the second boot")?;
        let g = mounted(&dir, "g", server.address())?;
        rare::run(&dir, "after-reboot", server.id())?;
        unmounted(&dir, "g", g)?;
    }
    if wanted("forgotten") {
        rare::run(&dir, "before-forgotten", server.id())?;
        server.kill()?;
        let forgotten = forget_owners(server.root())?;
        check(|| "the server kept no owners".into(), forgotten > 0)?;
        server.restart()?;
        rare::run(&dir, "after-forgotten", server.id())?;
    }
    for name in ["a", "b"] {
        fuse::detach(&dir.join(name))?;
    }
    joined("mount a", a)?;
    joined("mount b", b)?;
    fs::remove_dir_all(&dir)?;
    if wanted("full") {
        full_volume()?;
    }
    if wanted("ids") {
        narrow_ids()?;
    }
    Ok(())
}

/// The size of the volume that is filled: a grant needs room for 200 MiB.
const SMALL_VOLUME: &str = "512M";

/// A volume that is its own file system, small enough to fill: the mount's
/// ring and the guest's other files are on another.
struct SmallVolume(PathBuf);

impl SmallVolume {
    fn at(volume: &Path) -> io::Result<Self> {
        let image = volume.with_extension("img");
        let tool = |name: &str| {
            let mut command = Command::new(name);
            command.env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin");
            command
        };
        let made = tool("truncate")
            .args(["-s", SMALL_VOLUME])
            .arg(&image)
            .status()?;
        check(|| format!("truncate: {made}"), made.success())?;
        let made = tool("mkfs.ext4")
            .arg("-q")
            .arg("-F")
            .arg(&image)
            .status()?;
        check(|| format!("mkfs.ext4: {made}"), made.success())?;
        let mounted = Command::new("mount")
            .args(["-o", "loop"])
            .arg(&image)
            .arg(volume)
            .status()?;
        check(|| format!("mount: {mounted}"), mounted.success())?;
        Ok(Self(volume.to_path_buf()))
    }
}

impl Drop for SmallVolume {
    fn drop(&mut self) {
        let _ = Command::new("umount").env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin").arg(&self.0).status();
    }
}

/// A holder asks for owner ids the server cannot hold, on a server that holds
/// one.
fn narrow_ids() -> io::Result<()> {
    let mut server = Server::lending_over("lentids", true, |_| Ok(()))?;
    let dir = server.root().with_extension("mount");
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("export"),
        server.root().as_os_str().as_encoded_bytes(),
    )?;
    let a = mounted(&dir, "a", server.address())?;
    rare::run(&dir, "ids", server.id())?;
    fuse::detach(&dir.join("a"))?;
    joined("mount a", a)?;
    server.kill()?;
    fs::remove_dir_all(&dir)
}

/// A holder's changes meet a full volume, on a server of its own.
fn full_volume() -> io::Result<()> {
    let mut held = None;
    let mut server = Server::lending_over("lentfull", false, |volume| {
        held = Some(SmallVolume::at(volume)?);
        Ok(())
    })?;
    let dir = server.root().with_extension("mount");
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("export"),
        server.root().as_os_str().as_encoded_bytes(),
    )?;
    let a = mounted(&dir, "a", server.address())?;
    let b = mounted(&dir, "b", server.address())?;
    rare::run(&dir, "full", server.id())?;
    for name in ["a", "b"] {
        fuse::detach(&dir.join(name))?;
    }
    joined("mount a", a)?;
    joined("mount b", b)?;
    server.kill()?;
    drop(held);
    fs::remove_dir_all(&dir)
}

fn main() -> io::Result<()> {
    let dir = || variable(DIR).map(PathBuf::from);
    match std::env::var(ROLE).as_deref() {
        Ok("worker") => worker(&dir()?),
        Ok("program") => match std::env::var(rare::PHASE) {
            Ok(phase) => rare::program(&dir()?, &phase),
            Err(_) => program(&dir()?),
        },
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
            .chain(["GNFS_LENT_ONLY"])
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
