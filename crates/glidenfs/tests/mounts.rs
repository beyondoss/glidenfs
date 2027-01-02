//! The client's one process over several mounts, against the real server:
//! killed under load with a descriptor store no program sees an error; without
//! one its mounts end and a restart mounts again, and nothing that `fsync`
//! acknowledged is lost either way. Then what idle mounts cost. Needs root.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "fixture")]

#[path = "wirefx/port.rs"]
mod port;
#[path = "client/server.rs"]
#[allow(dead_code, reason = "no mount here restarts its server")]
mod server;

#[path = "../../client/tests/manager/mod.rs"]
mod manager;
use glidenfs_client::{
    control::{self, Command as Ask},
    mount, mounts,
    nfs::Route,
};
use rustix::{
    fs::{FlockOperation, fcntl_lock},
    mount::{UnmountFlags, unmount},
    net::{AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType},
    process::{Pid, Signal, kill_process},
};
use server::{FILE_LIMIT, Server, ShortLease};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    net::SocketAddr,
    os::{
        fd::OwnedFd,
        unix::fs::{FileExt, MetadataExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const ROLE: &str = "GNFS_MOUNTS_ROLE";
const DIR: &str = "GNFS_MOUNTS_DIR";
const SERVER: &str = "GNFS_MOUNTS_SERVER";
const COUNT: &str = "GNFS_MOUNTS_COUNT";
const WRITER: &str = "GNFS_MOUNTS_WRITER";
const TAKE: &str = "GNFS_MOUNTS_TAKE";
const CROSS: &str = "GNFS_MOUNTS_CROSS";
const KILLS: u32 = 20;
/// Mounts of one server: each has two connections, and a server takes 32 from
/// one address (`CONNECTIONS_PER_SOURCE`).
const PER_SERVER: usize = 16;
const PATIENCE: Duration = Duration::from_secs(60);
/// [`PATIENCE`], the client's here for a server that cannot be had (120 s in
/// the product), with the 20 s a connection may be silent on either side of it,
/// and room.
const GIVEN_UP: Duration = Duration::from_secs(120);
/// The longest a folder may take to be lent: more than the server waits after
/// taking one back.
const LENDS: Duration = Duration::from_secs(150);

fn check(what: impl FnOnce() -> String, held: bool) -> io::Result<()> {
    held.then_some(()).ok_or_else(|| io::Error::other(what()))
}

fn variable(name: &str) -> io::Result<String> {
    std::env::var(name).map_err(io::Error::other)
}

fn target(dir: &Path, mount: usize) -> PathBuf {
    dir.join(format!("mnt{mount}"))
}

/// The product's process over `COUNT` mounts.
fn client() -> io::Result<()> {
    let dir = PathBuf::from(variable(DIR)?);
    let servers = variable(SERVER)?
        .split(',')
        .map(|server| server.parse().map_err(io::Error::other))
        .collect::<io::Result<Vec<SocketAddr>>>()?;
    let count: usize = variable(COUNT)?.parse().map_err(io::Error::other)?;
    fs::write(dir.join("pid.new"), std::process::id().to_string())?;
    fs::rename(dir.join("pid.new"), dir.join("pid"))?;
    let specs = (0..count).zip(servers.iter().flat_map(|s| [*s; PER_SERVER]));
    mounts::serve(specs.map(|(n, server)| spec(&dir, server, n)).collect())
}

fn spec(dir: &Path, server: SocketAddr, n: usize) -> mounts::Spec {
    mounts::Spec {
        target: target(dir, n),
        settings: mount::Settings {
            route: Route {
                server,
                privileged_port: false,
                stall: Duration::from_secs(20),
            },
            folder: vec![b"v000".to_vec()],
            ring: dir.join(format!("ring{n}")),
            patience: PATIENCE,
            boot_id: mount::BOOT_ID.into(),
            snapshots: mount::Snapshots::Never,
        },
    }
}

/// The product's process told its mounts over the control socket.
fn controlled() -> io::Result<()> {
    let dir = PathBuf::from(variable(DIR)?);
    control::serve(&dir.join("control"), std::env::var_os(TAKE).is_some())
}

/// Write, `fsync` and read back files in a folder of its own until told to
/// stop: the first error ends it.
fn writer() -> io::Result<()> {
    let dir = PathBuf::from(variable(DIR)?);
    let mount: usize = variable(WRITER)?.parse().map_err(io::Error::other)?;
    let folder = target(&dir, mount).join(format!("w{mount}"));
    fs::create_dir_all(&folder)?;
    let mut done = File::create(dir.join(format!("done{mount}")))?;
    for i in 0_u32.. {
        let path = folder.join(format!("f{i}"));
        let mut file = File::create(&path)?;
        file.write_all(&contents(mount, i))?;
        file.sync_all()?;
        drop(file);
        check(
            || format!("{} reads other bytes", path.display()),
            fs::read(&path)? == contents(mount, i),
        )?;
        done.write_all(b".")?;
        if dir.join("stop").exists() {
            break;
        }
    }
    Ok(())
}

fn contents(mount: usize, i: u32) -> Vec<u8> {
    format!("mount {mount} file {i}\n").repeat(100).into_bytes()
}

fn again(role: &str, dir: &Path) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env(ROLE, role).env(DIR, dir);
    Ok(command)
}

fn client_command(dir: &Path, server: impl ToString, count: usize) -> io::Result<Command> {
    let mut command = again("client", dir)?;
    command
        .env(SERVER, server.to_string())
        .env(COUNT, count.to_string());
    Ok(command)
}

fn mounted(dir: &Path, count: usize) -> bool {
    let Ok(above) = fs::metadata(dir).map(|m| m.dev()) else {
        return false;
    };
    (0..count).all(|n| fs::metadata(target(dir, n)).is_ok_and(|m| m.dev() != above))
}

fn until(what: &str, mut done: impl FnMut() -> bool) -> io::Result<()> {
    let began = Instant::now();
    while !done() {
        check(|| format!("never: {what}"), began.elapsed() < PATIENCE)?;
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn folders(dir: &Path, count: usize) -> io::Result<()> {
    (0..count).try_for_each(|n| fs::create_dir_all(target(dir, n)))
}

fn pid(dir: &Path) -> io::Result<Pid> {
    let text = fs::read_to_string(dir.join("pid"))?;
    let pid = text.parse().ok().and_then(Pid::from_raw);
    pid.ok_or_else(|| io::ErrorKind::InvalidData.into())
}

fn done(dir: &Path, mount: usize) -> u64 {
    fs::metadata(dir.join(format!("done{mount}"))).map_or(0, |m| m.len())
}

/// Unmount all, plainly: the client keeps no mount busy.
fn unmount_all(dir: &Path, count: usize) -> io::Result<()> {
    (0..count).try_for_each(|n| {
        unmount(target(dir, n), UnmountFlags::empty())
            .map_err(|e| io::Error::other(format!("umount of mount {n}: {e}")))
    })
}

fn killed_with_a_store(dir: &Path, server: &Server) -> io::Result<()> {
    const MOUNTS: usize = 3;
    folders(dir, MOUNTS)?;
    let address = server.address();
    let manager = thread::spawn({
        let dir = dir.to_owned();
        move || {
            manager::keep_running(
                &dir,
                || Ok((client_command(&dir, address, MOUNTS)?, None)),
                |_| {},
            )
        }
    });
    until("mounted", || mounted(dir, MOUNTS))?;
    let mut writers = (0..MOUNTS)
        .map(|n| again("writer", dir)?.env(WRITER, n.to_string()).spawn())
        .collect::<io::Result<Vec<Child>>>()?;
    for kill in 0..KILLS {
        let before: Vec<u64> = (0..MOUNTS).map(|n| done(dir, n)).collect();
        until(&format!("writes after kill {kill}"), || {
            (0..MOUNTS).zip(&before).all(|(n, at)| done(dir, n) > *at)
        })?;
        kill_process(pid(dir)?, Signal::KILL)?;
    }
    File::create(dir.join("stop"))?;
    for writer in &mut writers {
        let status = writer.wait()?;
        check(|| "a program saw the kills".into(), status.success())?;
    }
    let files: u64 = (0..MOUNTS).map(|n| done(dir, n)).sum();
    for n in 0..MOUNTS {
        for i in 0..u32::try_from(done(dir, n)).map_err(io::Error::other)? {
            let at = server.root().join(format!("v000/w{n}/f{i}"));
            // A lent folder's file is at the server once its `fsync` is.
            check(
                || format!("{} is not at the server", at.display()),
                fs::read(&at)? == contents(n, i),
            )?;
        }
    }
    // One goes, the others are served on; with the last the process ends.
    unmount(target(dir, 0), UnmountFlags::empty())?;
    check(
        || "another mount stopped answering".into(),
        fs::read(target(dir, 1).join("w1/f0"))? == contents(1, 0),
    )?;
    (1..MOUNTS).try_for_each(|n| unmount(target(dir, n), UnmountFlags::empty()))?;
    manager
        .join()
        .map_err(|_| io::Error::other("the manager panicked"))??;
    println!("MOUNTS with a store: {KILLS} kills, {files} files fsynced, no error");
    Ok(())
}

fn killed_without_a_store(dir: &Path, server: &Server) -> io::Result<()> {
    folders(dir, 1)?;
    let start = || client_command(dir, server.address(), 1)?.spawn();
    let mut process = start()?;
    until("mounted", || mounted(dir, 1))?;
    let path = target(dir, 0).join("synced");
    let mut file = File::create(&path)?;
    file.write_all(b"kept")?;
    file.sync_all()?;
    drop(file);
    process.kill()?;
    process.wait()?;
    check(
        || "a mount with no process answered".into(),
        fs::metadata(&path).is_err(),
    )?;
    let mut process = start()?;
    until("mounted again", || {
        fs::read(&path).is_ok_and(|read| read == b"kept")
    })?;
    unmount_all(dir, 1)?;
    check(
        || "the client did not end".into(),
        process.wait()?.success(),
    )?;
    println!("MOUNTS without a store: ended with the process, mounted again, nothing lost");
    Ok(())
}

/// Mounts are added and removed over the socket, and a newer process takes
/// them all over under load: no program sees it.
fn upgraded(dir: &Path, server: &Server) -> io::Result<()> {
    const MOUNTS: usize = 3;
    const UPGRADES: u32 = 10;
    folders(dir, MOUNTS)?;
    let socket = dir.join("control");
    let mut process = again("controlled", dir)?.spawn()?;
    until("listening", || socket.exists())?;
    for n in 0..MOUNTS {
        let add = Ask::Add(Box::new(spec(dir, server.address(), n)));
        control::ask(&socket, &add)?;
        // Twice is once.
        control::ask(&socket, &add)?;
    }
    check(|| "not mounted".into(), mounted(dir, MOUNTS))?;
    let mut writers = (0..MOUNTS)
        .map(|n| again("writer", dir)?.env(WRITER, n.to_string()).spawn())
        .collect::<io::Result<Vec<Child>>>()?;
    let mut longest = Duration::ZERO;
    for upgrade in 0..UPGRADES {
        let before: Vec<u64> = (0..MOUNTS).map(|n| done(dir, n)).collect();
        until(&format!("writes before upgrade {upgrade}"), || {
            (0..MOUNTS).zip(&before).all(|(n, at)| done(dir, n) > *at)
        })?;
        let began = Instant::now();
        let next = again("controlled", dir)?.env(TAKE, "1").spawn()?;
        check(
            || "the old process did not end".into(),
            process.wait()?.success(),
        )?;
        longest = longest.max(began.elapsed());
        process = next;
    }
    File::create(dir.join("stop"))?;
    for writer in &mut writers {
        let status = writer.wait()?;
        check(|| "a program saw an upgrade".into(), status.success())?;
    }
    for n in 0..MOUNTS {
        control::ask(&socket, &Ask::Remove(target(dir, n)))?;
    }
    check(|| "still mounted".into(), !mounted(dir, 1))?;
    process.kill()?;
    process.wait()?;
    println!(
        "MOUNTS control socket: {UPGRADES} upgrades under load, no error, at most {longest:?}"
    );
    Ok(())
}

/// Calls that block on a mount whose server is frozen take threads of the pool
/// and no more than their mount's ceiling: another mount is answered meanwhile,
/// and they end when the server goes on. Red without the growing pool
/// (`client_pool::grows`).
fn frozen(dir: &Path, stuck: &Server, other: &Server) -> io::Result<()> {
    /// More than a mount runs at once (`mount::FUSE`).
    const CALLS: usize = 48;
    const PROMPT: Duration = Duration::from_secs(10);
    folders(dir, 2)?;
    let socket = dir.join("control");
    let mut process = again("controlled", dir)?.spawn()?;
    until("listening", || socket.exists())?;
    for (n, server) in [(0, stuck), (1, other)] {
        control::ask(&socket, &Ask::Add(Box::new(spec(dir, server.address(), n))))?;
    }
    fs::write(target(dir, 1).join("before"), b"before")?;
    stuck.freeze(true)?;
    // STATFS asks the server every time, and the kernel orders none of them.
    let calls: Vec<_> = (0..CALLS)
        .map(|_| {
            let at = target(dir, 0);
            thread::spawn(move || rustix::fs::statvfs(&at).map(drop))
        })
        .collect();
    thread::sleep(Duration::from_secs(2));
    let status = fs::read_to_string(format!("/proc/{}/status", process.id()))?;
    let threads = status.lines().find(|l| l.starts_with("Threads:"));
    let (answered, told) = std::sync::mpsc::channel();
    let healthy = target(dir, 1);
    thread::spawn(move || {
        let done = (0..50).try_for_each(|i| {
            let path = healthy.join(format!("during{i}"));
            let mut file = File::create(&path)?;
            file.write_all(b"served")?;
            file.sync_all()?;
            fs::metadata(&path)?;
            rustix::fs::statvfs(&healthy)?;
            Ok::<_, io::Error>(())
        });
        let _ = answered.send(done);
    });
    let done = told.recv_timeout(PROMPT);
    let waiting = calls.iter().filter(|call| !call.is_finished()).count();
    // The output alone says which mount hangs, and that it is no folder lent:
    // its calls run, at a server that does not answer.
    let text = control::metrics(&socket);
    stuck.freeze(false)?;
    let text = text?;
    let (hung, well) = (label(&target(dir, 0))?, label(&target(dir, 1))?);
    let running = |mount: &str| {
        let with = [mount, "on=\"running\""];
        let calls = sample(&text, "glidenfs_client_calls_in_flight", &with);
        let oldest = sample(&text, "glidenfs_client_oldest_call_seconds", &with);
        (calls.unwrap_or(-1.0), oldest.unwrap_or(-1.0))
    };
    check(
        || format!("the hang is not told:\n{text}"),
        running(&hung).0 >= 1.0 && running(&hung).1 >= 1.5 && running(&well).1 < 1.0,
    )?;
    check(|| "the other mount was starved".into(), done.is_ok())?;
    done.map_err(io::Error::other)??;
    check(
        || format!("{waiting} of {CALLS} calls waited: the server was not stuck"),
        waiting == CALLS,
    )?;
    for call in calls {
        let call = call.join();
        call.map_err(|_| io::Error::other("a caller panicked"))??;
    }
    println!("MOUNTS frozen server: {CALLS} calls stuck, {threads:?}, the other mount served");
    for n in 0..2 {
        control::ask(&socket, &Ask::Remove(target(dir, n)))?;
    }
    process.kill()?;
    process.wait()?;
    Ok(())
}

/// The sum of the samples of `name` whose labels have every one of `with`;
/// none is `None`, not zero.
fn sample(text: &str, name: &str, with: &[&str]) -> Option<f64> {
    let values = text.lines().filter_map(|line| {
        let (series, value) = line.rsplit_once(' ')?;
        let (of, labels) = series.split_once('{').unwrap_or((series, ""));
        (of == name && with.iter().all(|label| labels.contains(label)))
            .then(|| value.parse::<f64>().ok())?
    });
    values.reduce(|a, b| a + b)
}

/// The label that names the mount at `target`.
fn label(target: &Path) -> io::Result<String> {
    let device = fs::metadata(target)?.dev();
    let (major, minor) = (rustix::fs::major(device), rustix::fs::minor(device));
    Ok(format!("mount=\"{major}:{minor}\""))
}

/// A server that lends folders and has a control socket, which the one-export
/// [`Server`] has not.
struct Controlled {
    child: Child,
    socket: PathBuf,
    address: SocketAddr,
    /// The launcher's line to it, which it is served over.
    _line: OwnedFd,
}

impl Controlled {
    fn start(dir: &Path) -> io::Result<Self> {
        let root = server::fresh_root("mounts-measured")?;
        server::provision(&root)?;
        let (socket, port) = (dir.join("server"), port::free_port()?);
        let child = Command::new(env!("CARGO_BIN_EXE_glidenfs"))
            .arg("--control")
            .arg(&socket)
            .args(["--recovery", "--attested", "--owners"])
            .env("GLIDENFS_FIXTURE_AS_CLAIMED", "1")
            .env("GLIDENFS_FIXTURE_IDS", server::IDS.to_string())
            .spawn()?;
        until("the server listens", || socket.exists())?;
        let line = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        rustix::net::connect(&line, &SocketAddrUnix::new(&socket)?)?;
        let add = format!("ADD 127.0.0.1 {port} {} 127.0.0.1 direct", root.display());
        rustix::net::send(&line, add.as_bytes(), SendFlags::empty())?;
        let mut said = [0; 512];
        loop {
            let (len, _) = rustix::net::recv(&line, &mut said[..], RecvFlags::empty())?;
            let said = String::from_utf8_lossy(said.get(..len).unwrap_or_default());
            check(
                || format!("the volume is not served: {said}"),
                len > 0 && !said.starts_with("REFUSED") && !said.starts_with("DOWN"),
            )?;
            if said.starts_with("READY ") {
                break;
            }
        }
        Ok(Self {
            child,
            socket,
            address: SocketAddr::from(([127, 0, 0, 1], port)),
            _line: line,
        })
    }

    fn metrics(&self) -> io::Result<String> {
        let out = Command::new(env!("CARGO_BIN_EXE_glidenfs"))
            .args(["metrics", "--control"])
            .arg(&self.socket)
            .output()?;
        check(
            || String::from_utf8_lossy(&out.stderr).into_owned(),
            out.status.success(),
        )?;
        String::from_utf8(out.stdout).map_err(io::Error::other)
    }
}

impl Drop for Controlled {
    fn drop(&mut self) {
        // Only the process this test started.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What a client's metrics alone say: errors and who decided them, then a
/// folder that one mount does not give back, which hangs another's listing.
/// The server's say the same from its side.
fn measured(dir: &Path) -> io::Result<()> {
    let server = Controlled::start(dir)?;
    let mut processes = Vec::new();
    for name in ["holder", "other"] {
        let dir = dir.join(name);
        folders(&dir, 1)?;
        let process = again("controlled", &dir)?.spawn()?;
        let socket = dir.join("control");
        until("listening", || socket.exists())?;
        control::ask(&socket, &Ask::Add(Box::new(spec(&dir, server.address, 0))))?;
        processes.push((dir, socket, process));
    }
    let [(holder, holding, stopped), (other, asking, waiting)] =
        <[_; 2]>::try_from(processes).map_err(|_| io::ErrorKind::InvalidData)?;
    let (held, theirs) = (target(&holder, 0).join("m"), target(&other, 0).join("m"));
    fs::create_dir_all(&held)?;
    let mount = label(&target(&other, 0))?;

    let lookups = [
        &mount[..],
        "op=\"lookup\"",
        "errno=\"noent\"",
        "from=\"server\"",
    ];
    let told = |text: &str| sample(text, "glidenfs_client_errors_total", &lookups).unwrap_or(0.0);
    let before = told(&control::metrics(&asking)?);
    for name in ["no-1", "no-2", "no-3"] {
        let missing = fs::metadata(target(&other, 0).join(name));
        check(|| "a name nobody made was found".into(), missing.is_err())?;
    }
    let after = control::metrics(&asking)?;
    check(
        || format!("3 missing names, not 3 errors of the server's:\n{after}"),
        told(&after) - before == 3.0,
    )?;

    // Work in the folder until it is lent, which the metrics say.
    let mut file = 0_u32;
    let began = Instant::now();
    let grants = |text: &str| sample(text, "glidenfs_client_grants", &[]).unwrap_or(0.0);
    while grants(&control::metrics(&holding)?) == 0.0 {
        check(|| "never lent".into(), began.elapsed() < LENDS)?;
        fs::write(held.join(format!("f{file}")), b"held")?;
        file += 1;
        thread::sleep(Duration::from_millis(200));
    }

    let pid = Pid::from_child(&stopped);
    kill_process(pid, Signal::STOP)?;
    let listing = thread::spawn(move || fs::read_dir(theirs).map(Iterator::count));
    thread::sleep(Duration::from_secs(3));
    let hung = control::metrics(&asking)?;
    let served = server.metrics()?;
    let still = !listing.is_finished();
    kill_process(pid, Signal::CONT)?;
    check(|| "the listing did not wait".into(), still)?;
    let oldest = |on: &str| {
        let with = [&mount[..], on];
        sample(&hung, "glidenfs_client_oldest_call_seconds", &with).unwrap_or(0.0)
    };
    let waited = oldest("on=\"server_later\"").max(oldest("on=\"running\""));
    check(
        || format!("a call hung 3 s is not said to:\n{hung}"),
        waited >= 2.0 && oldest("on=\"lent_folder\"") == 0.0,
    )?;
    let asked_back = sample(&served, "glidenfs_grants_asked_back", &[]);
    let asked_for = sample(&served, "glidenfs_oldest_ask_back_seconds", &[]);
    check(
        || format!("the server does not say a folder is not given back:\n{served}"),
        asked_back.is_some_and(|n| n >= 1.0) && asked_for.is_some_and(|s| s >= 1.5),
    )?;
    let listed = listing
        .join()
        .map_err(|_| io::Error::other("the listing panicked"))??;
    check(
        || "the folder is listed short".into(),
        listed >= file as usize,
    )?;
    let back = control::metrics(&holding)?;
    let recalled = sample(
        &back,
        "glidenfs_client_givebacks_total",
        &["cause=\"server_recall\""],
    );
    check(
        || format!("the give-back is not counted:\n{back}"),
        recalled.is_some_and(|n| n >= 1.0),
    )?;
    println!("MOUNTS measured: a call waited {waited:.1} s for a folder not given back");
    for (socket, dir, process) in [(holding, holder, stopped), (asking, other, waiting)]
        .map(|(socket, dir, process)| (socket, dir, process))
    {
        let mut process = process;
        control::ask(&socket, &Ask::Remove(target(&dir, 0)))?;
        process.kill()?;
        process.wait()?;
    }
    Ok(())
}

/// Dirty a mapped page of `argv[1]`, say so, and `msync` it once told.
const DIRTIED: &str = "
import mmap, sys
with open(sys.argv[1], 'r+b') as f, mmap.mmap(f.fileno(), 0) as m:
    m[:] = b'd' * len(m)
    print(flush=True)
    sys.stdin.readline()
    m.flush()
";

/// [`DIRTIED`] that does not stop: told once, it dirties a page after another
/// of a mapping of `argv[1]` and starts each one's writeback. Told again, that
/// the server is back, its `fsync` says a write back failed, and then a write
/// succeeds.
const STEADY: &str = "
import mmap, os, sys, threading, time
fd = os.open(sys.argv[1], os.O_RDWR)
os.fsync(fd)
m = mmap.mmap(fd, 0)
pages = len(m) // 4096
for n in range(pages):
    m[n * 4096]
print(flush=True)
sys.stdin.readline()
stop = threading.Event()
def dirty():
    for n in range(pages):
        if stop.is_set():
            break
        m[n * 4096:(n + 1) * 4096] = b'd' * 4096
        os.posix_fadvise(fd, n * 4096, 4096, os.POSIX_FADV_DONTNEED)
        time.sleep(0.05)
writing = threading.Thread(target=dirty)
writing.start()
sys.stdin.readline()
stop.set()
writing.join()
try:
    os.fsync(fd)
except OSError:
    pass
else:
    sys.exit('fsync did not say a write back failed')
for tried in range(90):
    try:
        again = os.open(sys.argv[1], os.O_RDWR)
        os.pwrite(again, b'again', 0)
        os.fsync(again)
        os.close(again)
        break
    except OSError:
        time.sleep(1)
else:
    sys.exit('no write succeeds once the server is back')
";

/// A record unlock while a mapped write of its mount cannot be answered waits
/// for it, in the client, and goes once it is answered.
///
/// With `GNFS_MOUNTS_CROSS` set the program goes on writing ([`STEADY`]), and
/// an unlock of another mount, of another server, is held on Linux before 6.16
/// (ARCHITECTURE.md). It goes within [`GIVEN_UP`]: once one write back has run
/// out of patience the next fail at once. The program hears of it at `fsync`,
/// and writes again once the server is back. Over a minute, so not run unless
/// asked for.
fn held(dir: &Path, stuck: &Server, other: &Server, cross: bool) -> io::Result<()> {
    folders(dir, 2)?;
    let socket = dir.join("control");
    let said = dir.join("said");
    let mut process = again("controlled", dir)?
        .stderr(File::create(&said)?)
        .spawn()?;
    until("listening", || socket.exists())?;
    for (n, server) in [(0, stuck), (1, other)] {
        control::ask(&socket, &Ask::Add(Box::new(spec(dir, server.address(), n))))?;
    }
    let locked = |n: usize| -> io::Result<File> {
        let mut how = OpenOptions::new();
        how.read(true).write(true).create(true).truncate(false);
        let file = how.open(target(dir, n).join("locked"))?;
        fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive)?;
        Ok(file)
    };
    let (own, others) = (locked(0)?, locked(1)?);
    let mapped = target(dir, 0).join("mapped");
    // Enough that the steady writer never runs out of pages.
    let (program, pages) = if cross { (STEADY, 8192) } else { (DIRTIED, 1) };
    fs::write(&mapped, vec![0; pages * 4096])?;
    let mut dirtied = Command::new("python3")
        .args(["-I", "-c", program])
        .arg(&mapped)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let ready = dirtied.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    BufReader::new(ready).read_line(&mut String::new())?;
    // By a call of its own: a child started now would close the files it
    // inherits, and wait on the frozen server to flush them.
    let signal = |signal| -> io::Result<()> {
        let server = i32::try_from(stuck.id()).ok().and_then(Pid::from_raw);
        let server = server.ok_or(io::ErrorKind::InvalidData)?;
        Ok(kill_process(server, signal)?)
    };
    signal(Signal::STOP)?;
    let mut told = dirtied.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
    told.write_all(b"\n")?;
    thread::sleep(Duration::from_millis(500));

    let unlock = |file: File| {
        let (done, ended) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let began = Instant::now();
            let unlocked = fcntl_lock(&file, FlockOperation::NonBlockingUnlock);
            let _ = done.send((unlocked, began.elapsed()));
            drop(file);
        });
        ended
    };
    let own = unlock(own);
    // Said by the client after 10 s of waiting: the wait is its own, not the
    // frozen server's answer to the unlock.
    let waited = until("the unlock said it waits", || {
        fs::read_to_string(&said).is_ok_and(|s| s.contains("waits: writes are still out"))
    });
    let early = own.try_recv().is_ok();
    let others = cross.then(|| unlock(others).recv_timeout(GIVEN_UP));
    signal(Signal::CONT)?;
    if cross {
        told.write_all(b"\n")?;
    }
    waited?;
    check(|| "unlocked with a write out".into(), !early)?;
    let ended = own.recv_timeout(PATIENCE).map_err(io::Error::other)?;
    let synced = dirtied.wait()?.success();
    match others {
        // The write was given up: its own program was told so.
        Some(others) => {
            let (unlocked, took) = others.map_err(|_| {
                io::Error::other("a healthy mount's unlock still waits for another's write")
            })?;
            unlocked?;
            check(|| "the steady writer failed".into(), synced)?;
            println!("MOUNTS a healthy unlock went after {took:?} behind a frozen server's writes");
        }
        None => {
            ended.0?;
            check(|| "msync failed".into(), synced)?;
        }
    }
    for n in 0..2 {
        control::ask(&socket, &Ask::Remove(target(dir, n)))?;
    }
    process.kill()?;
    process.wait()?;
    println!("MOUNTS a held write: its mount's unlock waited for it");
    Ok(())
}

/// What `count` idle mounts cost the one process.
fn idle(dir: &Path, count: usize) -> io::Result<()> {
    let servers = (0..count.div_ceil(PER_SERVER))
        .map(|n| Server::lending(&format!("mounts-idle{count}-{n}")))
        .collect::<io::Result<Vec<_>>>()?;
    let addresses: Vec<String> = servers.iter().map(|s| s.address().to_string()).collect();
    folders(dir, count)?;
    let began = Instant::now();
    let mut process = client_command(dir, addresses.join(","), count)?.spawn()?;
    until("mounted", || mounted(dir, count))?;
    let added = began.elapsed();
    // Past the sweep of the buffers and the life of a surplus thread.
    thread::sleep(Duration::from_secs(25));
    let status = fs::read_to_string(format!("/proc/{}/status", process.id()))?;
    let field = |name: &str| {
        let line = status.lines().find(|l| l.starts_with(name));
        line.map_or("", |l| l.trim_start_matches(name).trim())
    };
    println!(
        "MOUNTS idle={count} threads={} rss={} locked={} mounted_in={added:?}",
        field("Threads:"),
        field("VmRSS:"),
        field("VmLck:")
    );
    check(
        || format!("an idle mount has memory locked: {}", field("VmLck:")),
        field("VmLck:") == "0 kB",
    )?;
    let threads: usize = field("Threads:").parse().map_err(io::Error::other)?;
    check(
        || format!("{threads} threads for {count} idle mounts"),
        threads <= 8,
    )?;
    unmount_all(dir, count)?;
    check(
        || "the client did not end".into(),
        process.wait()?.success(),
    )
}

/// RFC 8881 §8.3: a lease is renewed only by what the client sends, so a mount
/// no program calls on sends its own, or the first other client to ask takes
/// every lock and open its programs hold (§8.4.3). A record lock of one file
/// and an open of another, both asked of by a second mount.
fn idle_lock(dir: &Path) -> io::Result<()> {
    const LEASE: u32 = 3;
    let server = ShortLease::new("mounts-lease", LEASE)?;
    folders(dir, 2)?;
    let mut process = client_command(dir, server.address(), 2)?.spawn()?;
    until("mounted", || mounted(dir, 2))?;
    let open = |n: usize, name: &str| {
        let mut how = OpenOptions::new();
        how.read(true).write(true).create(true).truncate(false);
        how.open(target(dir, n).join(name))
    };
    let lock = |file: &File| fcntl_lock(file, FlockOperation::NonBlockingLockExclusive);
    let denied = Err(rustix::io::Errno::AGAIN);
    let mut held = open(0, "locked")?;
    lock(&held)?;
    let mut opened = open(0, "opened")?;
    opened.write_all(b"before")?;
    opened.sync_all()?;
    let other = open(1, "locked")?;
    check(|| "two hold the lock".into(), lock(&other) == denied)?;
    // Nothing is called on either mount.
    thread::sleep(Duration::from_secs(3 * u64::from(LEASE)));
    let got = lock(&other);
    check(
        || format!("the lock of an idle mount was given away: {got:?}"),
        got == denied,
    )?;
    fs::remove_file(target(dir, 1).join("opened"))?;
    held.write_all(b"still held")?;
    held.sync_all()?;
    opened.write_all(b", after")?;
    opened.sync_all()?;
    let mut read = [0; 13];
    opened.read_exact_at(&mut read, 0)?;
    check(
        || "the open of an idle mount reads other bytes".into(),
        &read == b"before, after",
    )?;
    drop((held, opened, other));
    unmount_all(dir, 2)?;
    check(
        || "the client did not end".into(),
        process.wait()?.success(),
    )?;
    println!("MOUNTS idle for three leases: the record lock and the open were kept");
    Ok(())
}

/// A read lock and its unlock, each of which first has every write of the mount
/// answered.
const LOCKED_AND_LET_GO: &str = "
import fcntl, sys
with open(sys.argv[1], 'r+b') as file:
    fcntl.lockf(file, fcntl.LOCK_SH)
    fcntl.lockf(file, fcntl.LOCK_UN)
";

/// Dirty the pages of a mapping of `argv[1]` from two below `argv[2]` to two
/// above it, and `msync` them.
const MAPPED_ACROSS: &str = "
import mmap, sys
with open(sys.argv[1], 'r+b') as f, mmap.mmap(f.fileno(), 0) as m:
    at = int(sys.argv[2])
    m[at - 8192:at + 8192] = b'w' * 16384
    m.flush()
";

/// A mapped write the server takes only the start of: `msync` says so. The
/// kernel does not read the count of a writeback, so a short one would drop
/// the rest in silence.
fn refused_writeback(dir: &Path) -> io::Result<()> {
    let server = Server::file_limited("mounts-limit")?;
    folders(dir, 1)?;
    // Longer than the server can write already: no write through the mount
    // could make it so.
    File::create(server.root().join("v000/big"))?.set_len(2 * FILE_LIMIT)?;
    File::create(server.root().join("v000/other"))?;
    let mut process = client_command(dir, server.address(), 1)?.spawn()?;
    until("mounted", || mounted(dir, 1))?;
    let done = Command::new("python3")
        .args(["-I", "-c", MAPPED_ACROSS])
        .arg(target(dir, 0).join("big"))
        .arg(FILE_LIMIT.to_string())
        .output()?;
    let said = String::from_utf8_lossy(&done.stderr);
    check(
        || format!("msync of bytes the server refused: {}, {said}", done.status),
        !done.status.success() && said.contains("OSError"),
    )?;
    // The mount's next `syncfs` answers with that failure. It is not this
    // program's, of another file.
    let locked = Command::new("python3")
        .args(["-I", "-c", LOCKED_AND_LET_GO])
        .arg(target(dir, 0).join("other"))
        .output()?;
    let said = String::from_utf8_lossy(&locked.stderr);
    check(
        || format!("a lock after another's failed write: {said}"),
        locked.status.success(),
    )?;
    unmount_all(dir, 1)?;
    check(
        || "the client did not end".into(),
        process.wait()?.success(),
    )?;
    println!(
        "MOUNTS a writeback the server took part of: msync said so, and no lock of another file failed"
    );
    Ok(())
}

/// The platform's two commands of the real `glidenfs-client`, as a program
/// that snapshots the machine runs them: their exit codes, and the mounts named
/// on standard output.
fn commanded(dir: &Path, stuck: &Server, other: &Server) -> io::Result<()> {
    let program = Path::new(env!("CARGO_BIN_EXE_glidenfs")).with_file_name("glidenfs-client");
    check(
        || format!("build it first: cargo build -p glidenfs-client ({program:?})"),
        program.exists(),
    )?;
    folders(dir, 2)?;
    let socket = dir.join("control");
    let mut process = Command::new(&program).arg("serve").arg(&socket).spawn()?;
    until("listening", || socket.exists())?;
    let run = |args: &[&str]| -> io::Result<(Option<i32>, String)> {
        let (command, rest) = args.split_first().ok_or(io::ErrorKind::InvalidInput)?;
        let done = Command::new(&program)
            .arg(command)
            .arg(&socket)
            .args(rest)
            .stderr(Stdio::inherit())
            .output()?;
        let out = String::from_utf8_lossy(&done.stdout).into_owned();
        Ok((done.status.code(), out))
    };
    let expect = |args: &[&str], code: i32, out: &str| -> io::Result<()> {
        let done = run(args)?;
        check(
            || format!("{args:?} ended {done:?}, not {code} with {out:?}"),
            done == (Some(code), out.to_owned()),
        )
    };
    let served = |name: &str| -> io::Result<()> {
        (0..2).try_for_each(|n| {
            let mut file = File::create(target(dir, n).join(name))?;
            file.write_all(b"served")?;
            file.sync_all()
        })
    };
    for (n, server) in [(0, stuck), (1, other)] {
        let at = target(dir, n);
        let ring = dir.join(format!("ring{n}"));
        let (at, ring) = (at.to_string_lossy(), ring.to_string_lossy());
        let address = server.address().to_string();
        expect(&["add", &at, &address, "v000", &ring], 0, "")?;
    }
    served("before")?;
    // Asleep and woken as the one that slept, then as a copy.
    for woke in ["same", "copy"] {
        expect(&["prepare-sleep", "30"], 0, "")?;
        expect(&["woke", woke], 0, "")?;
        served(woke)?;
    }
    // One server says nothing: only its mount is named, within the time.
    stuck.freeze(true)?;
    let named = format!("{}\n", target(dir, 0).display());
    let began = Instant::now();
    let slept = expect(&["prepare-sleep", "3"], 1, &named);
    let took = began.elapsed();
    let woken = expect(&["woke", "same"], 0, "");
    stuck.freeze(false)?;
    slept?;
    woken?;
    check(
        || format!("3 s were given and {took:?} taken"),
        took < Duration::from_secs(25),
    )?;
    served("after")?;
    // Nothing is said of any mount.
    expect(&["woke", "perhaps"], 2, "")?;
    expect(&["prepare-sleep", "soon"], 2, "")?;
    for n in 0..2 {
        expect(&["remove", &target(dir, n).to_string_lossy()], 0, "")?;
    }
    process.kill()?;
    process.wait()?;
    expect(&["woke", "copy"], 2, "")?;
    println!("MOUNTS the platform's commands: all said yes, or the mount that did not was named");
    Ok(())
}

fn parent() -> io::Result<()> {
    let server = Server::lending("mounts")?;
    let base = server.root().with_extension("mounts");
    let each = |name: &str| {
        let dir = base.join(name);
        fs::create_dir_all(&dir).map(|()| dir)
    };
    refused_writeback(&each("limit")?)?;
    idle_lock(&each("lease")?)?;
    killed_with_a_store(&each("store")?, &server)?;
    killed_without_a_store(&each("bare")?, &server)?;
    upgraded(&each("upgrade")?, &server)?;
    let stuck = Server::lending("mounts-stuck")?;
    frozen(&each("frozen")?, &stuck, &server)?;
    measured(&each("measured")?)?;
    commanded(&each("commands")?, &stuck, &server)?;
    let cross = std::env::var_os(CROSS).is_some();
    // Servers that lend nothing: a lent file's write is answered from the log.
    let (stuck, other) = (Server::new("mounts-held")?, Server::new("mounts-by")?);
    held(&each("held")?, &stuck, &other, cross)?;
    for count in [1, 10, 100] {
        idle(&each(&format!("idle{count}"))?, count)?;
    }
    fs::remove_dir_all(base)
}

fn main() -> io::Result<()> {
    // No named tests: a runner that lists finds none, and nothing runs.
    if std::env::args().any(|arg| arg == "--list") {
        return Ok(());
    }
    match std::env::var(ROLE).as_deref() {
        Ok("client") => client(),
        Ok("controlled") => controlled(),
        Ok("writer") => writer(),
        Ok("parent") => parent(),
        _ => {
            // Fails, never skips, where there is no sudo.
            let kept = ["PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", CROSS]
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
