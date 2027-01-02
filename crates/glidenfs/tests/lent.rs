//! Two mounts of one server that lends folders: what one changes the other
//! sees at once, however much of it that one's kernel had cached, and a lent
//! folder is worked in with the server stopped and the worker killed.
//!
//! One process per role, all this binary, as `mounted.rs`.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#[path = "lent/churn.rs"]
mod churn;
#[path = "client/counts.rs"]
mod counts;
#[path = "lent/crashed.rs"]
mod crashed;
#[path = "lent/crossed.rs"]
mod crossed;
#[path = "lent/full.rs"]
mod full;
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "../../client/tests/guest/mod.rs"]
mod guest;
#[path = "lent/handed.rs"]
mod handed;
#[path = "lent/handles.rs"]
mod handles;
#[path = "lent/kept.rs"]
mod kept;
#[path = "lent/left.rs"]
mod left;
#[path = "lent/locked.rs"]
mod locked;
#[path = "lent/long.rs"]
mod long;
#[path = "lent/names.rs"]
mod names_kept;
#[path = "wirefx/port.rs"]
mod port;
#[path = "lent/rare.rs"]
mod rare;
#[path = "lent/roomy.rs"]
mod roomy;
#[path = "client/served.rs"]
mod served;
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "client/server.rs"]
mod server;
#[path = "lent/signalled.rs"]
mod signalled;
#[path = "lent/stale.rs"]
mod stale;
#[path = "lent/stopped.rs"]
mod stopped;
#[path = "lent/unanswered.rs"]
mod unanswered;
#[path = "lent/waiting.rs"]
mod waiting;

#[path = "../../client/tests/manager/mod.rs"]
mod manager;
use glidenfs_client::{fuse, mount, mounts, nfs::Route, service::Store};
use glidenfs_wire::owner::{PROGRAM, procedure};
use rustix::{
    fs::{Mode, OFlags},
    process::{Pid, Signal, kill_process},
};
use server::{IDS, Server};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::{DirEntryExt, MetadataExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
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
/// More than the names a mount keeps after FORGET (`tree::KEPT_MOST`).
const CROWD: u32 = 12_000;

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

/// Have the guest kernel drop what it knows of every name and file not held.
fn caches_dropped() -> io::Result<()> {
    rustix::fs::sync();
    fs::write("/proc/sys/vm/drop_caches", "3")?;
    // FORGET has no answer to wait for.
    thread::sleep(Duration::from_secs(1));
    Ok(())
}

/// Signal the server, which is one process.
fn signal_server(pid: &str, sent: Signal) -> io::Result<()> {
    signal(pid, sent)?;
    if sent != Signal::STOP {
        return Ok(());
    }
    let began = Instant::now();
    while !fs::read_to_string(format!("/proc/{pid}/stat"))?.contains(") T ") {
        check(|| format!("{pid} not stopped"), began.elapsed() < PATIENCE)?;
        thread::sleep(Duration::from_millis(1));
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

/// A descriptor of `folder`, and the path to it through that descriptor. A
/// lent folder is worked in like this with the server silent: the folders above
/// need not be lent to this mount, and a path through one that is not asks the
/// server. The path holds while the descriptor is open.
fn within(folder: &Path) -> io::Result<(File, PathBuf)> {
    let held = File::open(folder).map_err(at(folder))?;
    let path = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
    Ok((held, path))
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
        let (_held, path) = within(folder)?;
        let made = path.join(format!("probe{attempt}"));
        let alone = without_server(move || fs::write(made, b"probe")).map_err(at(&probe))?;
        fs::remove_file(&probe).map_err(at(&probe))?;
        if alone.is_some() {
            let before = counts::read(&dir, &mount)?;
            let made = fs::File::create(&probe).map_err(at(&probe))?;
            made.sync_all().map_err(at(&probe))?;
            // One deleted while open would be kept, and take a place.
            drop(made);
            fs::remove_file(&probe).map_err(at(&probe))?;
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

/// An error that says what it was about.
fn at(path: &Path) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// Every name of `folder` with what is in it, but for the probes.
fn contents(folder: &Path) -> io::Result<BTreeSet<(String, Vec<u8>)>> {
    let mut all = BTreeSet::new();
    for entry in fs::read_dir(folder).map_err(at(folder))? {
        let name = entry.map_err(at(folder))?.file_name();
        let name = name.to_string_lossy().into_owned();
        if !name.starts_with("probe") {
            let file = folder.join(&name);
            let bytes = fs::read(&file).map_err(at(&file))?;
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

/// A file made in a lent folder has one inode number in both mounts once the
/// other has asked about it.
fn numbered(holder: &Path, other: &Path) -> io::Result<()> {
    borrow(holder)?;
    let name = "numbered";
    fs::write(holder.join(name), b"n")?;
    let first = fs::metadata(holder.join(name))?.ino();
    // Numbers of objects made here start at 2^52: any other was the server's.
    check(
        || format!("{name} was not made in a lent folder: {first:#x}"),
        first >= 1 << 52,
    )?;
    let theirs = fs::metadata(other.join(name))?.ino();
    let ours = fs::metadata(holder.join(name))?.ino();
    let listed = fs::read_dir(holder)?
        .filter_map(Result::ok)
        .find(|e| e.file_name() == name)
        .map(|e| e.ino());
    check(
        || format!("{name}: {ours:#x} here, listed {listed:x?}, {theirs:#x} there"),
        ours == theirs && listed == Some(theirs),
    )
}

/// The worker of `mount` dies with changes the server has not heard of.
fn killed(dir: &Path, folder: &Path, export: &Path) -> io::Result<()> {
    borrow(folder)?;
    // A program holds a file through the deaths below, told of it by the worker
    // that dies and by no later one: it is beside the folder, where nothing
    // looks again.
    let beside = folder.with_file_name("held-over");
    fs::create_dir(&beside)?;
    let path = beside.join("held");
    fs::write(&path, b"held")?;
    let held = rustix::fs::open(&path, OFlags::PATH, Mode::empty())?;
    File::open(&beside)?.sync_all()?;
    let (made, pid) = (folder.to_path_buf(), dir.join("pid-a"));
    let alone = without_server(move || {
        for i in 0..20 {
            let file = made.join(format!("unsent{i}"));
            fs::write(&file, format!("{i}")).map_err(at(&file))?;
        }
        let renamed = made.join("unsent0");
        fs::rename(&renamed, made.join("renamed0")).map_err(at(&renamed))?;
        signal(&fs::read_to_string(&pid).map_err(at(&pid))?, Signal::KILL)?;
        // The successor answers from what its predecessor logged.
        let after = made.join("after");
        fs::write(&after, b"after").map_err(at(&after))?;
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
        // The server is still applying: a name it listed can be renamed before
        // it is opened. That is not the same yet. The mount has no such excuse.
        let there = match contents(export) {
            Ok(there) => Some(there),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        if there.as_ref() == Some(&contents(folder)?) {
            break;
        }
        check(
            || format!("the server never had {seen:?}, only {there:?}"),
            began.elapsed() < PATIENCE,
        )?;
        thread::sleep(Duration::from_millis(100));
    }
    still_held(folder, &held)?;
    fs::remove_dir_all(&beside)
}

/// More names forgotten than a mount keeps, so that it drops every node nothing
/// uses. Not `held`: the dead worker counted it before it answered.
fn still_held(folder: &Path, held: &OwnedFd) -> io::Result<()> {
    let crowd = folder.join("crowd");
    fs::create_dir(&crowd)?;
    for i in 0..CROWD {
        File::create(crowd.join(format!("{i}")))?;
    }
    File::open(&crowd)?.sync_all()?;
    // The log leaves the ring, and with it what keeps a node in use.
    thread::sleep(Duration::from_secs(3));
    caches_dropped()?;
    let size = rustix::fs::fstat(held).map(|stat| stat.st_size);
    println!("LENT a file held over a killed worker: {size:?}");
    check(
        || format!("a node the kernel holds was dropped: {size:?}"),
        size == Ok(4),
    )?;
    fs::remove_dir_all(&crowd)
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

/// Both mounts hold one file open with `O_APPEND` and write lines at once:
/// every line is there, whole.
fn appended_at_once(a: &Path, b: &Path) -> io::Result<()> {
    const LINES: usize = 1000;
    let path = a.join("log");
    fs::write(&path, b"")?;
    let line = |tag: char, n: usize| format!("{:.<63}", format!("{tag}{n:06}"));
    let start = Arc::new(std::sync::Barrier::new(2));
    let writers = [('a', path.clone()), ('b', b.join("log"))].map(|(tag, path)| {
        let start = start.clone();
        thread::spawn(move || -> io::Result<()> {
            let mut file = fs::OpenOptions::new().append(true).open(path)?;
            start.wait();
            for n in 0..LINES {
                file.write_all(format!("{}\n", line(tag, n)).as_bytes())?;
            }
            Ok(())
        })
    });
    for writer in writers {
        joined("an append", writer)?;
    }
    let text = fs::read_to_string(&path)?;
    let found: BTreeSet<&str> = text.lines().collect();
    let lost = ['a', 'b']
        .into_iter()
        .flat_map(|tag| (0..LINES).map(move |n| line(tag, n)))
        .filter(|want| !found.contains(want.as_str()))
        .count();
    let length = text.len();
    check(
        || format!("{lost} appends lost, {length} bytes"),
        lost == 0 && length == 2 * LINES * 64,
    )?;
    fs::remove_file(&path)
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
    appended_at_once(&a, &b)?;
    println!("LENT appended by both at once");
    numbered(&a, &b)?;
    println!("LENT one inode number in both mounts");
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
    let name = variable("GNFS_LENT_MOUNT")?;
    let server: SocketAddr = variable(SERVER)?.parse().map_err(io::Error::other)?;
    rare::watch();
    let boot = dir.join(format!("boot-{name}"));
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
            patience: Duration::from_secs(120),
            boot_id: if boot.exists() {
                boot
            } else {
                mount::BOOT_ID.into()
            },
            snapshots: mount::Snapshots::Never,
        },
    })?;
    // Only now: who reads it looks at the mount.
    let pid = dir.join(format!("pid-{name}"));
    let staged = pid.with_extension("new");
    fs::write(&staged, std::process::id().to_string())?;
    fs::rename(staged, pid)?;
    mounts.wait(false)
}

/// A mount of the server at `dir/name`, its workers supervised.
fn mounted(
    dir: &Path,
    name: &'static str,
    server: SocketAddr,
) -> io::Result<JoinHandle<io::Result<()>>> {
    mounted_saying(dir, name, server, None)
}

/// [`mounted`], with what its workers say kept in `said` when a test reads it.
fn mounted_saying(
    dir: &Path,
    name: &'static str,
    server: SocketAddr,
    said: Option<File>,
) -> io::Result<JoinHandle<io::Result<()>>> {
    fs::create_dir_all(dir.join(name))?;
    let dir = dir.to_path_buf();
    let serving = thread::spawn({
        let dir = dir.clone();
        move || {
            manager::keep_running(
                &dir,
                || {
                    let mut command = again("worker")?;
                    command.env(DIR, &dir).env(SERVER, server.to_string());
                    command.env("GNFS_LENT_MOUNT", name);
                    let said = said.as_ref().map(File::try_clone).transpose()?;
                    Ok((command, said))
                },
                |_| {},
            )
        }
    });
    let began = Instant::now();
    // A mount that went without a goodbye is waited out: its lease.
    while !dir.join(format!("pid-{name}")).exists() {
        check(
            || "no worker".into(),
            began.elapsed() < LENDS && !serving.is_finished(),
        )?;
        thread::sleep(Duration::from_millis(20));
    }
    Ok(serving)
}

/// Whether `chunk`, one request on its way, is the one the file `hold` asks
/// for: an NFS compound of more than the session's SEQUENCE that says `naming`.
fn asked_for(chunk: &[u8], naming: &[u8]) -> bool {
    let word = |at: usize| {
        let bytes = chunk.get(at..at + 4)?.try_into().ok()?;
        Some(u32::from_be_bytes(bytes) as usize)
    };
    let padded = |len: usize| len.next_multiple_of(4);
    // Mark, xid, call, RPC version, program; then version, procedure and the
    // credential and verifier, each a flavour, a length and a body.
    let operations = || {
        (word(16)? == 100_003 && word(24)? == 1).then_some(())?;
        let verifier = 36 + padded(word(32)?);
        let tag = verifier + 8 + padded(word(verifier + 4)?);
        word(tag + 4 + padded(word(tag)?) + 4)
    };
    operations().is_some_and(|count| count > 1)
        && (naming.is_empty() || chunk.windows(naming.len()).any(|w| w == naming))
}

/// The next record on its way, its mark included.
fn record(from: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut record = vec![0; 4];
    from.read_exact(&mut record)?;
    let mark = record.as_slice().try_into().map_err(io::Error::other)?;
    let length = u32::from_be_bytes(mark) & 0x7fff_ffff;
    record.resize(4 + length as usize, 0);
    from.read_exact(record.get_mut(4..).unwrap_or_default())?;
    Ok(record)
}

/// Whether `record` is a call of the ownership program.
fn of_ownership(record: &[u8]) -> bool {
    record.get(16..20) == Some(&PROGRAM.to_be_bytes()[..])
}

/// Whether `record` asks to be lent a folder.
fn asks_to_borrow(record: &[u8]) -> bool {
    // Mark, xid, call, RPC version, program, version, procedure.
    let words = [(16, PROGRAM), (24, procedure::GRANT)];
    words
        .iter()
        .all(|(at, word)| record.get(*at..*at + 4) == Some(&word.to_be_bytes()[..]))
}

/// Tell the relay, or whatever else reads the file `name` in `dir`, what to
/// wait for. Renamed into place: it is read while it is written, and a part of
/// it, or none, asks for something else.
fn tell(dir: &Path, name: &str, naming: impl AsRef<[u8]>) -> io::Result<()> {
    let staged = dir.join(format!("{name}.new"));
    fs::write(&staged, naming)?;
    fs::rename(staged, dir.join(name))
}

/// Count one in the file `name` beside `cut`.
fn note(cut: &Path, name: &str) {
    let file = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(cut.with_file_name(name));
    if let Err(e) = file.and_then(|mut file| file.write_all(b".")) {
        eprintln!("not counted: {e}");
    }
}

/// What a request to borrow is late by while the file `late-asks` is there:
/// long enough for a mount that would send another meanwhile to send it.
const LATE: Duration = Duration::from_millis(100);

/// Send the request to borrow `record` in [`LATE`], and nothing behind it any
/// later for that. `out` says one is here and not sent: it has no answer yet.
fn sent_late(to: Arc<Mutex<TcpStream>>, out: Arc<AtomicBool>, record: Vec<u8>) {
    thread::spawn(move || {
        thread::sleep(LATE);
        // Before it is sent, so before any answer to it.
        out.store(false, Ordering::Release);
        // The connection it was asked on may be gone by now.
        let _ = to
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write_all(&record);
    });
}

/// What the relay holds each request for while the file `slow` is there.
const SLOWED: Duration = Duration::from_millis(100);

/// Whether `record` applies a change that says `naming`.
fn applies(record: &[u8], naming: &[u8]) -> bool {
    says(record, procedure::APPLY, naming)
}

/// Whether `record` asks where what says `naming` is: what a successor does for
/// a create the server ran and whose answer was lost.
fn finds(record: &[u8], naming: &[u8]) -> bool {
    says(record, procedure::FIND, naming)
}

fn says(record: &[u8], procedure: u32, naming: &[u8]) -> bool {
    let words = [(16, PROGRAM), (24, procedure)];
    words
        .iter()
        .all(|(at, word)| record.get(*at..*at + 4) == Some(&word.to_be_bytes()[..]))
        && record.windows(naming.len()).any(|w| w == naming)
}

/// Send `record` once the file `there` is gone.
fn kept_while(to: Arc<Mutex<TcpStream>>, there: PathBuf, record: Vec<u8>) {
    thread::spawn(move || {
        while there.exists() {
            thread::sleep(Duration::from_millis(50));
        }
        // The connection it was asked on may be gone by now.
        let _ = to
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write_all(&record);
    });
}

/// Requests, to the server. A request to borrow is kept back while `unlent`
/// is there, and only that one: what is already lent is worked in, given back
/// and renewed over the same connection.
fn asked(mut from: TcpStream, to: TcpStream, cut: &Path, kept: &AtomicBool) {
    let (hold, held) = (cut.with_file_name("hold"), cut.with_file_name("held"));
    let slow = cut.with_file_name("slow");
    let unlent = cut.with_file_name("unlent");
    let deaf = cut.with_file_name("deaf");
    let mute = cut.with_file_name("mute");
    let (stall, stalled) = (cut.with_file_name("stall"), cut.with_file_name("stalled"));
    let stall_apply = cut.with_file_name("stall-apply");
    let lose = cut.with_file_name("lose");
    let late = cut.with_file_name("late-asks");
    let out = Arc::new(AtomicBool::new(false));
    let to = Arc::new(Mutex::new(to));
    while let Ok(chunk) = record(&mut from) {
        while cut.exists() {
            thread::sleep(Duration::from_millis(50));
        }
        let hello = [(16, PROGRAM), (24, procedure::HELLO)];
        if hello
            .iter()
            .all(|(at, word)| chunk.get(*at..*at + 4) == Some(&word.to_be_bytes()[..]))
        {
            note(cut, "hellos");
        }
        if slow.exists() {
            thread::sleep(SLOWED);
        }
        // Nothing of the holder's reaches the server: not this call, and
        // nothing behind it on its connection.
        while of_ownership(&chunk) && deaf.exists() {
            thread::sleep(Duration::from_millis(50));
        }
        if asks_to_borrow(&chunk) {
            note(cut, "asks");
        }
        // Noted before the request leaves, so before any answer to it.
        if cut.with_file_name("counting").exists() && asked_for(&chunk, b"") {
            let noted = fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(cut.with_file_name("requests"))
                .and_then(|mut file| file.write_all(b"."));
            if let Err(e) = noted {
                eprintln!("not counted: {e}");
            }
        }
        // Dropped, not held: what a worker that dies meanwhile had said must
        // never arrive.
        if mute.exists() && of_ownership(&chunk) {
            continue;
        }
        if asks_to_borrow(&chunk) && unlent.exists() {
            kept_while(Arc::clone(&to), unlent.clone(), chunk);
            continue;
        }
        if asks_to_borrow(&chunk) && late.exists() {
            // Another is here and not sent: the mount asked while one of its
            // own had no answer.
            if out.swap(true, Ordering::AcqRel) {
                note(cut, "overlapped");
            }
            sent_late(Arc::clone(&to), Arc::clone(&out), chunk);
            continue;
        }
        // The rename `stall` names: the client has sent it, the server has not
        // it while `stalled` is there.
        let named = |names: Vec<u8>| names.split(|b| *b == b'\n').all(|n| asked_for(&chunk, n));
        if fs::read(&stall).is_ok_and(named) && fs::rename(&stall, &stalled).is_ok() {
            kept_while(Arc::clone(&to), stalled.clone(), chunk);
            continue;
        }
        // The change `stall-apply` names, likewise: it alone is kept from the
        // server, and what is sent behind it goes on.
        if fs::read(&stall_apply).is_ok_and(|naming| applies(&chunk, &naming))
            && fs::rename(&stall_apply, &stalled).is_ok()
        {
            kept_while(Arc::clone(&to), stalled.clone(), chunk);
            continue;
        }
        if fs::read(&hold).is_ok_and(|naming| asked_for(&chunk, &naming)) {
            // Said before the request leaves, so before any answer to it.
            kept.store(true, Ordering::Release);
            if fs::rename(&hold, &held).is_err() {
                kept.store(false, Ordering::Release);
            }
        }
        if fs::read(&lose).is_ok_and(|naming| applies(&chunk, &naming) || finds(&chunk, &naming)) {
            kept.store(true, Ordering::Release);
            if fs::rename(&lose, &held).is_err() {
                kept.store(false, Ordering::Release);
            }
        }
        let mut server = to.lock().unwrap_or_else(PoisonError::into_inner);
        if server.write_all(&chunk).is_err() {
            break;
        }
    }
    let to = to.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = to.shutdown(Shutdown::Both);
    let _ = from.shutdown(Shutdown::Both);
}

/// Answers, from the server.
fn answered(mut from: TcpStream, mut to: TcpStream, cut: &Path, kept: &AtomicBool) {
    let held = cut.with_file_name("held");
    let mut buffer = vec![0; 1 << 16];
    while let Ok(read) = from.read(&mut buffer)
        && read > 0
    {
        while cut.exists() {
            thread::sleep(Duration::from_millis(50));
        }
        let was_kept = kept.load(Ordering::Acquire);
        while kept.load(Ordering::Acquire) && held.exists() {
            thread::sleep(Duration::from_millis(5));
        }
        // `drop` there as it is let go: what was kept back never arrives.
        if was_kept && cut.with_file_name("drop").exists() {
            break;
        }
        kept.store(false, Ordering::Release);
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

/// A way to the server that carries nothing while the file `cut` is there, asks
/// it to lend nothing while `unlent` beside it is, carries no call of the
/// ownership program while `deaf` is and drops those made while `mute` is, holds the answers from the APPLY that
/// `lose` names as `hold` does, and
/// keeps back the answers of the connection whose request the file `hold` beside
/// it asks for, while the file `held` is there.
fn through(server: SocketAddr, cut: PathBuf) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    thread::spawn(move || {
        for near in listener.incoming() {
            let (Ok(near), Ok(far)) = (near, TcpStream::connect(server)) else {
                continue;
            };
            let (Ok(near_back), Ok(far_back)) = (near.try_clone(), far.try_clone()) else {
                continue;
            };
            let (out, back) = (cut.clone(), cut.clone());
            let kept = Arc::new(AtomicBool::new(false));
            let theirs = Arc::clone(&kept);
            thread::spawn(move || asked(near, far, &out, &theirs));
            thread::spawn(move || answered(far_back, near_back, &back, &kept));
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

/// Every phase, in the shards that may each run on a machine of their own:
/// each has its own server, and in one shard the phases run in one order.
const SHARDS: [&[&str]; 4] = [
    // `waiting` lists what `shared` made.
    &["shared", "waiting", "kept", "churn"],
    &[
        "putoff",
        "unanswered",
        "paged",
        "points",
        "listed",
        "mapped",
        "answerable",
        "refused",
        "loaded",
        "unplaced",
        "atime",
        "sparse",
        "setid",
    ],
    &["stale", "silence", "locked", "names", "crossed", "handles"],
    &[
        "signalled",
        "left",
        "stopped",
        "reboot",
        "cutshort",
        "owed",
        "forgotten",
        // These restart the server, after the phases that borrow through the
        // first two mounts.
        "unread",
        "bothcrashed",
        "restored",
        "named",
        "roomy",
        "longwrite",
        "restarted",
        "guestfull",
        "handed",
    ],
];

/// The phases to run: those `GNFS_LENT_ONLY` names, or those of shard
/// `GNFS_LENT_SHARD`, counted from one, or all. A name of no phase fails.
fn asked_phases() -> io::Result<Vec<String>> {
    let all = || SHARDS.iter().flat_map(|shard| shard.iter());
    let shard = std::env::var("GNFS_LENT_SHARD").ok();
    let only = std::env::var("GNFS_LENT_ONLY").ok();
    let asked: Vec<String> = match (only, shard) {
        (Some(only), None) => only.split(',').map(str::to_owned).collect(),
        (None, Some(shard)) => {
            let number: usize = shard.parse().map_err(io::Error::other)?;
            let phases = number.checked_sub(1).and_then(|at| SHARDS.get(at));
            let phases = phases.ok_or_else(|| io::Error::other(format!("no shard {shard}")))?;
            println!("LENT shard {number} of {}: {phases:?}", SHARDS.len());
            phases.iter().map(|p| (*p).to_owned()).collect()
        }
        (None, None) => all().map(|p| (*p).to_owned()).collect(),
        (Some(_), Some(_)) => return Err(io::Error::other("phases and a shard both asked")),
    };
    for phase in &asked {
        check(|| format!("no phase {phase}"), all().any(|p| p == phase))?;
    }
    Ok(asked)
}

/// Run a phase that destroys the server's table of owners, on a server and in
/// a folder of its own: every mount of that server has lost what it saved, and
/// hears of it only when it next asks, in whatever phase that is.
fn alone(name: &str, phase: fn(&Path, &mut Server) -> io::Result<()>) -> io::Result<()> {
    let mut server = Server::lending(name)?;
    let dir = server.root().with_extension("mount");
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("export"),
        server.root().as_os_str().as_encoded_bytes(),
    )?;
    phase(&dir, &mut server)?;
    fs::remove_dir_all(&dir)
}

/// A server that kept none of its owners: the holder's unsent file is lost, and
/// said to be.
fn forgotten(dir: &Path, server: &mut Server) -> io::Result<()> {
    let a = mounted(dir, "a", server.address())?;
    rare::run(dir, "before-forgotten", server.id())?;
    let mut lost = rare::command(dir, "lost-forgotten", server.id())?.spawn()?;
    let began = Instant::now();
    while !dir.join("opened-forgotten").exists() {
        check(
            || "the folder was not opened".into(),
            began.elapsed() < PATIENCE && lost.try_wait()?.is_none(),
        )?;
        thread::sleep(Duration::from_millis(10));
    }
    server.kill()?;
    let forgotten = forget_owners(server.root())?;
    check(|| "the server kept no owners".into(), forgotten > 0)?;
    fs::write(dir.join("down"), "")?;
    let began = Instant::now();
    while !dir.join("written").exists() {
        check(
            || "nothing was written with no server".into(),
            began.elapsed() < PATIENCE && lost.try_wait()?.is_none(),
        )?;
        thread::sleep(Duration::from_millis(10));
    }
    server.restart()?;
    fs::write(dir.join("restarted"), "")?;
    let status = lost.wait()?;
    check(
        || format!("the lost program ended: {status}"),
        status.success(),
    )?;
    rare::run(dir, "after-forgotten", server.id())?;
    unmounted(dir, "a", a)
}

fn parent() -> io::Result<()> {
    let asked = asked_phases()?;
    let mut unrun: BTreeSet<&str> = asked.iter().map(String::as_str).collect();
    // A phase run by name here and in no shard would never run.
    let mut unlisted = Vec::new();
    let mut wanted = |phase: &'static str| {
        if !SHARDS.iter().any(|shard| shard.contains(&phase)) {
            unlisted.push(phase);
        }
        unrun.remove(phase)
    };
    let mut server = Server::lending("lent")?;
    let dir = server.root().with_extension("mount");
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("export"),
        server.root().as_os_str().as_encoded_bytes(),
    )?;
    rare::unplaced_made(&server.root().join("v000"))?;
    let a = mounted(&dir, "a", server.address())?;
    let b = mounted(&dir, "b", server.address())?;
    // First: it makes its folders behind the server's back, which is sound only
    // while neither mount has been lent anything.
    if wanted("putoff") {
        let way = through(server.address(), dir.join("cut"))?;
        let said = File::create(dir.join("said-v"))?;
        let v = mounted_saying(&dir, "v", way, Some(said))?;
        rare::run(&dir, "putoff", server.id())?;
        unmounted(&dir, "v", v)?;
    }
    if wanted("unanswered") {
        let way = through(server.address(), dir.join("cut"))?;
        let r = mounted(&dir, "r", way)?;
        rare::run(&dir, "unanswered", server.id())?;
        unmounted(&dir, "r", r)?;
    }
    if wanted("shared") {
        let status = again("program")?
            .env(DIR, &dir)
            .env(PID, server.id().to_string())
            .status()?;
        check(|| format!("the program ended: {status}"), status.success())?;
    }
    for phase in [
        "paged",
        "points",
        "listed",
        "mapped",
        "answerable",
        "refused",
        "loaded",
        "unplaced",
        "atime",
        "sparse",
        "setid",
    ] {
        if wanted(phase) {
            rare::run(&dir, phase, server.id())?;
        }
    }
    if wanted("kept") {
        // A server of its own: it keeps fewer deleted files than any other.
        let few = Server::lending_keeping("few", kept::MOST)?;
        let dir = few.root().with_extension("mount");
        fs::create_dir_all(&dir)?;
        fs::write(
            dir.join("export"),
            few.root().as_os_str().as_encoded_bytes(),
        )?;
        kept::made(few.root())?;
        let k = mounted(&dir, "k", few.address())?;
        let mut phase = again("kept")?;
        phase.env(DIR, &dir).env(PID, few.id().to_string());
        let status = phase.status()?;
        check(
            || format!("the kept files ended: {status}"),
            status.success(),
        )?;
        unmounted(&dir, "k", k)?;
        fs::remove_dir_all(&dir)?;
    }
    if wanted("waiting") {
        let way = through(server.address(), dir.join("cut"))?;
        let w = mounted(&dir, "w", way)?;
        let mut phase = again("waiting")?;
        phase.env(DIR, &dir).env(PID, server.id().to_string());
        let status = phase.status()?;
        check(
            || format!("the waiting writers ended: {status}"),
            status.success(),
        )?;
        unmounted(&dir, "w", w)?;
    }
    if wanted("churn") {
        let way = through(server.address(), dir.join("cut"))?;
        let said = File::create(dir.join("said-q"))?;
        let q = mounted_saying(&dir, "q", way, Some(said))?;
        rare::run(&dir, "churn", server.id())?;
        unmounted(&dir, "q", q)?;
    }
    if wanted("crossed") {
        let way = through(server.address(), dir.join("cut"))?;
        let said = File::create(dir.join("said-k"))?;
        let k = mounted_saying(&dir, "k", way, Some(said))?;
        let done = rare::run(&dir, "crossed", server.id());
        // Also after a failure: a mount left behind keeps the test from ending.
        unmounted(&dir, "k", k)?;
        done?;
    }
    if wanted("stale") {
        let way = through(server.address(), dir.join("cut"))?;
        let p = mounted(&dir, "p", way)?;
        rare::run(&dir, "stale", server.id())?;
        unmounted(&dir, "p", p)?;
    }
    if wanted("silence") {
        let way = through(server.address(), dir.join("cut"))?;
        let c = mounted(&dir, "c", way)?;
        rare::run(&dir, "silence", server.id())?;
        unmounted(&dir, "c", c)?;
        // What it was lent stands until its lease ends. A mount made now is
        // told to wait, and does: it is not dead, and is not given up.
        let d = mounted(&dir, "d", server.address())?;
        fs::read_dir(dir.join("d"))?;
        unmounted(&dir, "d", d)?;
        println!("LENT a mount made while a silent holder's lease ran came up");
    }
    if wanted("names") {
        let way = through(server.address(), dir.join("cut"))?;
        let k = mounted(&dir, "k", way)?;
        rare::run(&dir, "names", server.id())?;
        unmounted(&dir, "k", k)?;
    }
    if wanted("handed") {
        handed::run()?;
    }
    if wanted("handles") {
        handles::run(&dir, &server)?;
    }
    if wanted("locked") {
        let way = through(server.address(), dir.join("cut"))?;
        let l = mounted(&dir, "l", way)?;
        rare::run(&dir, "locked", server.id())?;
        unmounted(&dir, "l", l)?;
    }
    if wanted("signalled") {
        let way = through(server.address(), dir.join("cut"))?;
        let h = mounted(&dir, "h", way)?;
        rare::run(&dir, "signalled", server.id())?;
        unmounted(&dir, "h", h)?;
    }
    if wanted("left") {
        left::run(&dir, server.id(), server.address())?;
    }
    if wanted("stopped") {
        stopped::run(&dir, server.id(), server.address())?;
    }
    if wanted("reboot") {
        fs::write(dir.join("boot-g"), "the first boot")?;
        let g = mounted(&dir, "g", server.address())?;
        rare::run(&dir, "before-reboot", server.id())?;
        unmounted(&dir, "g", g)?;
        signal_server(&server.id().to_string(), Signal::CONT)?;
        fs::write(dir.join("boot-g"), "the second boot")?;
        let said = dir.join("said-g");
        let g = mounted_saying(&dir, "g", server.address(), Some(File::create(&said)?))?;
        rare::run(&dir, "after-reboot", server.id())?;
        unmounted(&dir, "g", g)?;
        let said = fs::read_to_string(said)?;
        check(
            || format!("the unmount after a boot: {said}"),
            !said.contains("without a goodbye"),
        )?;
    }
    if wanted("cutshort") {
        crashed::cut_short(&dir, server.address(), server.id())?;
    }
    if wanted("owed") {
        let way = through(server.address(), dir.join("cut"))?;
        let o = mounted(&dir, "o", way)?;
        let done = rare::run(&dir, "owed", server.id());
        unmounted(&dir, "o", o)?;
        done?;
    }
    if wanted("forgotten") {
        alone("forgotten", forgotten)?;
    }
    if wanted("unread") {
        let way = through(server.address(), dir.join("cut"))?;
        let u = mounted(&dir, "u", way)?;
        crashed::unread(&dir, &mut server)?;
        unmounted(&dir, "u", u)?;
    }
    if wanted("bothcrashed") {
        crashed::both(&dir, &mut server)?;
    }
    if wanted("restored") {
        alone("restored", crashed::restored)?;
    }
    if wanted("roomy") {
        roomy::run()?;
    }
    if wanted("longwrite") {
        long::run()?;
    }
    // A mount with nothing to do while the server restarts twice: its link's
    // connection and session are gone when a program next works there, and it
    // is lent folders again.
    if wanted("restarted") {
        rare::run(&dir, "before-restarts", server.id())?;
        for _ in 0..2 {
            server.kill()?;
            server.restart()?;
        }
        rare::run(&dir, "after-restarts", server.id())?;
    }
    // Last: a mount that has gone leaves what it holds to its lease.
    if wanted("named") {
        let mut named = rare::command(&dir, "named", server.id())?.spawn()?;
        let began = Instant::now();
        while !dir.join("opened-named").exists() {
            check(
                || "no file was opened".into(),
                began.elapsed() < LENDS && named.try_wait()?.is_none(),
            )?;
            thread::sleep(Duration::from_millis(10));
        }
        server.kill()?;
        server.restart()?;
        fs::write(dir.join("restarted-named"), "")?;
        let status = named.wait()?;
        check(|| format!("named ended: {status}"), status.success())?;
    }
    if wanted("guestfull") {
        full::run(&dir, server.address(), server.id())?;
    }
    for name in ["a", "b"] {
        fuse::detach(&dir.join(name))?;
    }
    joined("mount a", a)?;
    joined("mount b", b)?;
    fs::remove_dir_all(&dir)?;
    // A phase listed and run by nothing above would pass without having run.
    check(|| format!("never run: {unrun:?}"), unrun.is_empty())?;
    check(|| format!("in no shard: {unlisted:?}"), unlisted.is_empty())?;
    println!("LENT ran {asked:?}");
    Ok(())
}

fn main() -> io::Result<()> {
    // No named tests: a runner that lists finds none, and nothing runs.
    if std::env::args().any(|arg| arg == "--list") {
        return Ok(());
    }
    // Folders made here are walked by other ids (`only_what_runs`), and
    #[allow(clippy::disallowed_methods, reason = "this process's own test")]
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let dir = || variable(DIR).map(PathBuf::from);
    match std::env::var(ROLE).as_deref() {
        Ok("worker") => worker(&dir()?),
        Ok("program") => match std::env::var(rare::PHASE) {
            Ok(phase) => rare::program(&dir()?, &phase),
            Err(_) => program(&dir()?),
        },
        Ok("parent") => parent(),
        Ok("writer") => waiting::program(&dir()?),
        Ok("waiting") => waiting::run(&dir()?),
        Ok("kept") => kept::run(&dir()?),
        Ok("handles") => handles::program(&dir()?),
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
            .chain([
                "GNFS_LENT_ONLY",
                "GNFS_LENT_SHARD",
                "GNFS_LOCKED_ONLY",
                "GLIDENFS_HANDED_VOLUMES",
            ])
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
