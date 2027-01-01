//! A WRITE that does not end at the server: what every other call of the mount
//! meets, and what the file holds once it does end. A real server and the
//! client's process over a real mount. Needs root.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "fixture")]

#[path = "wirefx/port.rs"]
mod port;
#[path = "client/server.rs"]
#[allow(dead_code, reason = "shared with the other mount tests")]
mod server;

use glidenfs::watch::Fact;
use glidenfs_client::{mount, mounts, nfs::Route};
use rustix::mount::{UnmountFlags, unmount};
use server::{Server, ShortLease};
use std::{
    fs::{self, File, OpenOptions},
    io,
    net::SocketAddr,
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Condvar, Mutex, PoisonError, mpsc},
    thread,
    time::{Duration, Instant},
};

const ROLE: &str = "GNFS_STUCK_ROLE";
const DIR: &str = "GNFS_STUCK_DIR";
const SERVER: &str = "GNFS_STUCK_SERVER";
/// Longer than the client's 20 s without a byte, after which it sends the
/// WRITE again and hears that the server still runs it.
const STUCK: Duration = Duration::from_secs(25);
/// What any other call is to be answered in.
const SOON: Duration = Duration::from_secs(1);
/// The longest anything here takes that does not hang.
const LONGEST: Duration = Duration::from_secs(60);
/// The files read in each round.
const FILES: usize = 50;

fn check(what: impl FnOnce() -> String, held: bool) -> io::Result<()> {
    held.then_some(()).ok_or_else(|| io::Error::other(what()))
}

fn variable(name: &str) -> io::Result<String> {
    std::env::var(name).map_err(io::Error::other)
}

/// `test` in a process of its own as root, which the mounts need.
fn as_root(test: &str) -> io::Result<()> {
    // Fails, never skips, where there is no sudo.
    let path = format!("PATH={}:/usr/sbin:/sbin", variable("PATH")?);
    let status = Command::new("sudo")
        .args(["-n", "env", &format!("{ROLE}=parent"), &path])
        .arg(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture"])
        .status()?;
    check(|| format!("the test ended: {status}"), status.success())
}

/// The product's process over one mount.
fn client() -> io::Result<()> {
    let dir = PathBuf::from(variable(DIR)?);
    let server: SocketAddr = variable(SERVER)?.parse().map_err(io::Error::other)?;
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
            patience: LONGEST * 2,
            boot_id: mount::BOOT_ID.into(),
            snapshots: mount::Snapshots::Never,
        },
    }])
}

/// A mount of `server` served by a process of its own.
struct Mounted {
    at: PathBuf,
    client: Child,
}

impl Mounted {
    fn new(test: &str, dir: &Path, server: SocketAddr) -> io::Result<Self> {
        let at = dir.join("mnt");
        fs::create_dir_all(&at)?;
        let client = Command::new(std::env::current_exe()?)
            .env(ROLE, "client")
            .env(DIR, dir)
            .env(SERVER, server.to_string())
            .args(["--exact", test, "--nocapture"])
            .spawn()?;
        let mounted = Self { at, client };
        let above = fs::metadata(dir)?.dev();
        let began = Instant::now();
        while fs::metadata(&mounted.at).map_or(true, |m| m.dev() == above) {
            check(|| "never mounted".into(), began.elapsed() < LONGEST)?;
            thread::sleep(Duration::from_millis(20));
        }
        Ok(mounted)
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = unmount(&self.at, UnmountFlags::DETACH);
        let _ = self.client.kill();
        let _ = self.client.wait();
    }
}

/// An export whose volume is a file system of its own, which can be frozen.
struct Volume {
    root: PathBuf,
}

fn run(program: &str, args: &[&str], at: &Path) -> io::Result<()> {
    let status = Command::new(program).args(args).arg(at).status()?;
    check(|| format!("{program}: {status}"), status.success())
}

impl Volume {
    fn new(dir: &Path) -> io::Result<Self> {
        let root = dir.join("export");
        let on = root.join("v000");
        fs::create_dir_all(&on)?;
        let image = dir.join("image");
        File::create(&image)?.set_len(256 << 20)?;
        run("mkfs.ext4", &["-q", "-F"], &image)?;
        let image = image.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        run("mount", &["-o", "loop", image], &on)?;
        let volume = Self { root };
        fs::remove_dir(on.join("lost+found"))?;
        Ok(volume)
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        let _ = unmount(self.root.join("v000"), UnmountFlags::DETACH);
    }
}

/// Thaws when dropped, so that no end of the test leaves a volume frozen, and
/// after a while in any case: a test that hangs on the mount never drops it.
///
/// The one that thaws is started before anything is stuck: a process started
/// later holds the test's files of the mount until it execs, which closes
/// them, and the close waits for the stuck write.
struct Frozen(Child);

impl Frozen {
    fn new(volume: &Path) -> io::Result<Self> {
        run("fsfreeze", &["-f"], volume)?;
        // `head` ends when the other end of its input is closed.
        let script = format!(
            "timeout {} head -n 1; fsfreeze -u \"$0\"",
            LONGEST.as_secs() * 2
        );
        let thawer = Command::new("sh")
            .args(["-c", &script])
            .arg(volume)
            .stdin(Stdio::piped())
            .spawn();
        match thawer {
            Ok(thawer) => Ok(Self(thawer)),
            Err(e) => {
                run("fsfreeze", &["-u"], volume)?;
                Err(e)
            }
        }
    }

    fn thaw(&mut self) -> io::Result<()> {
        drop(self.0.stdin.take());
        let status = self.0.wait()?;
        check(|| format!("not thawed: {status}"), status.success())
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        if let Err(e) = self.thaw() {
            println!("{e}");
        }
    }
}

fn scratch(name: &str) -> io::Result<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("stuck-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// `stat` and read each file of `names`, each on the clock. The times of those
/// answered within [`LONGEST`] / 4 of the first; then `late` is run, and the
/// rest are awaited.
fn read_all(
    names: Vec<PathBuf>,
    late: impl FnOnce() -> io::Result<()>,
) -> io::Result<(usize, Vec<Duration>)> {
    let count = names.len();
    let (told, times) = mpsc::channel();
    let reader = thread::spawn(move || -> io::Result<()> {
        for name in names {
            let began = Instant::now();
            let length = fs::metadata(&name)?.len();
            let read = fs::read(&name)?;
            check(|| "short".into(), read.len() as u64 == length)?;
            let _ = told.send(began.elapsed());
        }
        Ok(())
    });
    let mut took = Vec::new();
    let deadline = Instant::now() + LONGEST / 4;
    while took.len() < count {
        let left = deadline.saturating_duration_since(Instant::now());
        match times.recv_timeout(left) {
            Ok(time) => took.push(time),
            Err(_) => break,
        }
    }
    let in_time = took.len();
    late()?;
    took.extend(times.iter());
    reader
        .join()
        .map_err(|_| io::Error::other("the reader panicked"))??;
    Ok((in_time, took))
}

fn said(what: &str, in_time: usize, took: &[Duration]) -> Duration {
    let longest = took.iter().max().copied().unwrap_or_default();
    let mut sorted = took.to_vec();
    sorted.sort();
    let median = sorted.get(sorted.len() / 2).copied().unwrap_or_default();
    println!(
        "STUCK {what}: {in_time} of {} answered within {:?}; each stat and read took \
         median {median:?}, longest {longest:?}",
        took.len(),
        LONGEST / 4,
    );
    longest
}

/// The volume frozen, one write under way: the other files of the mount are
/// read as before.
fn frozen(test: &str, lends: bool) -> io::Result<()> {
    let name = if lends { "owners" } else { "plain" };
    let dir = scratch(name)?;
    let volume = Volume::new(&dir)?;
    let on = volume.root.join("v000");
    let server = Server::at(volume.root.clone(), lends)?;
    // Made behind the server's back, before any mount: the client knows none.
    for file in (0..FILES).flat_map(|i| [format!("a{i}"), format!("b{i}")]) {
        fs::write(on.join(file), b"here already")?;
    }
    fs::write(on.join("w"), b"old")?;
    let mounted = Mounted::new(test, &dir, server.address())?;
    let round = |set: &'static str| {
        let at = mounted.at.clone();
        (0..FILES).map(move |i| at.join(format!("{set}{i}")))
    };
    let file = OpenOptions::new().write(true).open(mounted.at.join("w"))?;
    let mut frozen = Frozen::new(&on)?;

    // With nothing stuck: what a frozen volume itself holds up.
    let (in_time, took) = read_all(round("a").collect(), || Ok(()))?;
    let control = said(&format!("{name}, frozen, no write"), in_time, &took);

    let writer = thread::spawn(move || {
        let began = Instant::now();
        file.write_all_at(b"new", 0)
            .and_then(|()| file.sync_data())
            .map(|()| began.elapsed())
    });
    thread::sleep(STUCK);
    let ended_while_frozen = writer.is_finished();
    let (in_time, took) = read_all(round("b").collect(), || frozen.thaw())?;
    let after = said(
        &format!("{name}, frozen, one write {STUCK:?} old"),
        in_time,
        &took,
    );
    frozen.thaw()?;
    let wrote = writer
        .join()
        .map_err(|_| io::Error::other("the writer panicked"))??;
    println!("STUCK {name}: the write took {wrote:?}, ended while frozen: {ended_while_frozen}");
    // A lent folder's write is taken into the log and needs no WRITE to end.
    check(
        || format!("the server did not block the write: {wrote:?}"),
        lends || !ended_while_frozen,
    )?;
    let began = Instant::now();
    while fs::read(on.join("w"))? != b"new" {
        check(|| "the write is lost".into(), began.elapsed() < LONGEST)?;
        thread::sleep(Duration::from_millis(50));
    }
    check(
        || format!("the frozen volume holds up reads by itself: {control:?}"),
        control < SOON,
    )?;
    check(
        || format!("one stuck write holds up other calls: {after:?}"),
        after < SOON,
    )
}

#[test]
fn a_stuck_write_holds_up_no_other_call() -> io::Result<()> {
    let test = "a_stuck_write_holds_up_no_other_call";
    match std::env::var(ROLE).as_deref() {
        Ok("client") => client(),
        Ok("parent") => {
            let plain = frozen(test, false);
            let owners = frozen(test, true);
            plain.and(owners)
        }
        _ => as_root(test),
    }
}

/// The first request that carries these bytes, the WRITE of them, is held at
/// the server until [`let_go`]: taken, and nothing yet claimed or touched for
/// it. Held any later it keeps the file to itself, and whatever would overtake
/// it waits.
const HELD: &[u8] = b"older";

#[derive(Default)]
struct Hold {
    taken: bool,
    released: bool,
    written: bool,
}

static HOLD: Mutex<Hold> = Mutex::new(Hold {
    taken: false,
    released: false,
    written: false,
});
static CHANGED: Condvar = Condvar::new();

fn hold() -> std::sync::MutexGuard<'static, Hold> {
    HOLD.lock().unwrap_or_else(PoisonError::into_inner)
}

fn watch(fact: &Fact<'_>) {
    let Fact::Taken { record } = fact else {
        return;
    };
    let carries = record.windows(HELD.len()).any(|at| at == HELD);
    if !carries || std::mem::replace(&mut hold().taken, true) {
        return;
    }
    let (mut held, _) = CHANGED
        .wait_timeout_while(hold(), LONGEST * 2, |held| !held.released)
        .unwrap_or_else(PoisonError::into_inner);
    held.written = true;
}

fn let_go() {
    hold().released = true;
    CHANGED.notify_all();
}

/// Lets the held WRITE go however the test ends.
struct Release;

impl Drop for Release {
    fn drop(&mut self) {
        let_go();
    }
}

/// A program writes, and then writes over what it wrote: the older bytes never
/// come back.
fn held(test: &str) -> io::Result<()> {
    let dir = scratch("held")?;
    glidenfs::watch::watch(watch);
    let server = ShortLease::new("stuck-held", 90)?;
    let at_server = server.root().join("v000/w");
    fs::write(&at_server, b"first")?;
    fs::write(server.root().join("v000/other"), b"")?;
    let mounted = Mounted::new(test, &dir, server.address())?;
    let file = OpenOptions::new().write(true).open(mounted.at.join("w"))?;
    let other = OpenOptions::new()
        .write(true)
        .open(mounted.at.join("other"))?;
    let _release = Release;
    // The file stays open to the end: closed, the server would refuse the held
    // WRITE for its stateid.
    let writer = thread::spawn(move || -> io::Result<File> {
        file.write_all_at(HELD, 0)?;
        file.sync_data()?;
        file.write_all_at(b"newer", 0)?;
        file.sync_data()?;
        Ok(file)
    });
    thread::sleep(STUCK);
    // Another's call, as on a mount in use: one that must not run twice goes
    // on the slot given back last, and holds it until the server takes it.
    // With that slot taken, the write is made again on another.
    let another = thread::spawn(move || other.set_permissions(fs::Permissions::from_mode(0o600)));
    let began = Instant::now();
    while !writer.is_finished() && began.elapsed() < LONGEST / 2 {
        thread::sleep(Duration::from_millis(10));
    }
    let overtaken = writer.is_finished();
    println!("STUCK held: both writes ended with the first still at the server: {overtaken}");
    let_go();
    let _open = writer
        .join()
        .map_err(|_| io::Error::other("the writer panicked"))??;
    let began = Instant::now();
    while !hold().written {
        check(
            || "the held WRITE never went on".into(),
            began.elapsed() < LONGEST,
        )?;
        thread::sleep(Duration::from_millis(10));
    }
    // From the watcher's return to the file system's.
    thread::sleep(Duration::from_secs(2));
    another
        .join()
        .map_err(|_| io::Error::other("the other call panicked"))??;
    check(|| "no WRITE was held".into(), hold().taken)?;
    let holds = fs::read(&at_server)?;
    check(
        || {
            format!(
                "an older write came back: {:?}",
                String::from_utf8_lossy(&holds)
            )
        },
        holds == b"newer",
    )
}

#[test]
fn a_held_write_never_lands_on_a_newer_one() -> io::Result<()> {
    let test = "a_held_write_never_lands_on_a_newer_one";
    match std::env::var(ROLE).as_deref() {
        Ok("client") => client(),
        Ok("parent") => held(test),
        _ => as_root(test),
    }
}
