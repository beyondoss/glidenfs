//! A request that does not end at the server: what every other call of the
//! mount meets, what the file holds once it does end, and what a program that
//! is killed while it waits gets and leaves. A real server and the client's
//! process over a real mount. Needs root.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "fixture")]

#[path = "wirefx/port.rs"]
mod port;
#[path = "client/server.rs"]
#[allow(dead_code, reason = "shared with the other mount tests")]
mod server;

use glidenfs::watch::Fact;
use glidenfs_client::{mount, mounts, nfs::Route};
use rustix::{
    fs::{FlockOperation, flock},
    mount::{UnmountFlags, unmount},
    net::{AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType},
};
use server::{Server, ShortLease};
use std::{
    fs::{self, File, OpenOptions},
    io,
    net::SocketAddr,
    os::{
        fd::OwnedFd,
        unix::fs::{FileExt, MetadataExt, PermissionsExt},
    },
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

/// The first request that carries the bytes held for, as the WRITE of them, is
/// held at the server until [`let_go`]: taken, and nothing yet claimed or
/// touched for it. Held any later it keeps the file to itself, and whatever
/// would overtake it waits.
const HELD: &[u8] = b"older";

#[derive(Default)]
struct Hold {
    /// The bytes looked for; nothing is held while there are none.
    marker: Vec<u8>,
    taken: bool,
    released: bool,
    written: bool,
}

static HOLD: Mutex<Hold> = Mutex::new(Hold {
    marker: Vec::new(),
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
    {
        let mut held = hold();
        let marker = held.marker.as_slice();
        let carries = !marker.is_empty() && record.windows(marker.len()).any(|at| at == marker);
        if !carries || std::mem::replace(&mut held.taken, true) {
            return;
        }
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

/// Hold the next request that carries `marker`.
fn hold_for(marker: &[u8]) {
    glidenfs::watch::watch(watch);
    hold().marker = marker.to_vec();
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
    hold_for(HELD);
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

/// The longest a killed program may take to be gone.
const GONE: Duration = Duration::from_secs(2);

fn until(what: &str, mut held: impl FnMut() -> io::Result<bool>) -> io::Result<()> {
    let began = Instant::now();
    while !held()? {
        check(|| format!("never: {what}"), began.elapsed() < LONGEST / 2)?;
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

/// Kill `program`, whose call is at the server, and say how long it took to be
/// gone. One not gone in [`GONE`] fails once `release` has let it end.
fn killed(
    what: &str,
    mut program: Child,
    release: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let ended = program.try_wait()?;
    check(
        || format!("{what}: it did not wait: {ended:?}"),
        ended.is_none(),
    )?;
    let began = Instant::now();
    program.kill()?;
    while program.try_wait()?.is_none() && began.elapsed() < GONE {
        thread::sleep(Duration::from_millis(5));
    }
    let gone = program.try_wait()?.is_some();
    println!(
        "STUCK killed {what}: gone: {gone}, after {:?}",
        began.elapsed()
    );
    if !gone {
        release()?;
        program.wait()?;
        println!(
            "STUCK killed {what}: gone in all after {:?}",
            began.elapsed()
        );
    }
    check(|| format!("{what}: a killed program stays"), gone)
}

/// A program is killed while its write is at the server and another waits to
/// write the same bytes: it is gone at once, and the other's bytes stay.
fn killed_write(test: &str) -> io::Result<()> {
    let dir = scratch("killed-write")?;
    hold_for(HELD);
    let server = ShortLease::new("stuck-killed-write", 90)?;
    let at_server = server.root().join("v000/w");
    fs::write(&at_server, b"first")?;
    let mounted = Mounted::new(test, &dir, server.address())?;
    let file = OpenOptions::new().write(true).open(mounted.at.join("w"))?;
    // The other's open, made now: a lookup of the file waits for a change of
    // it that is at the server.
    let other = OpenOptions::new().write(true).open(mounted.at.join("w"))?;
    let _release = Release;
    // On the test's open, which stays: a close would have the server refuse
    // the held WRITE for its stateid, and nothing could come back.
    let older = Command::new("printf")
        .arg(String::from_utf8_lossy(HELD).as_ref())
        .stdout(file.try_clone()?)
        .spawn()?;
    until("the write is at the server", || Ok(hold().taken))?;
    // Long enough for the client to have sent it again and heard that the
    // server still runs it.
    thread::sleep(STUCK);
    let newer = thread::spawn(move || -> io::Result<File> {
        other.write_all_at(b"newer", 0)?;
        other.sync_data()?;
        Ok(other)
    });
    // In the kernel's queue for the file.
    thread::sleep(Duration::from_millis(500));
    killed("a write", older, || {
        let_go();
        Ok(())
    })?;
    thread::sleep(Duration::from_secs(3));
    let overtook = newer.is_finished();
    println!("STUCK killed write: a newer write ended with it still at the server: {overtook}");
    let_go();
    let _open = newer
        .join()
        .map_err(|_| io::Error::other("the writer panicked"))??;
    until("the held WRITE went on", || Ok(hold().written))?;
    thread::sleep(Duration::from_secs(2));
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

/// A program is killed while its `flock`, on an open it shares, is at the
/// server: it is gone at once, and the lock the server then gives is given back.
fn killed_lock(test: &str) -> io::Result<()> {
    let dir = scratch("killed-lock")?;
    // LOCK's offset and length of a whole file.
    hold_for(&[0_u64.to_be_bytes(), (1_u64 << 63).to_be_bytes()].concat());
    let server = ShortLease::new("stuck-killed-lock", 90)?;
    fs::write(server.root().join("v000/w"), b"first")?;
    let mounted = Mounted::new(test, &dir, server.address())?;
    let file = OpenOptions::new().write(true).open(mounted.at.join("w"))?;
    let _release = Release;
    let locker = Command::new("flock")
        .args(["-x", "1"])
        .stdout(file.try_clone()?)
        .spawn()?;
    until("the lock is at the server", || Ok(hold().taken))?;
    killed("a lock", locker, || {
        let_go();
        Ok(())
    })?;
    let_go();
    until("the held LOCK went on", || Ok(hold().written))?;
    let other = OpenOptions::new().write(true).open(mounted.at.join("w"))?;
    // It is given, and then given back.
    thread::sleep(Duration::from_secs(2));
    until("a lock nobody holds is let go", || {
        Ok(flock(&other, FlockOperation::NonBlockingLockExclusive).is_ok())
    })
}

/// A server with a control socket, whose counts can be asked.
struct Controlled {
    child: Child,
    socket: PathBuf,
    address: SocketAddr,
    /// The launcher's line to it, which it is served over.
    _line: OwnedFd,
}

impl Controlled {
    fn start(dir: &Path, root: &Path) -> io::Result<Self> {
        server::provision(root)?;
        let (socket, port) = (dir.join("server"), port::free_port()?);
        let child = Command::new(env!("CARGO_BIN_EXE_glidenfs"))
            .arg("--control")
            .arg(&socket)
            .args(["--recovery", "--attested"])
            .env("GLIDENFS_FIXTURE_AS_CLAIMED", "1")
            .env("GLIDENFS_FIXTURE_IDS", server::IDS.to_string())
            .spawn()?;
        until("the server listens", || Ok(socket.exists()))?;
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

    /// The opens the server holds.
    fn opens(&self) -> io::Result<u64> {
        let out = Command::new(env!("CARGO_BIN_EXE_glidenfs"))
            .args(["metrics", "--control"])
            .arg(&self.socket)
            .output()?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let line = text
            .lines()
            .find(|l| l.starts_with("glidenfs_used{") && l.contains("what=\"opens_and_locks\""));
        line.and_then(|line| line.rsplit(' ').next())
            .and_then(|count| count.parse().ok())
            .ok_or_else(|| io::Error::other(format!("no count of opens in {text}")))
    }
}

impl Drop for Controlled {
    fn drop(&mut self) {
        // Only the process this test started.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A program is killed while the server creates the file it opens: it is gone
/// at once, and the open the server then gives is closed.
fn killed_create(test: &str) -> io::Result<()> {
    let dir = scratch("killed-create")?;
    let volume = Volume::new(&dir)?;
    let on = volume.root.join("v000");
    let server = Controlled::start(&dir, &volume.root)?;
    let mounted = Mounted::new(test, &dir, server.address)?;
    // The client's session and root are made before the freeze.
    fs::metadata(mounted.at.join("."))?;
    check(|| "opens before any".into(), server.opens()? == 0)?;
    let mut frozen = Frozen::new(&on)?;
    let toucher = Command::new("touch").arg(mounted.at.join("made")).spawn()?;
    thread::sleep(Duration::from_secs(2));
    killed("a create", toucher, || frozen.thaw())?;
    frozen.thaw()?;
    until("the create went on", || Ok(on.join("made").exists()))?;
    thread::sleep(Duration::from_secs(2));
    until("no open is left at the server", || Ok(server.opens()? == 0))
}

#[test]
fn a_killed_write_is_gone_and_never_lands_on_a_newer_one() -> io::Result<()> {
    let test = "a_killed_write_is_gone_and_never_lands_on_a_newer_one";
    match std::env::var(ROLE).as_deref() {
        Ok("client") => client(),
        Ok("parent") => killed_write(test),
        _ => as_root(test),
    }
}

#[test]
fn a_killed_lock_leaves_no_lock() -> io::Result<()> {
    let test = "a_killed_lock_leaves_no_lock";
    match std::env::var(ROLE).as_deref() {
        Ok("client") => client(),
        Ok("parent") => killed_lock(test),
        _ => as_root(test),
    }
}

#[test]
fn a_killed_create_leaves_no_open() -> io::Result<()> {
    let test = "a_killed_create_leaves_no_open";
    match std::env::var(ROLE).as_deref() {
        Ok("client") => client(),
        Ok("parent") => killed_create(test),
        _ => as_root(test),
    }
}
