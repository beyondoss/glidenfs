//! A client asked to stop sends what its log holds and gives its folders back
//! before it ends: nobody waits out its lease, and nothing it logged is left
//! behind however long it is away. The mount stays for the next process.
use super::{
    DIR, PATIENCE, SERVER, again, borrow, check, joined, manager::Manager, rare, through, within,
};
use glidenfs_client::fuse;
use glidenfs_kernels::ownership::LEASE;
use rustix::process::Signal;
use std::{
    fs::{self, File},
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Child,
    thread,
    time::{Duration, Instant},
};

/// Files written and not fsynced, each held [`super::SLOWED`] on the way.
const UNSENT: usize = 50;
/// What anyone may wait for a folder that was given back.
const AT_ONCE: Duration = Duration::from_secs(10);
/// Fewer entries, and bytes, than fill a log.
const SMALL: usize = 9_500;
const LARGE: usize = 190;

/// One file fsynced, and [`UNSENT`] that the server has not heard of.
pub(super) fn written(dir: &Path) -> io::Result<()> {
    let folder = dir.join("t").join("stopped");
    fs::create_dir(&folder)?;
    borrow(&folder)?;
    let synced = folder.join("synced");
    fs::write(&synced, b"synced")?;
    File::open(&synced)?.sync_all()?;
    File::open(&folder)?.sync_all()?;
    let (_held, path) = within(&folder)?;
    let cut = dir.join("cut");
    fs::write(&cut, b"")?;
    for i in 0..UNSENT {
        fs::write(path.join(format!("{i}")), format!("{i}"))?;
    }
    fs::write(dir.join("slow"), b"")?;
    fs::remove_file(&cut)
}

/// A folder held with nothing unsent.
pub(super) fn idle(dir: &Path) -> io::Result<()> {
    let folder = dir.join("t").join("stopped");
    borrow(&folder)?;
    File::open(&folder)?.sync_all()
}

/// A log all but full, of `files` files of `bytes` each, none of it sent.
fn full(dir: &Path, name: &str, files: usize, bytes: usize) -> io::Result<()> {
    let folder = dir.join("t").join(name);
    fs::create_dir(&folder)?;
    borrow(&folder)?;
    let (_held, path) = within(&folder)?;
    fs::write(dir.join("cut"), b"")?;
    let data = vec![7; bytes];
    for i in 0..files {
        fs::write(path.join(format!("{i}")), &data)?;
    }
    Ok(())
}

pub(super) fn entries(dir: &Path) -> io::Result<()> {
    full(dir, "entries", SMALL, 1)
}

pub(super) fn bytes(dir: &Path) -> io::Result<()> {
    full(dir, "bytes", LARGE, 1 << 20)
}

/// The client of mount `t`, which only this starts again.
struct Client<'a> {
    dir: &'a Path,
    server: SocketAddr,
    manager: Manager,
    child: Option<Child>,
}

impl Client<'_> {
    fn start(&mut self) -> io::Result<()> {
        let pid = self.dir.join("pid-t");
        if pid.exists() {
            fs::remove_file(&pid)?;
        }
        let mut command = again("worker")?;
        command.env(DIR, self.dir);
        command.env(SERVER, self.server.to_string());
        command.env("GNFS_LENT_MOUNT", "t");
        self.child = Some(self.manager.spawn(&command, None)?);
        let began = Instant::now();
        while !pid.exists() {
            self.manager.hear()?;
            check(|| "no client".into(), began.elapsed() < PATIENCE)?;
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }

    /// Ask it to stop, and how long it took to end.
    fn stop(&mut self) -> io::Result<Duration> {
        let mut child = self.child.take().ok_or(io::ErrorKind::NotFound)?;
        let pid = child.id().to_string();
        let began = Instant::now();
        super::signal(&pid, Signal::TERM)?;
        loop {
            self.manager.hear()?;
            if let Some(status) = child.try_wait()? {
                println!("LENT stopped: the client ended ({status})");
                return Ok(began.elapsed());
            }
            check(
                || "the client did not stop".into(),
                began.elapsed() < LEASE_LONG,
            )?;
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for Client<'_> {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

const LEASE_LONG: Duration = Duration::from_millis(LEASE.0);

/// How many of the files [`written`] made the server has.
fn arrived(export: &Path) -> usize {
    (0..UNSENT)
        .filter(|i| {
            fs::read_to_string(export.join(format!("{i}"))).is_ok_and(|had| had == i.to_string())
        })
        .count()
}

fn stopped(client: &mut Client<'_>, server: u32) -> io::Result<()> {
    let dir = client.dir;
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?).join("v000");
    let kept = export.join("stopped");
    client.start()?;
    rare::run(dir, "stopped", server)?;
    let took = client.stop()?;
    let stopped = Instant::now();
    let here = dir.join("t").join("stopped");
    // A call made while there is no client waits for the next.
    let late = here.join("late");
    let late = thread::spawn(move || fs::write(late, b"late"));
    // Somebody else wants the folder.
    let other = dir.join("b").join("stopped").join("rival");
    let rival = thread::spawn(move || fs::write(other, b"rival"));
    while !rival.is_finished() {
        check(
            || "the rival waits for ever".into(),
            stopped.elapsed() < 3 * LEASE_LONG,
        )?;
        thread::sleep(Duration::from_millis(20));
    }
    joined("the rival", rival)?;
    let waited = stopped.elapsed();
    let had = arrived(&kept);
    // Away for longer than the lease.
    thread::sleep((LEASE_LONG + AT_ONCE).saturating_sub(stopped.elapsed()));
    let answered = late.is_finished();
    client.start()?;
    let after = joined("the call that waited", late);
    // What a successor has to send, it sends at once.
    thread::sleep(Duration::from_secs(5));
    fs::remove_file(dir.join("slow"))?;
    let synced = fs::read(kept.join("synced")).is_ok_and(|had| had == b"synced");
    println!(
        "LENT stopped: the stop took {took:?}, the rival waited {waited:?}; at the server \
         {had} of {UNSENT} files then, {} after the next client; the fsynced one: {synced}; \
         the call made meanwhile: answered early {answered}, then {after:?}",
        arrived(&kept)
    );
    check(|| "what was fsynced is lost".into(), synced)?;
    check(
        || format!("{had} of {UNSENT} files at the server"),
        had == UNSENT,
    )?;
    check(|| format!("the rival waited {waited:?}"), waited < AT_ONCE)?;
    check(|| "a call was answered with no client".into(), !answered)?;
    after?;
    let seen = fs::read(here.join("rival"))?;
    check(|| format!("the rival's file: {seen:?}"), seen == b"rival")
}

/// What a stop costs, by what there is to send.
fn timed(client: &mut Client<'_>, server: u32) -> io::Result<()> {
    let dir = client.dir;
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?).join("v000");
    let mut idle = Vec::new();
    for _ in 0..5 {
        rare::run(dir, "stopped-idle", server)?;
        idle.push(client.stop()?);
        client.start()?;
    }
    println!("LENT stopped: with nothing to send {idle:?}");
    for (phase, name, files) in [
        ("stopped-entries", "entries", SMALL),
        ("stopped-bytes", "bytes", LARGE),
    ] {
        rare::run(dir, phase, server)?;
        fs::remove_file(dir.join("cut"))?;
        let took = client.stop()?;
        let listed = fs::read_dir(export.join(name))?.count();
        println!("LENT stopped: with a log full of {name} {took:?}, {listed} of {files} there");
        check(|| format!("{listed} of {files} {name}"), listed >= files)?;
        client.start()?;
    }
    Ok(())
}

pub(super) fn run(dir: &Path, server: u32, address: SocketAddr) -> io::Result<()> {
    let target = dir.join("t");
    fs::create_dir_all(&target)?;
    let mut client = Client {
        dir,
        server: through(address, dir.join("cut"))?,
        manager: Manager::new(dir)?,
        child: None,
    };
    let done = stopped(&mut client, server).and_then(|()| timed(&mut client, server));
    // Also after a failure: a mount with nobody behind it hangs whoever looks.
    let detached = fuse::detach(&target);
    let ended = client.child.take().map(|mut child| {
        let began = Instant::now();
        while child.try_wait().is_ok_and(|s| s.is_none()) && began.elapsed() < PATIENCE {
            let _ = client.manager.hear();
            thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        child.wait()
    });
    done?;
    detached?;
    if let Some(status) = ended {
        let status = status?;
        check(
            || format!("the unmounted client: {status}"),
            status.success(),
        )?;
    }
    fs::remove_file(dir.join("pid-t"))
}
