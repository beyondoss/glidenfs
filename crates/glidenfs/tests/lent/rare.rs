//! The rare paths of a mount: a worker killed at every point between logging a
//! change and answering it, a guest that boots again, an owner the server ends
//! or forgets, a mapping written while its folder is taken back.
use super::{PATIENCE, again, borrow, check, contents, joined, signal, variable};
use glidenfs_client::probe::{self, Point};
use rustix::process::Signal;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub(crate) const PHASE: &str = "GNFS_LENT_PHASE";
/// A worker that lived shorter counts as one that could not start.
const LIVED: Duration = Duration::from_millis(1500);
/// Long enough for the server to hold a logged change durably.
const DURABLE: Duration = Duration::from_secs(3);
/// Longer than the lease, a grace period and the server's sweep of both.
const LONG: Duration = Duration::from_secs(240);

/// In a worker: die where the file `kill-<mount>` says, in the request that
/// logs the next change.
pub(crate) fn watch() {
    probe::watch(|point, unique| {
        static LOGGING: AtomicU64 = AtomicU64::new(0);
        if unique == 0 {
            return;
        }
        if point == Point::Logged {
            LOGGING.store(unique, Ordering::Relaxed);
        }
        if LOGGING.load(Ordering::Relaxed) != unique {
            return;
        }
        let (Ok(dir), Ok(mount)) = (variable(super::DIR), variable("GNFS_LENT_MOUNT")) else {
            return;
        };
        let armed = Path::new(&dir).join(format!("kill-{mount}"));
        if fs::read_to_string(&armed).is_ok_and(|at| at == format!("{point:?}")) {
            if matches!(point, Point::Replying | Point::Replied) {
                thread::sleep(DURABLE);
            }
            if fs::remove_file(&armed).is_ok() {
                let _ = rustix::process::kill_process(rustix::process::getpid(), Signal::KILL);
            }
        }
    });
}

fn until(what: &str, patience: Duration, mut done: impl FnMut() -> bool) -> io::Result<()> {
    let began = Instant::now();
    while !done() {
        check(
            || format!("{what}: not in time"),
            began.elapsed() < patience,
        )?;
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

/// [`borrow`], again and again: after a take back or a restart the server
/// lends nothing for a while.
fn borrow_again(folder: &Path) -> io::Result<()> {
    let began = Instant::now();
    loop {
        match borrow(folder) {
            Ok(()) => return Ok(()),
            Err(e) => check(|| e.to_string(), began.elapsed() < LONG)?,
        }
    }
}

/// Every name below `root` with its kind, mode, links and bytes.
fn tree(root: &Path, below: &Path, into: &mut Vec<String>) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(root.join(below))?.collect::<io::Result<_>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let name = below.join(entry.file_name());
        if entry.file_name().to_string_lossy().starts_with("probe") {
            continue;
        }
        let meta = entry.metadata()?;
        let what = if meta.is_dir() {
            tree(root, &name, into)?;
            "folder".into()
        } else if meta.is_symlink() {
            format!("to {:?}", fs::read_link(entry.path())?)
        } else {
            format!("{:?}", fs::read(entry.path())?)
        };
        into.push(format!(
            "{} {:o} {} {what}",
            name.display(),
            meta.mode() & 0o7777,
            if meta.is_dir() { 0 } else { meta.nlink() },
        ));
    }
    Ok(())
}

/// The mount and the server's disk come to hold the same.
fn same_at_the_server(mount: &Path, export: &Path) -> io::Result<()> {
    let began = Instant::now();
    loop {
        let (mut here, mut there) = (Vec::new(), Vec::new());
        tree(mount, Path::new(""), &mut here)?;
        tree(export, Path::new(""), &mut there)?;
        if here == there {
            return Ok(());
        }
        check(
            || format!("the server has {there:#?}\nnot {here:#?}"),
            began.elapsed() < PATIENCE,
        )?;
        thread::sleep(Duration::from_millis(100));
    }
}

/// A change that is logged here, made ready and then checked in folder `at`.
struct Change {
    name: &'static str,
    ready: fn(&Path) -> io::Result<Option<File>>,
    make: fn(&Path, Option<File>) -> io::Result<()>,
    made: fn(&Path) -> io::Result<bool>,
}

fn nothing(_: &Path) -> io::Result<Option<File>> {
    Ok(None)
}

fn file(at: &Path) -> io::Result<Option<File>> {
    fs::write(at.join("f"), b"old")?;
    Ok(None)
}

fn opened(at: &Path, options: &OpenOptions) -> io::Result<Option<File>> {
    file(at)?;
    Ok(Some(options.open(at.join("f"))?))
}

fn open(held: Option<File>) -> io::Result<File> {
    held.ok_or_else(|| io::Error::other("nothing is open"))
}

fn gone(path: PathBuf) -> io::Result<bool> {
    Ok(!path.try_exists()?)
}

const CHANGES: [Change; 12] = [
    Change {
        name: "write",
        ready: |at| opened(at, OpenOptions::new().write(true)),
        make: |_, held| open(held)?.write_all_at(b"new", 0),
        made: |at| Ok(fs::read(at.join("f"))? == b"new"),
    },
    Change {
        name: "append",
        ready: |at| opened(at, OpenOptions::new().append(true)),
        make: |_, held| open(held)?.write_all(b"+"),
        made: |at| Ok(fs::read(at.join("f"))? == b"old+"),
    },
    Change {
        name: "create",
        ready: nothing,
        make: |at, _| File::create_new(at.join("n")).map(drop),
        made: |at| Ok(fs::read(at.join("n"))?.is_empty()),
    },
    Change {
        name: "mkdir",
        ready: nothing,
        make: |at, _| fs::create_dir(at.join("n")),
        made: |at| Ok(at.join("n").is_dir()),
    },
    Change {
        name: "symlink",
        ready: nothing,
        make: |at, _| symlink("to", at.join("n")),
        made: |at| Ok(fs::read_link(at.join("n"))? == Path::new("to")),
    },
    Change {
        name: "link",
        ready: file,
        make: |at, _| fs::hard_link(at.join("f"), at.join("n")),
        made: |at| Ok(fs::metadata(at.join("n"))?.nlink() == 2),
    },
    Change {
        name: "rename",
        ready: file,
        make: |at, _| fs::rename(at.join("f"), at.join("n")),
        made: |at| Ok(gone(at.join("f"))? && fs::read(at.join("n"))? == b"old"),
    },
    Change {
        name: "rename-over",
        ready: |at| {
            fs::write(at.join("n"), b"under")?;
            file(at)
        },
        make: |at, _| fs::rename(at.join("f"), at.join("n")),
        made: |at| Ok(gone(at.join("f"))? && fs::read(at.join("n"))? == b"old"),
    },
    Change {
        name: "unlink",
        ready: file,
        make: |at, _| fs::remove_file(at.join("f")),
        made: |at| gone(at.join("f")),
    },
    Change {
        name: "rmdir",
        ready: |at| fs::create_dir(at.join("n")).map(|()| None),
        make: |at, _| fs::remove_dir(at.join("n")),
        made: |at| gone(at.join("n")),
    },
    Change {
        name: "setattr",
        ready: file,
        make: |at, _| fs::set_permissions(at.join("f"), fs::Permissions::from_mode(0o600)),
        made: |at| Ok(fs::metadata(at.join("f"))?.mode() & 0o7777 == 0o600),
    },
    // The close of a file with no name: its DROP.
    Change {
        name: "last-close",
        ready: |at| {
            let held = opened(at, OpenOptions::new().read(true))?;
            fs::remove_file(at.join("f"))?;
            Ok(held)
        },
        make: |_, held| open(held).map(drop),
        made: |at| gone(at.join("f")),
    },
];

/// The worker is killed at every point of every change: each is told to have
/// been made, and was made once.
fn every_point(dir: &Path, folder: &Path, export: &Path) -> io::Result<()> {
    let pid = dir.join("pid-a");
    let armed = dir.join("kill-a");
    for change in &CHANGES {
        for point in Point::ALL {
            let case = format!("{}-{point:?}", change.name);
            let at = folder.join(&case);
            fs::create_dir(&at)?;
            borrow_again(folder)?;
            let held = (change.ready)(&at)?;
            File::open(&at)?.sync_all()?;
            let before = fs::read_to_string(&pid)?;
            thread::sleep(LIVED);
            fs::write(&armed, format!("{point:?}"))?;
            (change.make)(&at, held).map_err(|e| io::Error::other(format!("{case}: {e}")))?;
            until(&format!("{case}: the kill"), PATIENCE, || {
                fs::read_to_string(&pid).is_ok_and(|now| now != before) && !armed.exists()
            })?;
            check(|| format!("{case}: not as made"), (change.made)(&at)?)?;
            // What the successor did to the log reaches the server.
            File::open(&at)?.sync_all()?;
            println!("LENT killed at {case}");
        }
    }
    same_at_the_server(folder, export)
}

/// A listing held open shows a name from the moment its own stat of the folder
/// shows the new time.
fn listed_after_stat(holder: &Path, other: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    borrow_again(holder)?;
    let mut held = rustix::fs::Dir::read_from(File::open(holder)?)?;
    let mut names = move || -> io::Result<Vec<String>> {
        held.rewind();
        let mut names = Vec::new();
        while let Some(entry) = held.read() {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
        Ok(names)
    };
    let modified = |path: &Path| fs::metadata(path).and_then(|m| m.modified());
    for round in 0..40 {
        // Twice: the listing is then the kernel's.
        names()?;
        names()?;
        let was = modified(holder)?;
        thread::sleep(Duration::from_millis(20));
        let name = format!("by-the-other-{round}");
        fs::write(other.join(&name), b"")?;
        until("the new time", PATIENCE, || {
            modified(holder).is_ok_and(|now| now != was)
        })?;
        check(
            || format!("round {round}: stat saw the change, the listing does not"),
            names()?.contains(&name),
        )?;
        if round % 10 == 9 {
            borrow_again(holder)?;
        }
    }
    println!("LENT no old name after the new time");
    Ok(())
}

/// A program writes through a mapping, with a listing held open, while the
/// folder is taken back again and again: both sides finish.
#[allow(unsafe_code, reason = "a shared mapping of a file of this test")]
fn mapped_while_taken_back(holder: &Path, other: &Path) -> io::Result<()> {
    use rustix::mm::{MapFlags, MsyncFlags, ProtFlags, mmap, msync, munmap};
    const LENGTH: usize = 64 << 12;
    fs::create_dir(holder)?;
    let path = holder.join("mapped");
    let theirs = other.join("mapped");
    fs::write(&path, vec![0_u8; LENGTH])?;
    borrow_again(holder)?;
    let stop = Arc::new(AtomicBool::new(false));
    let writer = thread::spawn({
        let (stop, holder, path) = (Arc::clone(&stop), holder.to_path_buf(), path.clone());
        move || -> io::Result<u8> {
            let file = OpenOptions::new().read(true).write(true).open(path)?;
            // SAFETY: a new mapping of a file of this length, written only here.
            let base = unsafe {
                mmap(
                    std::ptr::null_mut(),
                    LENGTH,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::SHARED,
                    &file,
                    0,
                )
            }?;
            let listing = File::open(holder)?;
            let mut byte = 0_u8;
            while !stop.load(Ordering::Acquire) {
                byte = byte.wrapping_add(1);
                for page in 0..LENGTH >> 12 {
                    // SAFETY: inside the mapping.
                    unsafe { base.cast::<u8>().add(page << 12).write_volatile(byte) };
                }
                // SAFETY: the whole mapping.
                unsafe { msync(base, LENGTH, MsyncFlags::SYNC) }?;
                let mut names = rustix::fs::Dir::read_from(&listing)?;
                while let Some(entry) = names.read() {
                    entry?;
                }
            }
            // SAFETY: nothing refers to it any more.
            unsafe { munmap(base, LENGTH) }?;
            Ok(byte)
        }
    });
    let other = other.to_path_buf();
    for round in 0..10 {
        let other = other.clone();
        let elsewhere = thread::spawn(move || {
            fs::write(other.join(format!("beside{round}")), b"b")?;
            fs::read(other.join("mapped")).map(drop)
        });
        joined("the other mount", elsewhere)?;
        check(
            || "the mapping's writer ended".into(),
            !writer.is_finished(),
        )?;
        thread::sleep(Duration::from_millis(700));
    }
    stop.store(true, Ordering::Release);
    let last = joined("the mapping's writer", writer)?;
    check(
        || "the mapped bytes did not arrive".into(),
        fs::read(theirs)?.first() == Some(&last),
    )?;
    println!("LENT a mapping written while taken back");
    Ok(())
}

fn eio(result: io::Result<()>) -> bool {
    result.is_err_and(|e| e.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()))
}

/// After a loss: what was open answers EIO, everything else goes on, and a
/// new grant works.
fn after_the_loss(holder: &Path, dirty: File, idle: File) -> io::Result<()> {
    until("the loss is heard of", LONG, || dirty.sync_all().is_err())?;
    check(|| "dirty: fsync".into(), eio(dirty.sync_all()))?;
    check(
        || "dirty: write".into(),
        eio(dirty.write_all_at(b"late", 0)),
    )?;
    check(|| "dirty: fsync again".into(), eio(dirty.sync_all()))?;
    // Never read before, so the kernel has to ask.
    let mut byte = [0; 1];
    check(
        || "a file with no unsent change: read".into(),
        eio(idle.read_exact_at(&mut byte, 0)),
    )?;
    let fresh = holder.join("after-the-loss");
    fs::write(&fresh, b"plain")?;
    check(|| "a new open".into(), fs::read(&fresh)? == b"plain")?;
    let again = fs::read(holder.join("synced"))?;
    check(
        || format!("what was fsynced reads {again:?}"),
        again == b"synced",
    )?;
    drop((dirty, idle));
    borrow_again(holder)
}

fn lost_files(holder: &Path) -> io::Result<(File, File)> {
    fs::create_dir(holder)?;
    borrow_again(holder)?;
    let synced = File::create(holder.join("synced"))?;
    synced.write_all_at(b"synced", 0)?;
    synced.sync_all()?;
    let dirty = File::create(holder.join("dirty"))?;
    let idle = File::open(holder.join("synced"))?;
    File::open(holder)?.sync_all()?;
    Ok((dirty, idle))
}

/// The server cannot run a change: the owner ends.
fn lost_to_a_failure(holder: &Path, export: &Path) -> io::Result<()> {
    let (dirty, idle) = lost_files(holder)?;
    dirty.lock()?;
    let chattr = |flag: &str| {
        let status = Command::new("chattr").arg(flag).arg(export).status()?;
        check(|| format!("chattr {flag}: {status}"), status.success())
    };
    chattr("+i")?;
    // Answered here; the server cannot make it.
    let made = fs::write(holder.join("refused"), b"refused");
    let told = dirty
        .write_all_at(b"unsent", 0)
        .and_then(|()| dirty.sync_all());
    chattr("-i")?;
    check(
        || format!("nobody was told: {made:?} {told:?}"),
        made.is_err() || told.is_err(),
    )?;
    after_the_loss(holder, dirty, idle)?;
    println!("LENT lost to a change the server refused");
    Ok(())
}

/// The owner is silent past the lease and another wants its folder.
fn lost_to_silence(dir: &Path, holder: &Path, other: &Path) -> io::Result<()> {
    let (dirty, idle) = lost_files(holder)?;
    dirty.lock()?;
    let cut = dir.join("cut");
    fs::write(&cut, b"")?;
    dirty.write_all_at(b"unsent", 0)?;
    let other = other.to_path_buf();
    let rival = thread::spawn(move || fs::write(other.join("rival"), b"rival"));
    let began = Instant::now();
    while !rival.is_finished() {
        check(|| "the rival waits for ever".into(), began.elapsed() < LONG)?;
        thread::sleep(Duration::from_millis(200));
    }
    joined("the rival", rival)?;
    println!("LENT the rival waited {:?}", began.elapsed());
    fs::remove_file(cut)?;
    after_the_loss(holder, dirty, idle)?;
    check(
        || "the rival's file".into(),
        fs::read(holder.join("rival"))? == b"rival",
    )?;
    println!("LENT lost to silence past the lease");
    Ok(())
}

/// The guest goes with changes unsent: the server is left stopped.
fn before_reboot(holder: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    borrow_again(holder)?;
    for i in 0..10 {
        let file = File::create(holder.join(format!("synced{i}")))?;
        file.write_all_at(format!("synced{i}").as_bytes(), 0)?;
        file.sync_all()?;
    }
    File::open(holder)?.sync_all()?;
    signal(&variable(super::PID)?, Signal::STOP)?;
    for i in 0..10 {
        fs::write(holder.join(format!("unsent{i}")), format!("unsent{i}"))?;
    }
    Ok(())
}

/// What the next boot sees: all of it, nothing half.
fn after_reboot(holder: &Path, export: &Path) -> io::Result<()> {
    let began = Instant::now();
    loop {
        let found = contents(holder);
        if let Ok(found) = &found
            && found.len() == 20
            && found.iter().all(|(name, bytes)| name.as_bytes() == bytes)
        {
            break;
        }
        check(
            || format!("after the boot: {found:?}"),
            began.elapsed() < LONG,
        )?;
        thread::sleep(Duration::from_millis(200));
    }
    same_at_the_server(holder, export)?;
    println!("LENT all of it after a guest restart");
    Ok(())
}

pub(crate) fn program(dir: &Path, phase: &str) -> io::Result<()> {
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?).join("v000");
    let in_a = |name: &str| dir.join("a").join(name);
    let in_b = |name: &str| dir.join("b").join(name);
    match phase {
        "points" => {
            fs::create_dir(in_a("points"))?;
            every_point(dir, &in_a("points"), &export.join("points"))
        }
        "listed" => listed_after_stat(&in_a("listed"), &in_b("listed")),
        "mapped" => mapped_while_taken_back(&in_a("mapped"), &in_b("mapped")),
        "refused" => lost_to_a_failure(&in_a("refused"), &export.join("refused")),
        "silence" => lost_to_silence(dir, &dir.join("c").join("silent"), &in_b("silent")),
        "before-reboot" => before_reboot(&dir.join("g").join("reboot")),
        "after-reboot" => after_reboot(&dir.join("g").join("reboot"), &export.join("reboot")),
        "before-forgotten" => {
            fs::create_dir(in_a("forgotten"))?;
            borrow_again(&in_a("forgotten"))?;
            File::open(in_a("forgotten"))?.sync_all()
        }
        "after-forgotten" => {
            borrow_again(&in_a("forgotten"))?;
            println!("LENT lent again under a new owner");
            Ok(())
        }
        _ => Err(io::Error::other(format!("no phase {phase}"))),
    }
}

/// Run one phase as its own process: a parent that held a file of a mount
/// open would hang the worker it starts.
pub(crate) fn run(dir: &Path, phase: &str, server: u32) -> io::Result<()> {
    let status = again("program")?
        .env(super::DIR, dir)
        .env(super::PID, server.to_string())
        .env(PHASE, phase)
        .status()?;
    check(|| format!("{phase} ended: {status}"), status.success())
}
