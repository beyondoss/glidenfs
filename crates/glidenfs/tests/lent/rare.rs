//! The rare paths of a mount: a worker killed at every point between logging a
//! change and answering it, a guest that boots again, an owner the server ends
//! or forgets, a mapping written while its folder is taken back.
use super::{
    PATIENCE, again, borrow, check, contents, counts, joined, signal_server, tell, variable, within,
};
use glidenfs_client::probe::{self, Point};
use rustix::{
    fs::{CWD, FileType, Mode, mknodat},
    io::Errno,
    process::Signal,
};
use std::{
    fs::{self, File, FileTimes, OpenOptions},
    io::{self, Write},
    os::fd::AsRawFd,
    os::unix::{
        fs::{FileExt, MetadataExt, PermissionsExt, symlink},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
        let (Ok(dir), Ok(mount)) = (variable(super::DIR), variable("GNFS_LENT_MOUNT")) else {
            return;
        };
        counts::note(Path::new(&dir), &mount, point);
        // The requests whose entries are logged and not yet answered, 0 for
        // an entry that answers none (a DROP): then it is the next reply's. A
        // request may be answered on another thread than logged it.
        static LOGGED: Mutex<Vec<u64>> = Mutex::new(Vec::new());
        {
            let mut logged = LOGGED.lock().unwrap_or_else(PoisonError::into_inner);
            if point == Point::Logged {
                logged.push(unique);
            }
            let of = |entry: &u64| *entry == unique || *entry == 0;
            if !logged.iter().any(of) {
                return;
            }
            if point == Point::Replied {
                logged.retain(|entry| !of(entry));
            }
        }
        let armed = Path::new(&dir).join(format!("kill-{mount}"));
        if armed.exists() {
            eprintln!("PROBE {point:?} {unique}");
        }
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

pub(super) fn until(
    what: &str,
    patience: Duration,
    mut done: impl FnMut() -> bool,
) -> io::Result<()> {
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
pub(super) fn same_at_the_server(mount: &Path, export: &Path) -> io::Result<()> {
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
            borrow(folder)?;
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

/// A folder taken back in the middle of a listing: the rest of it comes from
/// the server, and every name is told once.
fn taken_back_while_listing(holder: &Path, other: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    borrow(holder)?;
    // Many pages of the kernel's listing.
    let mut made: Vec<String> = (0..600).map(|i| format!("listed-{i:0>40}")).collect();
    for name in &made {
        fs::write(holder.join(name), b"")?;
    }
    let mut held = rustix::fs::Dir::read_from(File::open(holder)?)?;
    let mut seen = Vec::new();
    for entry in held.by_ref().take(20) {
        seen.push(entry?.file_name().to_string_lossy().into_owned());
    }
    fs::write(other.join("beside"), b"")?;
    fs::remove_file(other.join("beside"))?;
    for entry in held.by_ref() {
        seen.push(entry?.file_name().to_string_lossy().into_owned());
    }
    seen.retain(|name| name.starts_with("listed-"));
    let told = seen.len();
    seen.sort();
    seen.dedup();
    made.sort();
    check(
        || format!("{told} names told, {} of them different", seen.len()),
        told == made.len() && seen == made,
    )?;
    println!("LENT every name once though taken back while listing");
    Ok(())
}

/// A listing held open shows a name from the moment its own stat of the folder
/// shows the new time.
fn listed_after_stat(holder: &Path, other: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    borrow(holder)?;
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
            borrow(holder)?;
        }
    }
    println!("LENT no old name after the new time");
    Ok(())
}

/// The program with the mapping: every page written with the same byte and
/// synced, a listing held open, until the file `stop` is there. It prints the
/// last byte. Python, as these tests may hold no `unsafe`.
const MAPPER: &str = r"
import mmap, os, sys
path, folder, stop = sys.argv[1:]
held = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
with open(path, 'r+b') as file:
    with mmap.mmap(file.fileno(), 0) as pages:
        byte = 0
        while not os.path.exists(stop):
            byte = byte % 255 + 1
            for at in range(0, len(pages), 4096):
                pages[at] = byte
            pages.flush()
            os.lseek(held, 0, os.SEEK_SET)
            os.listdir(held)
print(byte)
";

/// A program writes through a mapping, with a listing held open, while the
/// folder is taken back again and again: both sides finish.
fn mapped_while_taken_back(dir: &Path, holder: &Path, other: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    let path = holder.join("mapped");
    fs::write(&path, vec![0_u8; 64 << 12])?;
    borrow(holder)?;
    let stop = dir.join("stop-mapping");
    let mut writer = Command::new("python3")
        .args(["-c", MAPPER])
        .args([&path, holder, &stop])
        .stdout(Stdio::piped())
        .spawn()?;
    for round in 0..10 {
        let other = other.to_path_buf();
        let elsewhere = thread::spawn(move || {
            fs::write(other.join(format!("beside{round}")), b"b")?;
            fs::read(other.join("mapped")).map(drop)
        });
        joined("the other mount", elsewhere)?;
        let ended = writer.try_wait()?;
        check(
            || format!("the mapping's writer: {ended:?}"),
            ended.is_none(),
        )?;
        thread::sleep(Duration::from_millis(700));
    }
    fs::write(&stop, b"")?;
    until("the mapping's writer", PATIENCE, || {
        !matches!(writer.try_wait(), Ok(None))
    })?;
    let done = writer.wait_with_output()?;
    check(
        || format!("the mapping's writer: {}", done.status),
        done.status.success(),
    )?;
    let last: u8 = String::from_utf8_lossy(&done.stdout)
        .trim()
        .parse()
        .map_err(io::Error::other)?;
    check(
        || "the mapped bytes did not arrive".into(),
        fs::read(other.join("mapped"))?.first() == Some(&last),
    )?;
    println!("LENT a mapping written while taken back");
    Ok(())
}

/// How many files stand beside the one `unplaced` holds open.
const SIBLINGS: usize = 8;

/// What `unplaced` works on, made behind the server's back so that it knows no
/// folder for any of them. Before there is a mount: one that was lent the
/// folder above would say, rightly, that it is not there.
pub(super) fn unplaced_made(export: &Path) -> io::Result<()> {
    let folder = export.join("unplaced");
    fs::create_dir(&folder)?;
    fs::write(folder.join("held"), b"")?;
    for i in 0..SIBLINGS {
        fs::write(folder.join(format!("sibling{i}")), b"")?;
    }
    Ok(())
}

/// A change the server cannot place, the folder's listing incomplete: a file
/// the server was never asked for by name, opened here, written under a grant
/// after one that ended and took a forgotten name of the folder with it. It
/// reaches the server; the log is not given up.
fn unplaced(holder: &Path, other: &Path, export: &Path) -> io::Result<()> {
    let others: Vec<String> = (0..SIBLINGS).map(|i| format!("sibling{i}")).collect();
    borrow(holder)?;
    let held = OpenOptions::new()
        .write(true)
        .open(holder.join("held"))
        .map_err(super::at(&holder.join("held")))?;
    for name in &others {
        fs::metadata(holder.join(name)).map_err(super::at(&holder.join(name)))?;
    }
    fs::write("/proc/sys/vm/drop_caches", "3")?;
    thread::sleep(Duration::from_secs(1));
    // Names alone: the server is asked for none of them.
    let listed = fs::read_dir(other).map_err(super::at(other))?.count();
    check(|| format!("{listed} listed"), listed == others.len() + 1)?;
    // Until a write is answered with the server stopped: it is then in the
    // log. A write alone asks for the folder and lists nothing.
    let began = Instant::now();
    let mut written = 0u8;
    loop {
        check(|| "never lent again".into(), began.elapsed() < LONG)?;
        let file = held.try_clone()?;
        let at = u64::from(written);
        written = written.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
        if super::without_server(move || file.write_all_at(b"x", at))?.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    held.sync_all()?;
    let there = fs::read(export.join("held"))?;
    check(
        || format!("{written} written, {} at the server", there.len()),
        there == vec![b'x'; usize::from(written)],
    )?;
    println!("LENT a change the server could not place reached it");
    nowhere(holder, export)
}

/// A file taken from the server behind the log's back: its change is lost, to
/// its program alone, and what was logged after it reaches the server.
fn nowhere(holder: &Path, export: &Path) -> io::Result<()> {
    borrow(holder)?;
    let write = |name: &str| OpenOptions::new().write(true).open(holder.join(name));
    let (gone, stays) = (write("sibling1")?, write("sibling2")?);
    let (first, then) = (gone.try_clone()?, stays.try_clone()?);
    let taken = export.join("sibling1");
    let logged = super::without_server(move || {
        first.write_all_at(b"lost", 0)?;
        then.write_all_at(b"kept", 0)?;
        fs::remove_file(taken)
    })?;
    check(
        || "not written with the server stopped".into(),
        logged.is_some(),
    )?;
    check(|| "the lost file: fsync".into(), eio(gone.sync_all()))?;
    check(
        || "the lost file: write".into(),
        eio(gone.write_all_at(b"late", 0)),
    )?;
    stays.sync_all()?;
    check(
        || "what was logged after the lost change".into(),
        fs::read(export.join("sibling2"))? == b"kept",
    )?;
    fs::write(holder.join("after"), b"after")?;
    File::open(holder.join("after"))?.sync_all()?;
    check(
        || "a change after the loss".into(),
        fs::read(export.join("after"))? == b"after",
    )?;
    println!("LENT one file the server no longer had was lost alone");
    Ok(())
}

/// Whether closing `file` fails with EIO: closed by another program, as a
/// drop here tells nothing.
fn close_fails(file: File) -> io::Result<bool> {
    let close = "import errno, os\ntry: os.close(0)\nexcept OSError as e: raise SystemExit(e.errno != errno.EIO)\nraise SystemExit(1)";
    let status = Command::new("python3")
        .args(["-c", close])
        .stdin(file)
        .status()?;
    Ok(status.success())
}

/// Whether a program that opens `path` to write, and only closes it, is told
/// EIO. The one descriptor is its own: a child closes what it inherits, and
/// each such close is one the mount hears.
fn writer_close_fails(path: &Path) -> io::Result<bool> {
    let close = "import errno, os, sys\nfd = os.open(sys.argv[1], os.O_WRONLY)\ntry: os.close(fd)\nexcept OSError as e: raise SystemExit(0 if e.errno == errno.EIO else 1)\nraise SystemExit(2)";
    let status = Command::new("python3")
        .args(["-c", close])
        .arg(path)
        .status()?;
    match status.code() {
        Some(0) => Ok(true),
        Some(2) => Ok(false),
        _ => Err(io::Error::other(format!("closing {path:?}: {status}"))),
    }
}

fn eio(result: io::Result<()>) -> bool {
    result.is_err_and(|e| e.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()))
}

/// Files open across a loss.
struct Open {
    /// With a change the server does not have.
    dirty: File,
    /// Read and written, in the lent folder, with everything synced.
    idle: File,
    writer: File,
    /// Outside the lent folder.
    beside: File,
}

/// After a loss: the file a change of was lost answers EIO, every other open
/// goes on, and a new grant works. `theirs` is `holder` as another sees it.
fn after_the_loss(holder: &Path, theirs: &Path, open: Open) -> io::Result<()> {
    let Open {
        dirty,
        idle,
        writer,
        beside,
    } = open;
    until("the loss is heard of", LONG, || dirty.sync_all().is_err())?;
    check(|| "dirty: fsync".into(), eio(dirty.sync_all()))?;
    check(
        || "dirty: write".into(),
        eio(dirty.write_all_at(b"late", 0)),
    )?;
    check(|| "dirty: fsync again".into(), eio(dirty.sync_all()))?;
    // Never read before, so the kernel has to ask.
    let mut read = [0; 6];
    let on = |what: &str, e: io::Error| io::Error::other(format!("{what} after the loss: {e}"));
    idle.read_exact_at(&mut read, 0)
        .map_err(|e| on("an unrelated read", e))?;
    check(
        || format!("an unrelated file reads {read:?}"),
        &read == b"synced",
    )?;
    idle.sync_all().map_err(|e| on("an unrelated fsync", e))?;
    for (file, name) in [
        (writer, theirs.join("writer")),
        (beside, theirs.with_extension("beside")),
    ] {
        file.write_all_at(b"after!", 0)
            .and_then(|()| file.sync_all())
            .map_err(|e| on(&format!("a write of {name:?}"), e))?;
        check(
            || format!("{name:?} has something else"),
            fs::read(&name)? == b"after!",
        )?;
        check(|| format!("{name:?}: close"), !close_fails(file)?)?;
    }
    let fresh = holder.join("after-the-loss");
    fs::write(&fresh, b"plain")?;
    check(|| "a new open".into(), fs::read(&fresh)? == b"plain")?;
    let again = fs::read(holder.join("synced"))?;
    check(
        || format!("what was fsynced reads {again:?}"),
        again == b"synced",
    )?;
    drop((dirty, idle));
    borrow(holder)
}

fn lost_files(holder: &Path) -> io::Result<Open> {
    let beside = File::create(holder.with_extension("beside"))?;
    beside.write_all_at(b"before", 0)?;
    beside.sync_all()?;
    fs::create_dir(holder)?;
    borrow(holder)?;
    for name in ["synced", "writer"] {
        let file = File::create(holder.join(name))?;
        file.write_all_at(b"synced", 0)?;
        file.sync_all()?;
    }
    let dirty = File::create(holder.join("dirty"))?;
    let idle = File::open(holder.join("synced"))?;
    let writer = OpenOptions::new().write(true).open(holder.join("writer"))?;
    File::open(holder)?.sync_all()?;
    Ok(Open {
        dirty,
        idle,
        writer,
        beside,
    })
}

/// Audit parity P3. Outside a lent folder a READ moves the atime at the
/// server, by its volume's `relatime`, and the `stat` after it shows that, as
/// on the Linux NFS client (`nfs4_read_done` calls `nfs_invalidate_atime`).
fn server_read_moves_atime(mount: &Path, export: &Path) -> io::Result<()> {
    // Written at the server, so that the mount holds no page of them.
    fs::create_dir(export)?;
    let (old, ahead) = times_about_now()?;
    for (name, accessed) in [("old", old), ("ahead", ahead)] {
        fs::write(export.join(name), b"mail")?;
        let file = File::options().write(true).open(export.join(name))?;
        file.set_times(FileTimes::new().set_accessed(accessed))?;
    }
    let accessed =
        |name: &str| -> io::Result<SystemTime> { fs::metadata(mount.join(name))?.accessed() };
    let was = [accessed("old")?, accessed("ahead")?];
    check(|| format!("before the reads: {was:?}"), was == [old, ahead])?;
    for name in ["old", "ahead"] {
        fs::read(mount.join(name))?;
    }
    until("the atime of a server read", Duration::from_secs(2), || {
        accessed("old").is_ok_and(|now| now > old)
    })?;
    let stayed = accessed("ahead")?;
    check(|| format!("relatime moved {stayed:?}"), stayed == ahead)
}

/// An atime before any change made now, which `relatime` moves, and one after
/// every such change, which it leaves.
fn times_about_now() -> io::Result<(SystemTime, SystemTime)> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    Ok((
        UNIX_EPOCH + Duration::from_secs(1000),
        UNIX_EPOCH + Duration::from_secs(now + 3600),
    ))
}

/// A file read in a lent folder shows its atime moved, and keeps it when the
/// folder is given back.
fn read_moves_atime(holder: &Path, other: &Path, export: &Path) -> io::Result<()> {
    let (old, ahead) = times_about_now()?;
    fs::create_dir(other)?;
    for (name, accessed) in [("old", old), ("ahead", ahead)] {
        fs::write(other.join(name), b"mail")?;
        let file = File::options().write(true).open(other.join(name))?;
        file.set_times(FileTimes::new().set_accessed(accessed))?;
        file.sync_all()?;
    }
    borrow(holder)?;
    let accessed =
        |name: &str| -> io::Result<SystemTime> { fs::metadata(holder.join(name))?.accessed() };
    let was = [accessed("old")?, accessed("ahead")?];
    check(|| format!("before the reads: {was:?}"), was == [old, ahead])?;
    for name in ["old", "ahead"] {
        fs::read(holder.join(name))?;
    }
    until("the atime of a file read", Duration::from_secs(2), || {
        accessed("old").is_ok_and(|now| now > old)
    })?;
    let shown = accessed("old")?;
    let changed = fs::metadata(holder.join("old"))?.modified()?;
    check(
        || format!("read, yet before the change: {shown:?}"),
        shown >= changed,
    )?;
    let stayed = accessed("ahead")?;
    check(|| format!("relatime moved {stayed:?}"), stayed == ahead)?;
    // Another's change takes the folder back. The atime does not go back.
    fs::write(other.join("poke"), b"x")?;
    for (by, folder) in [("the server", export), ("the other", other)] {
        let kept = fs::metadata(folder.join("old"))?.accessed()?;
        check(
            || format!("{by} has {kept:?}, shown {shown:?}"),
            kept >= shown,
        )?;
    }
    thread::sleep(Duration::from_millis(500));
    let after = accessed("old")?;
    check(
        || format!("after the give-back {after:?}, was {shown:?}"),
        after >= shown,
    )
}

/// A sparse file in a lent folder shows the blocks written and no others, and
/// the same once the server's figure is shown (audit row: parity B1).
fn sparse_keeps_its_blocks(holder: &Path, other: &Path, export: &Path) -> io::Result<()> {
    const BLOCK: usize = 4096;
    const WRITTEN: u64 = 3 * 4096;
    fs::create_dir(other)?;
    borrow(holder)?;
    let file = File::create(holder.join("sparse"))?;
    // Past the end, then into the hole that left; then a longer length.
    file.write_all_at(&[1; BLOCK], 1 << 20)?;
    file.write_all_at(&[2; 2 * BLOCK], 0)?;
    file.set_len(8 << 20)?;
    file.sync_all()?;
    let taken = |folder: &Path| -> io::Result<u64> {
        Ok(fs::metadata(folder.join("sparse"))?.blocks() * 512)
    };
    let lent = taken(holder)?;
    check(
        || format!("lent, {lent} bytes of blocks for {WRITTEN} written"),
        lent == WRITTEN,
    )?;
    // Another's change takes the folder back.
    fs::write(other.join("poke"), b"x")?;
    thread::sleep(Duration::from_millis(500));
    for (by, folder) in [("the server", export), ("the holder", holder)] {
        let shown = taken(folder)?;
        check(
            || format!("given back, {by} has {shown}, was {lent}"),
            shown == lent,
        )?;
    }
    Ok(())
}

/// A regular file, a FIFO and a socket: what chown(2) can find with set-id
/// bits.
const SET_ID_FILES: [&str; 3] = ["regular", "fifo", "socket"];

/// A change of owner or group, by root or by the owner, takes the set-id bits
/// from anything but a folder. Run on a local file system too, which holds
/// the expectation to Linux's own.
fn chown_takes_set_id(folder: &Path) -> io::Result<()> {
    fs::create_dir_all(folder)?;
    fs::set_permissions(folder, fs::Permissions::from_mode(0o755))?;
    for (name, kind) in
        SET_ID_FILES
            .into_iter()
            .zip([FileType::RegularFile, FileType::Fifo, FileType::Socket])
    {
        let path = folder.join(name);
        mknodat(CWD, &path, kind, Mode::from_raw_mode(0o644), 0)?;
        std::os::unix::fs::chown(&path, Some(1000), Some(1000))?;
        for by_owner in [true, false] {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o6555))?;
            if by_owner {
                let status = Command::new("setpriv")
                    .args(["--reuid=1000", "--regid=1000", "--groups=1001"])
                    .args(["chown", "1000:1001", name])
                    .current_dir(folder)
                    .status()?;
                check(
                    || format!("{name}: the owner's chown: {status}"),
                    status.success(),
                )?;
            } else {
                std::os::unix::fs::chown(&path, Some(1000), Some(1000))?;
            }
            let mode = fs::symlink_metadata(&path)?.mode() & 0o7777;
            check(
                || {
                    format!(
                        "{}: {mode:o} after chown, by_owner {by_owner}",
                        path.display()
                    )
                },
                mode == 0o555,
            )?;
        }
    }
    Ok(())
}

/// The same answered by the holder of a lent folder, and held by the server
/// once given back.
fn chown_of_a_lent_folder(holder: &Path, other: &Path, export: &Path) -> io::Result<()> {
    fs::create_dir(other)?;
    borrow(holder)?;
    chown_takes_set_id(holder)?;
    // Another's change takes the folder back.
    fs::write(other.join("poke"), b"x")?;
    thread::sleep(Duration::from_millis(500));
    for name in SET_ID_FILES {
        let mode = fs::symlink_metadata(export.join(name))?.mode() & 0o7777;
        check(
            || format!("{name}: the server holds {mode:o}"),
            mode == 0o555,
        )?;
    }
    Ok(())
}

/// What the server would refuse fails its own call in a lent folder, as it
/// does on plain NFS: nothing of it is logged, and what follows reaches the
/// server.
fn only_what_runs(holder: &Path, export: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    borrow(holder)?;
    let file = holder.join("file");
    fs::write(&file, b"first")?;
    let outside = Some(super::IDS);
    // The server's own names start so.
    let private = holder.join(".glidenfs-new-by-a-program");
    let calls = [
        ("chown", std::os::unix::fs::chown(&file, outside, None)),
        ("chgrp", std::os::unix::fs::chown(&file, None, outside)),
        ("create", File::create_new(&private).map(drop)),
        ("mkdir", fs::create_dir(&private)),
        ("link", fs::hard_link(&file, &private)),
        ("rename", fs::rename(&file, &private)),
    ];
    for (name, ended) in calls {
        let error = ended.err().and_then(|e| e.raw_os_error());
        check(
            || format!("{name} ended {error:?}"),
            error == Some(Errno::INVAL.raw_os_error()),
        )?;
    }
    // A caller the volume has no id for is refused as on plain NFS; one it
    // has an id for is not.
    fs::set_permissions(holder, fs::Permissions::from_mode(0o777))?;
    for (uid, name, refused) in [
        (super::IDS - 1, "by-one-inside", false),
        (super::IDS + 5, "by-one-outside", true),
    ] {
        let touched = Command::new("touch")
            .arg(holder.join(name))
            .env("LC_ALL", "C")
            .uid(uid)
            .gid(0)
            .output()?;
        let said = String::from_utf8_lossy(&touched.stderr).into_owned();
        check(
            || format!("touch as {uid}: {} {said}", touched.status),
            touched.status.success() != refused && said.contains("Permission denied") == refused,
        )?;
    }
    std::os::unix::fs::chown(&file, Some(super::IDS - 1), None)?;
    fs::write(holder.join("later"), b"later")?;
    File::open(holder)?.sync_all()?;
    File::open(&file)?.sync_all()?;
    File::open(holder.join("later"))?.sync_all()?;
    check(
        || "what followed did not reach the server".into(),
        fs::read(export.join("file"))? == b"first"
            && fs::read(export.join("later"))? == b"later"
            && fs::metadata(export.join("file"))?.uid() == super::IDS - 1,
    )
}

/// The longest a rename that must have a folder given back may take.
const GIVEN_BACK: Duration = Duration::from_secs(15);

/// A folder is lent while a rename of a folder above it, by the same program,
/// is on its way: the server asks the folder back and says wait, and the call
/// that waits must not hold the folder it waits for.
fn renamed_above(dir: &Path, other: &Path, export: &Path) -> io::Result<()> {
    let holder = dir.join("v").join("above");
    // Opened under what the other was lent, which it then gives back: the server
    // is to know the folder the file is in, or it lends nothing at all.
    // Another holds a file open beside: no folder above `t` is lent here.
    let pinned = File::open(other.join("s-above").join("pin"))?;
    let unlent = dir.join("unlent");
    fs::write(&unlent, b"")?;
    // Served plainly, and `t` is asked for: the request is kept back.
    fs::write(holder.join("s-above").join("t").join("file"), b"held")?;
    let granted = || -> io::Result<usize> {
        let said = fs::read_to_string(dir.join("said-v"))?;
        Ok(said.matches("lent: grant").count())
    };
    let before = granted()?;
    tell(dir, "stall", b"s-above\nmoved-above")?;
    let (from, to) = (holder.join("s-above"), holder.join("moved-above"));
    let renaming = thread::spawn(move || fs::rename(from, to));
    until("the rename on its way", PATIENCE, || {
        dir.join("stalled").exists()
    })?;
    // The server lends the folder first, then hears of the rename.
    fs::remove_file(&unlent)?;
    until("the folder lent", PATIENCE, || {
        granted().is_ok_and(|now| now > before)
    })?;
    let began = Instant::now();
    fs::remove_file(dir.join("stalled"))?;
    joined("the rename", renaming)?;
    check(
        || format!("the rename took {:?}", began.elapsed()),
        began.elapsed() < GIVEN_BACK,
    )?;
    drop(pinned);
    File::open(&holder)?.sync_all()?;
    check(
        || "the server has not the file where it was moved".into(),
        fs::read(export.join("moved-above").join("t").join("file"))? == b"held",
    )?;
    println!("LENT renamed above a folder lent to itself");
    Ok(())
}

/// A LINK has run and its answer is on the way when another is lent the
/// folder: the LOOKUP after it is told to wait. The LINK is not made again.
fn linked_once(dir: &Path, other: &Path, export: &Path) -> io::Result<()> {
    let holder = dir.join("v").join("linking");
    fs::create_dir(export)?;
    fs::write(export.join("source"), b"source")?;
    let (unlent, held) = (dir.join("unlent"), dir.join("held"));
    fs::write(&unlent, b"")?;
    // OP_LINK and the name it makes: no LOOKUP of the name says this.
    tell(dir, "hold", b"\0\0\0\x0b\0\0\0\x06linked")?;
    let (from, to) = (holder.join("source"), holder.join("linked"));
    let linking = thread::spawn(move || fs::hard_link(from, to));
    until("the LINK on its way", PATIENCE, || held.exists())?;
    until("the LINK made", PATIENCE, || export.join("linked").exists())?;
    borrow(other)?;
    fs::remove_file(&held)?;
    joined("the link", linking)?;
    fs::remove_file(&unlent)?;
    check(
        || "linked, and not there".into(),
        fs::metadata(export.join("linked"))?.nlink() == 2,
    )?;
    println!("LENT linked once though told to wait after it");
    Ok(())
}

/// Two holders, each with its own folder lent, rename into each other's.
fn renamed_across(one: &Path, other: &Path, export: &Path) -> io::Result<()> {
    for round in 0..3 {
        let (x, y) = (format!("x{round}"), format!("y{round}"));
        borrow(&one.join("one"))?;
        borrow(&other.join("two"))?;
        fs::write(one.join("one").join(&x), b"x")?;
        fs::write(other.join("two").join(&y), b"y")?;
        let began = Instant::now();
        let (from, to) = (one.join("one").join(&x), one.join("two").join(&x));
        let a = thread::spawn(move || fs::rename(from, to));
        let (from, to) = (other.join("two").join(&y), other.join("one").join(&y));
        let b = thread::spawn(move || fs::rename(from, to));
        joined("one rename", a)?;
        joined("the other rename", b)?;
        check(
            || format!("the renames took {:?}", began.elapsed()),
            began.elapsed() < GIVEN_BACK,
        )?;
        check(
            || "a rename across is not at the server".into(),
            fs::read(export.join("two").join(&x))? == b"x"
                && fs::read(export.join("one").join(&y))? == b"y",
        )?;
    }
    println!("LENT renamed into each other's folder");
    Ok(())
}

/// Have the server refuse a change of `holder`'s, which `dirty` is open in.
fn refuse(holder: &Path, export: &Path, dirty: &File) -> io::Result<()> {
    dirty.lock()?;
    chattr("+i", export)?;
    // Answered here; the server cannot make it.
    let made = fs::write(holder.join("refused"), b"refused");
    let told = dirty
        .write_all_at(b"unsent", 0)
        .and_then(|()| dirty.sync_all());
    chattr("-i", export)?;
    check(
        || format!("nobody was told: {made:?} {told:?}"),
        made.is_err() || told.is_err(),
    )
}

/// The server cannot run a change: the owner ends.
fn lost_to_a_failure(holder: &Path, export: &Path) -> io::Result<()> {
    let open = lost_files(holder)?;
    refuse(holder, export, &open.dirty)?;
    after_the_loss(holder, export, open)?;
    println!("LENT lost to a change the server refused");
    Ok(())
}

/// A loss gives the log a new owner id, then the worker dies: the next one
/// still goes to the server under the mount's name, so that a server that
/// restarts gives it its open files back.
fn kept_its_name(dir: &Path, holder: &Path, other: &Path, export: &Path) -> io::Result<()> {
    let identity = dir.join("ring-a").join("owner");
    let before = fs::read(&identity)?;
    lost_to_a_failure(holder, export)?;
    until("a new owner id", PATIENCE, || {
        fs::read(&identity).is_ok_and(|now| now != before)
    })?;
    let pid = dir.join("pid-a");
    let worker = fs::read_to_string(&pid)?;
    thread::sleep(LIVED);
    super::signal(&worker, Signal::KILL)?;
    until("the next worker", PATIENCE, || {
        fs::read_to_string(&pid).is_ok_and(|now| now != worker)
    })?;
    // The folder is another's for a while: what is opened now is the server's.
    fs::write(other.join("beside"), b"beside")?;
    let open = File::create(holder.join("held-open"))?;
    open.write_all_at(b"before", 0)?;
    open.sync_all()?;
    fs::write(dir.join("opened-named"), b"")?;
    until("the server restarted", LONG, || {
        dir.join("restarted-named").exists()
    })?;
    open.write_all_at(b"after!", 0)
        .and_then(|()| open.sync_all())
        .map_err(|e| io::Error::other(format!("the open file after the restart: {e}")))?;
    check(
        || "the server has something else".into(),
        fs::read(export.join("held-open"))? == b"after!",
    )?;
    println!("LENT an open file kept over a loss, a new worker and a restart");
    Ok(())
}

/// A loss is cleared and the worker dies before the server has heard of it
/// under the id set aside: the next one still says that id, and only then
/// forgets it.
fn owed_past_a_death(dir: &Path, holder: &Path, export: &Path) -> io::Result<()> {
    let Open { dirty, idle, .. } = lost_files(holder)?;
    refuse(holder, export, &dirty)?;
    until("the loss is heard of", LONG, || dirty.sync_all().is_err())?;
    // The id, and after it the one set aside.
    let identity = dir.join("ring-o").join("owner");
    let set_aside = || fs::read(&identity).is_ok_and(|all| all.iter().skip(16).any(|b| *b != 0));
    check(|| "an id set aside already".into(), !set_aside())?;
    // Nothing the holder says of its grants arrives from here.
    fs::write(dir.join("mute"), b"")?;
    drop((dirty, idle));
    until("the lost log set aside", PATIENCE, set_aside)?;
    let pid = dir.join("pid-o");
    let worker = fs::read_to_string(&pid)?;
    thread::sleep(LIVED);
    super::signal(&worker, Signal::KILL)?;
    until("the next worker", PATIENCE, || {
        fs::read_to_string(&pid).is_ok_and(|now| now != worker)
    })?;
    fs::remove_file(dir.join("mute"))?;
    until("the server told of the id set aside", PATIENCE, || {
        !set_aside()
    })?;
    println!("LENT the next worker gave back what the dead one owed");
    Ok(())
}

/// Programs at work in a lent folder while the server ends the owner.
const WRITERS: usize = 6;
/// Files each keeps open, so some are open at any loss.
const HELD: usize = 24;

/// What one of them is doing, since when, and whether it saw the loss.
struct Seen {
    doing: &'static str,
    since: Instant,
    lost: bool,
}

/// One program: every kind of change and look, errors and all, until told to
/// stop. A call that never returns shows as `doing` standing still.
fn busy(folder: &Path, id: usize, seen: &Mutex<Seen>, stop: &AtomicBool) {
    let mut held: Vec<File> = Vec::new();
    for turn in 0usize.. {
        if stop.load(Ordering::Acquire) {
            return;
        }
        let call = |doing: &'static str, run: &mut dyn FnMut() -> io::Result<()>| {
            {
                let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
                (seen.doing, seen.since) = (doing, Instant::now());
            }
            // A loss fails calls and may take names away: only an EIO tells.
            if eio(run()) {
                seen.lock().unwrap_or_else(PoisonError::into_inner).lost = true;
            }
        };
        let name = folder.join(format!("{id}-{turn}"));
        let moved = folder.join(format!("{id}-{turn}-moved"));
        call("create", &mut || {
            let file = File::create(&name)?;
            file.write_all_at(b"made", 0)?;
            if held.len() == HELD {
                held.remove(turn % HELD);
            }
            held.push(file);
            Ok(())
        });
        let old = turn % held.len().max(1);
        call("write", &mut || {
            held.get(old)
                .map_or(Ok(()), |f| f.write_all_at(b"again", 4))
        });
        call("stat", &mut || fs::symlink_metadata(&name).map(drop));
        call("read", &mut || fs::read(&name).map(drop));
        call("rename", &mut || fs::rename(&name, &moved));
        call("list", &mut || {
            fs::read_dir(folder)?.try_for_each(|e| e.map(drop))
        });
        call("unlink", &mut || fs::remove_file(&moved));
        if turn % 16 == id {
            call("fsync", &mut || {
                held.get(old).map_or(Ok(()), File::sync_all)
            });
        }
    }
}

/// The owner is ended at another point of its programs' work each round: every
/// call still returns, and new work goes on.
fn lost_under_load(holder: &Path, export: &Path) -> io::Result<()> {
    for round in 0..4u64 {
        let (folder, there) = (
            holder.join(format!("r{round}")),
            export.join(format!("r{round}")),
        );
        fs::create_dir_all(&folder)?;
        borrow(&folder).map_err(|e| io::Error::other(format!("round {round}: borrow: {e}")))?;
        let dir = PathBuf::from(variable(super::DIR)?);
        let mount = super::mount_of(&dir, &folder)?;
        let logged = counts::logged(&dir, &mount)?;
        let stop = Arc::new(AtomicBool::new(false));
        let writers: Vec<_> = (0..WRITERS)
            .map(|id| {
                let seen = Arc::new(Mutex::new(Seen {
                    doing: "start",
                    since: Instant::now(),
                    lost: false,
                }));
                let (folder, theirs, stop) = (folder.clone(), Arc::clone(&seen), Arc::clone(&stop));
                let thread = thread::spawn(move || busy(&folder, id, &theirs, &stop));
                (thread, seen)
            })
            .collect();
        // Changes of theirs that are logged here, more each round, and no more
        // than a grant has room for: past that the folder is given back and
        // nothing of it can be lost.
        until("changes are logged", PATIENCE, || {
            counts::logged(&dir, &mount).is_ok_and(|now| now > logged + 200 * round)
        })?;
        chattr("+i", &there)?;
        // The server refuses them until a program has been told of the loss.
        let told = until("a program is told of the loss", PATIENCE, || {
            writers
                .iter()
                .any(|(_, seen)| seen.lock().unwrap_or_else(PoisonError::into_inner).lost)
        });
        chattr("-i", &there)?;
        told.map_err(|e| io::Error::other(format!("round {round}: {e}")))?;
        let went_on = Instant::now() + Duration::from_secs(10);
        loop {
            let done = Instant::now() > went_on;
            stop.store(done, Ordering::Release);
            for (id, (_, seen)) in writers.iter().enumerate() {
                let seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
                check(
                    || {
                        format!(
                            "round {round}: program {id} waits for ever in {}",
                            seen.doing
                        )
                    },
                    seen.since.elapsed() < PATIENCE,
                )?;
            }
            if done && writers.iter().all(|(thread, _)| thread.is_finished()) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let fresh = folder.join("after-the-storm");
        let new_work = |what: &str, e: io::Error| {
            io::Error::other(format!("round {round}: new work, {what}: {e}"))
        };
        fs::write(&fresh, b"plain").map_err(|e| new_work("write", e))?;
        let read = fs::read(&fresh).map_err(|e| new_work("read", e))?;
        check(
            || format!("round {round}: new work reads {read:?}"),
            read == b"plain",
        )?;
        println!("LENT round {round}: lost under load, every call returned");
    }
    Ok(())
}

fn chattr(flag: &str, path: &Path) -> io::Result<()> {
    let status = Command::new("chattr").arg(flag).arg(path).status()?;
    check(|| format!("chattr {flag}: {status}"), status.success())
}

/// The owner is silent past the lease and another wants its folder.
fn lost_to_silence(dir: &Path, holder: &Path, other: &Path) -> io::Result<()> {
    let open = lost_files(holder)?;
    let dirty = &open.dirty;
    dirty.lock()?;
    // A lock and no change: its holder is told, and no other open of the file.
    let locked = File::open(holder.join("synced"))?;
    locked.lock_shared()?;
    let closed = File::create(holder.join("closed"))?;
    let reopened = File::create(holder.join("reopened"))?;
    // Open with a change and no lock.
    let changed = File::create(holder.join("changed"))?;
    File::open(holder)?.sync_all()?;
    let (_held, within_holder) = within(holder)?;
    let cut = dir.join("cut");
    fs::write(&cut, b"")?;
    dirty.write_all_at(b"unsent", 0)?;
    reopened.write_all_at(b"unsent", 0)?;
    changed.write_all_at(b"unsent", 0)?;
    drop(reopened);
    // The server never hears of this one, so there is no file to open again.
    fs::write(within_holder.join("unmade"), b"unsent")?;
    // Closed before anything is lost.
    closed.write_all_at(b"unsent", 0)?;
    drop(closed);
    let other_folder = other;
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
    until("the loss is heard of", LONG, || dirty.sync_all().is_err())?;
    check(
        || "open at the loss: close".into(),
        close_fails(dirty.try_clone()?)?,
    )?;
    check(|| "a changed file: fsync".into(), eio(changed.sync_all()))?;
    check(
        || "a changed file: fsync again".into(),
        eio(changed.sync_all()),
    )?;
    check(|| "a changed file: close".into(), close_fails(changed)?)?;
    let closed = File::open(holder.join("closed"))?;
    check(
        || "closed at the loss, opened again: fsync".into(),
        eio(closed.sync_all()),
    )?;
    closed.sync_all()?;
    File::open(holder.join("closed"))?.sync_all()?;
    println!("LENT a loss of a closed file is told once, to the next fsync");
    let reopened = holder.join("reopened");
    // A reader's close leaves it to be heard.
    drop(File::open(&reopened)?);
    check(
        || "a later open: close".into(),
        writer_close_fails(&reopened)?,
    )?;
    check(
        || "a later open: close again".into(),
        !writer_close_fails(&reopened)?,
    )?;
    File::open(&reopened)?.sync_all()?;
    println!("LENT a loss is told once, to the close of a later writer");
    let folder = File::open(holder)?;
    check(
        || "a file the server never named: its folder's fsync".into(),
        eio(folder.sync_all()),
    )?;
    folder.sync_all()?;
    println!("LENT the loss of a file never named is told once, to its folder");
    check(|| "a lost lock: fsync".into(), eio(locked.sync_all()))?;
    check(|| "a lost lock: fsync again".into(), eio(locked.sync_all()))?;
    drop(locked);
    println!("LENT the holder of a lost lock is told");
    after_the_loss(holder, other_folder, open)?;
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
    borrow(holder)?;
    for i in 0..10 {
        let file = File::create(holder.join(format!("synced{i}")))?;
        file.write_all_at(format!("synced{i}").as_bytes(), 0)?;
        file.sync_all()?;
    }
    File::open(holder)?.sync_all()?;
    // Something is unsent at every moment from here to the end, so the log is
    // never let go whole: what was durable long ago is still in it at the boot.
    // Changes come faster than a sync is answered, and slower than they would
    // fill a segment of the log while this runs.
    let busy = File::create(holder.join("w"))?;
    busy.write_all_at(b"w", 0)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let writer = thread::spawn(move || {
        while !stopped.load(Ordering::Acquire) {
            busy.set_permissions(fs::Permissions::from_mode(0o644))?;
            thread::sleep(Duration::from_micros(200));
        }
        Ok(())
    });
    for i in 10..15 {
        let file = File::create(holder.join(format!("synced{i}")))?;
        file.write_all_at(format!("synced{i}").as_bytes(), 0)?;
        file.sync_all()?;
    }
    let (_held, path) = within(holder)?;
    signal_server(&variable(super::PID)?, Signal::STOP)?;
    for i in 0..10 {
        fs::write(path.join(format!("unsent{i}")), format!("unsent{i}"))?;
    }
    stop.store(true, Ordering::Release);
    joined("the writer", writer)
}

/// What the next boot sees: all of it, nothing half.
fn after_reboot(holder: &Path, export: &Path) -> io::Result<()> {
    let began = Instant::now();
    loop {
        let found = contents(holder);
        if let Ok(found) = &found
            && found.len() == 26
            && found.iter().all(|(name, bytes)| name.as_bytes() == bytes)
        {
            break;
        }
        // Names and lengths: what is missing matters, not the bytes.
        let lengths = || {
            found
                .as_ref()
                .map(|f| f.iter().map(|(n, b)| (n, b.len())).collect::<Vec<_>>())
        };
        check(
            || format!("after the boot: {:?}", lengths()),
            began.elapsed() < LONG,
        )?;
        thread::sleep(Duration::from_millis(200));
    }
    same_at_the_server(holder, export)?;
    let (holder, export) = (holder.to_path_buf(), export.to_path_buf());
    let saving = thread::spawn(move || {
        let file = File::create(holder.join("after"))?;
        file.write_all_at(b"after", 0)?;
        file.sync_all()?;
        // Out of the folder: the server does it.
        let above = holder.parent().ok_or(io::ErrorKind::InvalidInput)?;
        fs::rename(holder.join("synced0"), above.join("moved0"))?;
        File::open(&holder)?.sync_all()?;
        same_at_the_server(&holder, &export)
    });
    joined("saving after a guest restart", saving)?;
    println!("LENT all of it after a guest restart, and saving goes on");
    Ok(())
}

/// A server whose table of owners is destroyed keeps every synced file. What
/// a holder answered alone and had not synced is lost, since no holder can know
/// of it before the server answers again, and the program hears it at fsync.
/// Work begun after that is lent again, under a new owner.
fn before_forgotten(holder: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    borrow(holder)?;
    let kept = File::create(holder.join("kept"))?;
    kept.write_all_at(b"kept", 0)?;
    kept.sync_all()?;
    File::open(holder)?.sync_all()
}

/// With no server: write, say so, and sync once it is back.
fn lost_forgotten(dir: &Path, holder: &Path) -> io::Result<()> {
    // Opened while the server answers: only the folder is lent, so a path to
    // it through the folders above asks the server.
    let held = File::open(holder)?;
    fs::write(dir.join("opened-forgotten"), "")?;
    until("the server is down", PATIENCE, || dir.join("down").exists())?;
    let holder = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
    let unsent = File::create(holder.join("unsent"))?;
    unsent.write_all_at(b"unsent", 0)?;
    fs::write(dir.join("written"), "")?;
    let began = Instant::now();
    while !dir.join("restarted").exists() {
        check(|| "no restart was said".into(), began.elapsed() < LONG)?;
        thread::sleep(Duration::from_millis(10));
    }
    let synced = unsent.sync_all();
    check(
        || format!("the fsync of a lost file said {synced:?}"),
        matches!(&synced, Err(e) if e.raw_os_error() == Some(Errno::IO.raw_os_error())),
    )
}

fn after_forgotten(holder: &Path, export: &Path) -> io::Result<()> {
    check(
        || "a synced file changed".into(),
        fs::read(export.join("kept"))? == b"kept" && fs::read(holder.join("kept"))? == b"kept",
    )?;
    check(
        || "a change of a forgotten owner reached the server".into(),
        !export.join("unsent").try_exists()?,
    )?;
    borrow(holder)?;
    println!("LENT lent again under a new owner");
    Ok(())
}

/// A folder lent after two restarts of a server the mount said nothing to.
fn after_restarts(holder: &Path) -> io::Result<()> {
    borrow(holder)?;
    println!("LENT lent again after two restarts");
    Ok(())
}

pub(crate) fn program(dir: &Path, phase: &str) -> io::Result<()> {
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?).join("v000");
    let in_a = |name: &str| dir.join("a").join(name);
    let in_b = |name: &str| dir.join("b").join(name);
    // The `restored` phase's holders and readers: each holder has its folder.
    let in_i = |mount: &str| {
        let folder = if mount.starts_with('i') {
            "restored-i"
        } else {
            "restored-o"
        };
        dir.join(mount).join(folder)
    };
    match phase {
        "points" => {
            fs::create_dir(in_a("points"))?;
            every_point(dir, &in_a("points"), &export.join("points"))
        }
        "guestfull" => super::full::program(dir),
        "handed" => super::handed::program(dir),
        "names" => super::names_kept::run(dir, &export),
        "roomy" => super::roomy::program(dir),
        "longwrite" => super::long::program(dir),
        "guestfull-start" => super::full::from_the_start(dir),
        "paged" => taken_back_while_listing(&in_a("paged"), &in_b("paged")),
        "unplaced" => unplaced(
            &in_a("unplaced"),
            &in_b("unplaced"),
            &export.join("unplaced"),
        ),
        "atime" => {
            server_read_moves_atime(&in_b("atime-plain"), &export.join("atime-plain"))?;
            read_moves_atime(&in_a("atime"), &in_b("atime"), &export.join("atime"))
        }
        "sparse" => {
            sparse_keeps_its_blocks(&in_a("sparse"), &in_b("sparse"), &export.join("sparse"))
        }
        "setid" => {
            let plain = dir.join("setid-plain");
            chown_takes_set_id(&plain)?;
            chown_of_a_lent_folder(&in_a("setid"), &in_b("setid"), &export.join("setid"))
        }
        "listed" => listed_after_stat(&in_a("listed"), &in_b("listed")),
        "mapped" => mapped_while_taken_back(dir, &in_a("mapped"), &in_b("mapped")),
        "putoff" => {
            // All of it before anything is lent: a mount lent the root is not
            // told of what is made at the server behind it.
            let (above, across) = (export.join("above"), export.join("across"));
            fs::create_dir_all(above.join("s-above").join("t"))?;
            fs::write(above.join("s-above").join("pin"), b"pin")?;
            fs::create_dir_all(across.join("one"))?;
            fs::create_dir_all(across.join("two"))?;
            linked_once(dir, &in_b("linking"), &export.join("linking"))?;
            renamed_above(dir, &in_b("above"), &above)?;
            renamed_across(&dir.join("v").join("across"), &in_b("across"), &across)
        }
        "answerable" => only_what_runs(&in_a("answerable"), &export.join("answerable")),
        "unanswered" => super::unanswered::run(dir, &export),
        "refused" => lost_to_a_failure(&in_a("refused"), &export.join("refused")),
        "named" => kept_its_name(dir, &in_a("named"), &in_b("named"), &export.join("named")),
        "loaded" => {
            fs::create_dir(in_a("loaded"))?;
            lost_under_load(&in_a("loaded"), &export.join("loaded"))
        }
        "owed" => owed_past_a_death(dir, &dir.join("o").join("owed"), &export.join("owed")),
        "crossed" => super::crossed::run(dir, &export),
        "stale" => super::stale::run(dir, &dir.join("p"), &export),
        "locked" => super::locked::run(
            &dir.join("l").join("locked"),
            &in_b("locked"),
            &dir.join("unlent"),
            &export.join("locked"),
        ),
        "silence" => lost_to_silence(dir, &dir.join("c").join("silent"), &in_b("silent")),
        "before-reboot" => before_reboot(&dir.join("g").join("reboot")),
        "after-reboot" => after_reboot(&dir.join("g").join("reboot"), &export.join("reboot")),
        "churn" => super::churn::run(),
        "before-cut" => super::crashed::before_cut(&dir.join("k").join("cut"), &export.join("cut")),
        "after-cut" => super::crashed::after_cut(&dir.join("k"), &export),
        "unread" => super::crashed::answers_unread(dir, &export),
        "saved-i" => super::crashed::saved(&in_i("i")),
        "saved-o" => super::crashed::saved(&in_i("o")),
        "given-back-i" => super::crashed::given_back(&in_i("i"), &in_i("ir")),
        "given-back-o" => super::crashed::given_back(&in_i("o"), &in_i("or")),
        "unsent-o" => super::crashed::unsent(&in_i("o")),
        "restored-i" => super::crashed::after_restore(
            &in_i("i"),
            &export.join("restored-i"),
            &dir.join("said-i"),
            false,
        ),
        "restored-o" => super::crashed::after_restore(
            &in_i("o"),
            &export.join("restored-o"),
            &dir.join("said-o"),
            true,
        ),
        "before-both" => {
            super::crashed::before_both(&dir.join("m").join("both"), &export.join("both"))
        }
        "after-both" => {
            super::crashed::after_both(&dir.join("m").join("both"), &export.join("both"))
        }
        "left" => super::left::written(&dir.join("e").join("left")),
        "signalled" => super::signalled::program(dir),
        "backlog" => super::left::backlog(dir),
        "stopped" => super::stopped::written(dir),
        "stopped-idle" => super::stopped::idle(dir),
        "stopped-entries" => super::stopped::entries(dir),
        "stopped-bytes" => super::stopped::bytes(dir),
        "cut-off" => super::left::cut_off(&dir.join("e").join("cut-off")),
        "before-restarts" => {
            fs::create_dir(in_a("restarted")).and_then(|()| borrow(&in_a("restarted")))
        }
        "after-restarts" => after_restarts(&in_a("restarted")),
        "before-forgotten" => before_forgotten(&in_a("forgotten")),
        "lost-forgotten" => lost_forgotten(dir, &in_a("forgotten")),
        "after-forgotten" => after_forgotten(&in_a("forgotten"), &export.join("forgotten")),
        _ => Err(io::Error::other(format!("no phase {phase}"))),
    }
}

/// Run one phase as its own process: a parent that held a file of a mount
/// open would hang the worker it starts.
pub(crate) fn run(dir: &Path, phase: &str, server: u32) -> io::Result<()> {
    let status = command(dir, phase, server)?.status()?;
    check(|| format!("{phase} ended: {status}"), status.success())
}

pub(crate) fn command(dir: &Path, phase: &str, server: u32) -> io::Result<Command> {
    let mut command = again("program")?;
    command
        .env(super::DIR, dir)
        .env(super::PID, server.to_string())
        .env(PHASE, phase);
    Ok(command)
}
