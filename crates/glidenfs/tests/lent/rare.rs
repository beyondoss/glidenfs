//! The rare paths of a mount: a worker killed at every point between logging a
//! change and answering it, a guest that boots again, an owner the server ends
//! or forgets, a mapping written while its folder is taken back.
use super::{PATIENCE, again, borrow, check, contents, counts, joined, signal_server, variable};
use glidenfs_client::probe::{self, Point};
use rustix::process::Signal;
use std::{
    cell::Cell,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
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
        let (Ok(dir), Ok(mount)) = (variable(super::DIR), variable("GNFS_LENT_MOUNT")) else {
            return;
        };
        counts::note(Path::new(&dir), &mount, point);
        // The request whose entry this thread logged last, 0 for an entry
        // that answers none (a DROP): then it is the next reply's.
        thread_local!(static LOGGING: Cell<Option<u64>> = const { Cell::new(None) });
        if point == Point::Logged {
            LOGGING.set(Some(unique));
        }
        let logged = LOGGING.get();
        if point == Point::Replied {
            LOGGING.set(None);
        }
        if !logged.is_some_and(|logged| logged == unique || logged == 0) {
            return;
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
    borrow(holder)
}

fn lost_files(holder: &Path) -> io::Result<(File, File)> {
    fs::create_dir(holder)?;
    borrow(holder)?;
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

/// The server's own names are refused here, and the changes around the
/// refusals all reach the server.
///
/// The server answers BADNAME to a name that starts with its private prefix
/// (RFC 8881 §15.1.4: BADNAME is for a name the server refuses). A holder that
/// logged one would end the owner and lose what was logged after the last
/// durable position.
fn refused_names(holder: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    borrow(holder)?;
    let private = |name: &str| {
        holder.join(format!(
            "{}{name}",
            glidenfs_wire::STAGED_PREFIX.escape_ascii()
        ))
    };
    let invalid = |what: &str, result: io::Result<()>| {
        let errno = result.err().and_then(|e| e.raw_os_error());
        check(
            || format!("{what}: {errno:?}"),
            errno == Some(rustix::io::Errno::INVAL.raw_os_error()),
        )
    };
    fs::write(holder.join("one"), b"one")?;
    invalid("create", fs::write(private("file"), b"x"))?;
    fs::write(holder.join("two"), b"two")?;
    invalid("mkdir", fs::create_dir(private("folder")))?;
    invalid("symlink", symlink("one", private("link")))?;
    invalid("link", fs::hard_link(holder.join("one"), private("hard")))?;
    invalid("rename", fs::rename(holder.join("two"), private("moved")))?;
    fs::write(holder.join("three"), b"three")?;
    fs::create_dir(holder.join("four"))?;
    File::open(holder)?.sync_all()?;
    let seen = fs::read_dir(holder)?.count();
    check(|| format!("{seen} names in the folder"), seen == 4)?;
    println!("LENT names of the server are refused here");
    Ok(())
}

/// The server holds no id but 0. A chown to another is the answer of the file
/// system there: EINVAL (chown(2)); it is given here, and the changes around
/// it all reach the server (RFC 8881 §6.1: an owner the server cannot map is
/// NFS4ERR_BADOWNER, which a program sees as EINVAL).
fn refused_ids(holder: &Path, there: &Path) -> io::Result<()> {
    use std::os::unix::fs::chown;
    fs::create_dir(holder)?;
    borrow(holder)?;
    let invalid = |what: &str, result: io::Result<()>| {
        let errno = result.err().and_then(|e| e.raw_os_error());
        check(
            || format!("{what}: {errno:?}"),
            errno == Some(rustix::io::Errno::INVAL.raw_os_error()),
        )
    };
    fs::write(holder.join("one"), b"one")?;
    chown(holder.join("one"), Some(0), Some(0))?;
    // The id a tarball names.
    invalid(
        "chown",
        chown(holder.join("one"), Some(1_516_583_083), None),
    )?;
    fs::write(holder.join("two"), b"two")?;
    invalid("chgrp", chown(holder.join("two"), None, Some(1000)))?;
    fs::write(holder.join("three"), b"three")?;
    fs::create_dir(holder.join("four"))?;
    File::open(holder)?.sync_all()?;
    same_at_the_server(holder, there)?;
    // The owner lives: it goes on in the folder.
    fs::write(holder.join("five"), b"five")?;
    File::open(holder)?.sync_all()?;
    same_at_the_server(holder, there)?;
    println!("LENT ids the server cannot hold are refused here");
    Ok(())
}

/// What a mount writes to be removed when room is wanted.
const RECLAIM: usize = 8 << 20;

/// Left free on the volume by [`fill`].
const SPARE: u64 = 64 << 10;
/// What a holder writes while the volume is full: more than is left, and
/// less than a holder keeps unsent (a larger write goes to the server, and
/// is answered ENOSPC there, as to any program).
const UNSENT: usize = 256 << 10;

/// Take all of the export's free space but [`SPARE`] into a file there.
fn fill(export: &Path, name: &str) -> io::Result<File> {
    use rustix::fs::{FallocateFlags, fallocate};
    let filler = File::create(export.join(name))?;
    let mut size = 0;
    for step in [32 << 20, 1 << 20, 4096] {
        while fallocate(&filler, FallocateFlags::empty(), size, step).is_ok() {
            size += step;
        }
    }
    // What is left is under the last step: leave a little for names.
    filler.set_len(size.saturating_sub(SPARE))?;
    Ok(filler)
}

/// A change the server cannot run for want of room is run when there is room:
/// it is answered DELAY, the position is not taken, and the owner is not
/// ended (RFC 8881 §15.1.1.3: NFS4ERR_DELAY, the client "should wait and then
/// try the request again"). Another mount removes a file outside the lent
/// folder, which frees the room: the remove gets through, and the postponed
/// write arrives by itself. A remove inside the lent folder waits for the
/// holder, which cannot drain: what it does is printed (CIRCLE).
fn delayed_by_a_full_volume(
    holder: &Path,
    (export, there): (&Path, &Path),
    other: &Path, // the other mount's root
) -> io::Result<()> {
    let at =
        |what: &'static str| move |e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"));
    let note = |what: &str| eprintln!("FULL {what}");
    // Room that a mount made, and so the server placed: what is removed to
    // free the room. Before the folder is lent: a mount that writes beside it
    // is not what this tests.
    fs::write(other.join("reclaim"), vec![3_u8; RECLAIM]).map_err(at("reclaim"))?;
    fs::create_dir(holder).map_err(at("mkdir"))?;
    borrow(holder)?;
    fs::write(holder.join("victim"), vec![1_u8; UNSENT]).map_err(at("victim"))?;
    File::open(holder)?.sync_all().map_err(at("sync victim"))?;
    note("lent");
    // The disk is filled behind the server's back (a file it does not know).
    let filler = fill(export, "filler").map_err(at("fill"))?;
    note("filled");
    let data = vec![7_u8; UNSENT];
    fs::write(holder.join("big"), &data).map_err(at("write big"))?;
    fs::write(holder.join("after"), b"after").map_err(at("write after"))?;
    note("written");
    // The server tries for a while and cannot.
    thread::sleep(DURABLE);
    check(
        || "the big file reached a full volume".into(),
        !fs::metadata(there.join("big")).is_ok_and(|m| m.len() == UNSENT as u64),
    )?;
    // Another mount frees room, outside the lent folder: the remove gets
    // through, and the postponed write goes on by itself.
    let began = Instant::now();
    fs::remove_file(other.join("reclaim")).map_err(at("remove reclaim"))?;
    note(&format!("freed in {:?}", began.elapsed()));
    same_at_the_server(holder, there).map_err(at("same"))?;
    check(
        || "the bytes at the server".into(),
        fs::read(there.join("big")).map_err(at("read big"))? == data,
    )?;
    note("same");
    // Full again, and the holder's next write is postponed: a remove inside
    // its folder.
    let again = fill(export, "again").map_err(at("fill again"))?;
    fs::write(holder.join("more"), &data).map_err(at("write more"))?;
    thread::sleep(DURABLE);
    let began = Instant::now();
    let victim = other.join("full").join("victim");
    let removing = thread::spawn(move || fs::remove_file(victim));
    while !removing.is_finished() && began.elapsed() < CIRCLE {
        thread::sleep(Duration::from_millis(100));
    }
    let done = removing.is_finished();
    println!(
        "LENT CIRCLE a remove inside the lent folder of a holder whose write waits for room: {} after {:?}",
        if done { "done" } else { "still waiting" },
        began.elapsed()
    );
    // Room again, so that nothing is left waiting.
    drop((filler, again));
    for name in ["filler", "again"] {
        fs::remove_file(export.join(name)).map_err(at("remove filler"))?;
    }
    joined_remove(removing)?;
    same_at_the_server(holder, there).map_err(at("same again"))?;
    println!("LENT changes the full volume could not run arrived after space was freed");
    Ok(())
}

/// How long a remove inside a lent folder is given before it is called stuck.
const CIRCLE: Duration = Duration::from_secs(45);

fn joined_remove(work: thread::JoinHandle<io::Result<()>>) -> io::Result<()> {
    let began = Instant::now();
    while !work.is_finished() {
        check(|| "the remove never ended".into(), began.elapsed() < LONG)?;
        thread::sleep(Duration::from_millis(100));
    }
    work.join()
        .map_err(|_| io::Error::other("remove panicked"))?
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
    borrow(holder)?;
    for i in 0..10 {
        let file = File::create(holder.join(format!("synced{i}")))?;
        file.write_all_at(format!("synced{i}").as_bytes(), 0)?;
        file.sync_all()?;
    }
    File::open(holder)?.sync_all()?;
    signal_server(&variable(super::PID)?, Signal::STOP)?;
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
        "paged" => taken_back_while_listing(&in_a("paged"), &in_b("paged")),
        "listed" => listed_after_stat(&in_a("listed"), &in_b("listed")),
        "mapped" => mapped_while_taken_back(dir, &in_a("mapped"), &in_b("mapped")),
        "refused" => lost_to_a_failure(&in_a("refused"), &export.join("refused")),
        "ids" => refused_ids(&in_a("ids"), &export.join("ids")),
        "full" => {
            delayed_by_a_full_volume(&in_a("full"), (&export, &export.join("full")), &in_b(""))
        }
        "names" => {
            refused_names(&in_a("names"))?;
            same_at_the_server(&in_a("names"), &export.join("names"))
        }
        "silence" => lost_to_silence(dir, &dir.join("c").join("silent"), &in_b("silent")),
        "before-reboot" => before_reboot(&dir.join("g").join("reboot")),
        "after-reboot" => after_reboot(&dir.join("g").join("reboot"), &export.join("reboot")),
        "before-forgotten" => {
            fs::create_dir(in_a("forgotten"))?;
            borrow(&in_a("forgotten"))?;
            File::open(in_a("forgotten"))?.sync_all()
        }
        "after-forgotten" => {
            borrow(&in_a("forgotten"))?;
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
