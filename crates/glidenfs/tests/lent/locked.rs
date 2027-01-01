//! Locks in a lent folder exclude every process that asks, whichever side of
//! the lending it opened its file on, and while the folder is taken back.
use super::{DIR, borrow, check, counts, mount_of, signal, variable};
use rustix::{
    fs::{FlockOperation, fcntl_lock},
    io::Errno,
    process::Signal,
};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const SCRIPT: &str = include_str!("locked.py");
/// Long enough for a take back, its cooling and a second lending.
const STORM: Duration = Duration::from_secs(120);
const SQLITE: Duration = Duration::from_secs(90);

/// The script, saying what it does a line at a time.
pub(super) struct Script {
    child: Child,
    said: BufReader<std::process::ChildStdout>,
}

impl Script {
    pub(super) fn start(args: &[&str]) -> io::Result<Self> {
        // A process stuck on a lock ends the case, and says so.
        let mut child = Command::new("timeout")
            .args(["-s", "KILL", "400", "python3", "-I", "-c", SCRIPT])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let said = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        Ok(Self {
            child,
            said: BufReader::new(said),
        })
    }

    pub(super) fn line(&mut self) -> io::Result<String> {
        let mut line = String::new();
        self.said.read_line(&mut line)?;
        Ok(line.trim().to_owned())
    }

    pub(super) fn tell(&mut self) -> io::Result<()> {
        let stdin = self.child.stdin.as_mut();
        stdin.ok_or(io::ErrorKind::BrokenPipe)?.write_all(b"\n")
    }

    /// What it says from here on; an error if it failed.
    pub(super) fn ended(mut self, what: &str) -> io::Result<()> {
        loop {
            let line = self.line()?;
            if line.is_empty() {
                break;
            }
            println!("{line}");
        }
        let status = self.child.wait()?;
        check(|| format!("{what}: {status}"), status.success())
    }
}

fn path(of: &Path) -> io::Result<&str> {
    of.to_str()
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

/// Nothing of the folder is lent from here on: it is taken back, by a change
/// through the other mount, and this one is not lent it again while `unlent`
/// is there.
fn taken_and_kept(other: &Path, unlent: &Path) -> io::Result<()> {
    fs::write(unlent, b"")?;
    fs::write(other.join("poke"), b"poke")
}

/// What `ask` prints of `file`.
fn asked(file: &str) -> io::Result<String> {
    let mut asking = Script::start(&["ask", file])?;
    let said = asking.line()?;
    asking.ended("the asker")?;
    Ok(said)
}

/// F_GETLK names the lock in the way as it is, a read lock as a read lock:
/// asked at the server, then here of a lock the server has, then here of one
/// taken here.
fn asked_about(folder: &Path, other: &Path, unlent: &Path) -> io::Result<()> {
    taken_and_kept(other, unlent)?;
    let file = folder.join("asked");
    fs::write(&file, [0; 4096])?;
    let file = path(&file)?;
    let wanted = "read 0 1, free";
    let hold = || -> io::Result<Script> {
        let mut holder = Script::start(&["held", file, "shared"])?;
        let said = holder.line()?;
        check(|| format!("the holder said {said:?}"), said == "held")?;
        Ok(holder)
    };
    let mut first = hold()?;
    let at_server = asked(file)?;
    fs::remove_file(unlent)?;
    borrow(folder)?;
    let across = asked(file)?;
    first.tell()?;
    first.ended("the first holder")?;
    let mut second = hold()?;
    let here = asked(file)?;
    second.tell()?;
    second.ended("the second holder")?;
    check(
        || format!("in the way, at the server {at_server:?}, across {across:?}, here {here:?}"),
        [&at_server, &across, &here]
            .iter()
            .all(|said| *said == wanted),
    )
}

/// A lock that ends with its file description is gone once `close` returns, of
/// an open the server has and of one answered here.
fn closed(folder: &Path, other: &Path, unlent: &Path) -> io::Result<()> {
    taken_and_kept(other, unlent)?;
    let file = folder.join("closed");
    fs::write(&file, [0; 4096])?;
    let file = path(&file)?;
    Script::start(&["closed", file])?.ended("closed at the server")?;
    fs::remove_file(unlent)?;
    borrow(folder)?;
    Script::start(&["closed", file])?.ended("closed here")
}

/// Record locks among this mount's own processes, of an open the server has
/// and of one answered here (`records` of the script).
fn records(folder: &Path, other: &Path, unlent: &Path) -> io::Result<()> {
    taken_and_kept(other, unlent)?;
    let file = folder.join("records");
    fs::write(&file, [0; 4096])?;
    let file = path(&file)?;
    Script::start(&["records", file])?.ended("records at the server")?;
    fs::remove_file(unlent)?;
    borrow(folder)?;
    Script::start(&["records", file])?.ended("records here")
}

/// A lock taken through the server's open holds against one taken after the
/// folder was lent.
fn across_the_lending(folder: &Path, other: &Path, unlent: &Path) -> io::Result<()> {
    taken_and_kept(other, unlent)?;
    let file = folder.join("guarded");
    fs::write(&file, [0; 4096])?;
    let mut first = Script::start(&["held", path(&file)?])?;
    let said = first.line()?;
    check(|| format!("the first said {said:?}"), said == "held")?;
    fs::remove_file(unlent)?;
    borrow(folder)?;
    let mut second = Script::start(&["try", path(&file)?])?;
    let said = second.line()?;
    second.ended("the second")?;
    first.tell()?;
    first.ended("the first")?;
    check(
        || format!("two processes hold one exclusive lock: {said}"),
        said == "refused",
    )
}

/// A file held at the server, through this mount and the other: `case` of the
/// script on it, `filled` with what it starts with.
fn at_server(
    case: &str,
    (folder, other, unlent): (&Path, &Path, &Path),
    export: &Path,
    filled: &[u8],
) -> io::Result<()> {
    taken_and_kept(other, unlent)?;
    let file = folder.join(case);
    fs::write(&file, filled)?;
    let (theirs, server) = (other.join(case), export.join(case));
    Script::start(&[case, path(&file)?, path(&theirs)?, path(&server)?])?.ended(case)
}

/// What was written to a mapping of a lent file and is still only there:
/// `case` of the script under a lock it let go, or with none at all.
fn unflushed(case: &str, folder: &Path, other: &Path, unlent: &Path) -> io::Result<()> {
    match fs::remove_file(unlent) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    borrow(folder)?;
    let file = folder.join(case);
    fs::write(&file, [b'1'; 8192])?;
    let theirs = other.join(case);
    Script::start(&[case, path(&file)?, path(&theirs)?])?.ended(case)
}

/// A file written in a lent folder, for `case` of the script on it and on two
/// more paths.
fn lent_file(case: &str, (folder, unlent): (&Path, &Path), more: [&Path; 2]) -> io::Result<()> {
    match fs::remove_file(unlent) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    borrow(folder)?;
    let file = folder.join(case);
    fs::write(&file, [b'1'; 8192])?;
    let [second, third] = more;
    Script::start(&[case, path(&file)?, path(second)?, path(third)?])?.ended(case)
}

/// Processes of both kinds take and let go of locks while the folder is lent,
/// taken back and lent again.
fn stormed(folder: &Path, other: &Path, unlent: &Path) -> io::Result<()> {
    // So that the first wave opens at the server.
    taken_and_kept(other, unlent)?;
    let file = folder.join("counted");
    fs::write(&file, [0; 4096])?;
    let seconds = STORM.as_secs().to_string();
    let mut storm = Script::start(&["storm", path(&file)?, &seconds, "8"])?;
    let said = storm.line()?;
    check(|| format!("the storm said {said:?}"), said == "started")?;
    fs::remove_file(unlent)?;
    let began = Instant::now();
    borrow(folder)?;
    storm.tell()?;
    let mut round = 0;
    while began.elapsed() < STORM / 2 {
        thread::sleep(Duration::from_secs(10));
        round += 1;
        fs::write(other.join(format!("poke{round}")), b"poke")?;
    }
    storm.ended("the storm")
}

fn database(
    (folder, other, unlent): (&Path, &Path, &Path),
    reconnect: &str,
    taken: bool,
) -> io::Result<()> {
    // Alone, this case still finds the mount kept from being lent anything.
    match fs::remove_file(unlent) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    borrow(folder)?;
    let db = folder.join("db");
    let seconds = SQLITE.as_secs().to_string();
    let mut load = Script::start(&["sqlite", path(&db)?, &seconds, "16", reconnect])?;
    let said = load.line()?;
    check(|| format!("sqlite said {said:?}"), said == "started")?;
    if taken {
        thread::sleep(SQLITE / 4);
        fs::write(other.join("poke"), b"poke")?;
    }
    load.ended("sqlite")
}

/// `rounds` of a lock, a write of the round's number, and an unlock through
/// `open`, each synced. How many changes `folder`'s mount logged for them: none
/// if the folder was not lent to it.
fn locked_writes(folder: &Path, open: &File, rounds: u64) -> io::Result<u64> {
    let dir = PathBuf::from(variable(DIR)?);
    let mount = mount_of(&dir, folder)?;
    let before = counts::logged(&dir, &mount)?;
    for round in 0..rounds {
        fcntl_lock(open, FlockOperation::LockExclusive)?;
        open.write_all_at(&round.to_le_bytes(), 8 * round)?;
        open.sync_data()?;
        fcntl_lock(open, FlockOperation::Unlock)?;
    }
    Ok(counts::logged(&dir, &mount)? - before)
}

/// Whether `theirs`, of the other mount, is refused the lock; had, it is let
/// go again.
fn kept_out(theirs: &File) -> io::Result<bool> {
    match fcntl_lock(theirs, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            fcntl_lock(theirs, FlockOperation::Unlock)?;
            Ok(false)
        }
        Err(Errno::AGAIN | Errno::ACCESS) => Ok(true),
        Err(e) => Err(e.into()),
    }
}

/// A program that makes a file in a folder just made, and locks it at once,
/// has the folder lent from its first lock on.
fn fresh(folder: &Path, unlent: &Path) -> io::Result<()> {
    match fs::remove_file(unlent) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    // Nothing is asked for just after a folder given back for our own call.
    thread::sleep(Duration::from_secs(6));
    for round in 0..10 {
        let folder = made(folder, &format!("{round}"))?;
        let open = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(folder.join("first"))?;
        let logged = locked_writes(&folder, &open, 20)?;
        check(
            || format!("folder {round}: {logged} of 20 writes logged"),
            logged >= 20,
        )?;
    }
    Ok(())
}

/// The other mount wants `held`, which `open` has locked: it is kept out, and
/// reads all that was written; let go, it has the lock.
fn wanted_while_locked(open: &File, held: &Path) -> io::Result<()> {
    let theirs = File::options().read(true).write(true).open(held)?;
    check(|| "two hold one lock".into(), kept_out(&theirs)?)?;
    let mut there = [0; 8 * 20];
    theirs.read_exact_at(&mut there, 0)?;
    let written: Vec<u8> = (0..20_u64).flat_map(u64::to_le_bytes).collect();
    check(
        || format!("read there: {there:?}"),
        there.as_slice() == written,
    )?;
    fcntl_lock(open, FlockOperation::Unlock)?;
    check(
        || "a lock let go is still there".into(),
        !kept_out(&theirs)?,
    )
}

/// A file a program holds open and locks keeps its folder lent, though it was
/// opened at the server. Its locks are the holder's: they outlast its worker
/// and go to the server with the folder. One the server had when the folder
/// was lent is let go there.
fn kept_open(folder: &Path, other: &Path, unlent: &Path) -> io::Result<()> {
    let dir = PathBuf::from(variable(DIR)?);
    let mount = mount_of(&dir, folder)?;
    let held = other.join("held");
    taken_and_kept(other, unlent)?;
    let file = folder.join("held");
    let open = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&file)?;
    fs::remove_file(unlent)?;
    borrow(folder)?;
    let logged = locked_writes(folder, &open, 20)?;
    check(
        || format!("not lent with the file open and locked: {logged} logged"),
        logged >= 20,
    )?;
    fcntl_lock(&open, FlockOperation::LockExclusive)?;
    signal(
        &fs::read_to_string(dir.join(format!("pid-{mount}")))?,
        Signal::KILL,
    )?;
    // The successor answers once it serves.
    open.sync_all()?;
    wanted_while_locked(&open, &held)?;

    // Taken at the server, and the folder lent over it: let go there.
    taken_and_kept(other, unlent)?;
    fcntl_lock(&open, FlockOperation::LockExclusive)?;
    fs::remove_file(unlent)?;
    borrow(folder)?;
    fcntl_lock(&open, FlockOperation::Unlock)?;
    let logged = locked_writes(folder, &open, 20)?;
    check(
        || format!("not lent after a lock at the server was let go: {logged} logged"),
        logged >= 20,
    )?;
    check(
        || "a lock let go is still there".into(),
        !kept_out(&File::options().read(true).write(true).open(&held)?)?,
    )?;

    // Taken at the server, and let go through an open made since.
    taken_and_kept(other, unlent)?;
    fcntl_lock(&open, FlockOperation::LockExclusive)?;
    fs::remove_file(unlent)?;
    borrow(folder)?;
    let since = File::options().read(true).write(true).open(&file)?;
    fcntl_lock(&since, FlockOperation::Unlock)?;
    check(
        || "let go through another open, and still there".into(),
        !kept_out(&File::options().read(true).write(true).open(&held)?)?,
    )
}

/// Many names in a lent folder and the guest's caches dropped: every name,
/// looked up again, is found.
fn all_found(folder: &Path, unlent: &Path) -> io::Result<()> {
    match fs::remove_file(unlent) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    borrow(folder)?;
    let names: Vec<PathBuf> = (0..4000).map(|i| folder.join(format!("f{i}"))).collect();
    for name in &names {
        File::create(name)?;
    }
    rustix::fs::sync();
    fs::write("/proc/sys/vm/drop_caches", "3")?;
    let mut absent = 0;
    for name in &names {
        match fs::metadata(name) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => absent += 1,
            Err(e) => return Err(e),
        }
    }
    check(
        || format!("{absent} of {} names were said to be absent", names.len()),
        absent == 0,
    )
}

/// `a` and `b` are one folder through two mounts, and `export` it at the
/// server; `unlent` keeps the first from being lent anything while it is there.
pub(crate) fn run(a: &Path, b: &Path, unlent: &Path, export: &Path) -> io::Result<()> {
    let mut failed = Vec::new();
    fs::write(unlent, b"")?;
    fs::create_dir(a)?;
    let cases: [(&str, &dyn Fn() -> io::Result<()>); 21] = [
        ("mapped", &|| {
            let folder = made(a, "mapped")?;
            let at = (&*folder, &*b.join("mapped"), unlent);
            at_server("mapped", at, &export.join("mapped"), &[b'1'; 8192])
        }),
        ("flight", &|| {
            let folder = made(a, "flight")?;
            let at = (&*folder, &*b.join("flight"), unlent);
            at_server("flight", at, &export.join("flight"), &vec![b'1'; 32 << 20])
        }),
        ("unflushed", &|| {
            let folder = made(a, "unflushed")?;
            unflushed("unflushed", &folder, &b.join("unflushed"), unlent)
        }),
        ("recalled", &|| {
            let folder = made(a, "recalled")?;
            unflushed("recalled", &folder, &b.join("recalled"), unlent)
        }),
        ("moved", &|| {
            let folder = made(a, "moved")?;
            let more = [&*a.join("moved-away"), &*b.join("moved-away")];
            lent_file("moved", (&folder, unlent), more)
        }),
        ("withheld", &|| {
            let folder = made(a, "withheld")?;
            let root = a.parent().ok_or(io::ErrorKind::InvalidInput)?;
            let more = [&*b.join("withheld").join("withheld"), root];
            lent_file("withheld", (&folder, unlent), more)
        }),
        ("room", &|| {
            let folder = made(a, "room")?;
            unflushed("room", &folder, &b.join("room"), unlent)
        }),
        ("shortened", &|| {
            let folder = made(a, "shortened")?;
            let linked = folder.join("linked");
            fs::write(&linked, [b'1'; 8192])?;
            // A name the grant over the folder does not cover, made through the
            // other mount.
            let theirs = b.join("shortened");
            fs::hard_link(theirs.join("linked"), b.join("shortened-out"))?;
            let more = [&*b.join("shortened").join("shortened"), &*linked];
            lent_file("shortened", (&folder, unlent), more)
        }),
        ("appended", &|| {
            let folder = made(a, "appended")?;
            let at = (&*folder, &*b.join("appended"), unlent);
            at_server("appended", at, &export.join("appended"), &[b'x'; 5000])
        }),
        ("asked", &|| {
            asked_about(&made(a, "asked")?, &b.join("asked"), unlent)
        }),
        ("closed", &|| {
            closed(&made(a, "closed")?, &b.join("closed"), unlent)
        }),
        ("records", &|| {
            records(&made(a, "records")?, &b.join("records"), unlent)
        }),
        // The lock is recorded, so it is had, whatever becomes of the cut of
        // another open's record (ARCHITECTURE.md, "Record locks").
        ("uncut", &|| {
            let folder = made(a, "uncut")?;
            unflushed("uncut", &folder, &b.join("uncut"), unlent)
        }),
        ("across", &|| {
            across_the_lending(&made(a, "across")?, &b.join("across"), unlent)
        }),
        // Its own folder: what is lent of a folder below keeps the one above
        // from being lent.
        ("storm", &|| {
            stormed(&made(a, "storm")?, &b.join("storm"), unlent)
        }),
        ("kept-open", &|| {
            kept_open(&made(a, "kept")?, &b.join("kept"), unlent)
        }),
        ("fresh", &|| fresh(&made(a, "fresh")?, unlent)),
        ("sqlite", &|| {
            database((&made(a, "plain")?, b, unlent), "0", false)
        }),
        ("sqlite-taken", &|| {
            let folder = made(a, "taken")?;
            database((&folder, &b.join("taken"), unlent), "0", true)
        }),
        ("sqlite-reopened", &|| {
            let folder = made(a, "reopened")?;
            database((&folder, &b.join("reopened"), unlent), "25", true)
        }),
        ("forgotten-names", &|| all_found(&made(a, "many")?, unlent)),
    ];
    let only = std::env::var("GNFS_LOCKED_ONLY").ok();
    for (name, case) in cases {
        if only
            .as_ref()
            .is_some_and(|o| !o.split(',').any(|o| o == name))
        {
            continue;
        }
        // A case that fails leaves the others to be seen.
        let done = case();
        match &done {
            Ok(()) => println!("LOCKED {name}: ok"),
            Err(e) => println!("LOCKED {name}: FAILED {e}"),
        }
        if done.is_err() {
            failed.push(name);
        }
        let _ = fs::remove_file(unlent);
    }
    check(|| format!("failed: {failed:?}"), failed.is_empty())
}

fn made(under: &Path, name: &str) -> io::Result<std::path::PathBuf> {
    let folder = under.join(name);
    fs::create_dir(&folder)?;
    Ok(folder)
}
