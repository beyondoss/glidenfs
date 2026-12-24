//! Locks in a lent folder exclude every process that asks, whichever side of
//! the lending it opened its file on, and while the folder is taken back.
use super::{borrow, check};
use std::{
    fs,
    io::{self, BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const SCRIPT: &str = include_str!("locked.py");
/// Long enough for a take back, its cooling and a second lending.
const STORM: Duration = Duration::from_secs(120);
const SQLITE: Duration = Duration::from_secs(90);

/// The script, saying what it does a line at a time.
struct Script {
    child: Child,
    said: BufReader<std::process::ChildStdout>,
}

impl Script {
    fn start(args: &[&str]) -> io::Result<Self> {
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

    fn line(&mut self) -> io::Result<String> {
        let mut line = String::new();
        self.said.read_line(&mut line)?;
        Ok(line.trim().to_owned())
    }

    fn tell(&mut self) -> io::Result<()> {
        let stdin = self.child.stdin.as_mut();
        stdin.ok_or(io::ErrorKind::BrokenPipe)?.write_all(b"\n")
    }

    /// What it says from here on; an error if it failed.
    fn ended(mut self, what: &str) -> io::Result<()> {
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

/// `a` and `b` are one folder through two mounts; `unlent` keeps the first
/// from being lent anything while it is there.
pub(crate) fn run(a: &Path, b: &Path, unlent: &Path) -> io::Result<()> {
    let mut failed = Vec::new();
    fs::write(unlent, b"")?;
    fs::create_dir(a)?;
    let cases: [(&str, &dyn Fn() -> io::Result<()>); 6] = [
        ("asked", &|| {
            asked_about(&made(a, "asked")?, &b.join("asked"), unlent)
        }),
        ("across", &|| {
            across_the_lending(&made(a, "across")?, &b.join("across"), unlent)
        }),
        // Its own folder: what is lent of a folder below keeps the one above
        // from being lent.
        ("storm", &|| {
            stormed(&made(a, "storm")?, &b.join("storm"), unlent)
        }),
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
