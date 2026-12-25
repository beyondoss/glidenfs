//! A create the server ran, whose answer the killed worker never read: the
//! handle in it is lost unless the successor sends the create again.
use super::{PATIENCE, borrow, check, joined, signal};
use rustix::{
    fs::{Mode, OFlags},
    process::Signal,
};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{DirEntryExt, FileExt, MetadataExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

/// What the name of each create whose answer is lost has in it.
const LOST: &str = "never-read";

fn until(what: &str, mut done: impl FnMut() -> bool) -> io::Result<()> {
    let began = Instant::now();
    while !done() {
        check(
            || format!("{what}: not in time"),
            began.elapsed() < PATIENCE,
        )?;
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

/// A lent folder, and its copy at the server.
struct Folder {
    dir: PathBuf,
    here: PathBuf,
    there: PathBuf,
}

impl Folder {
    fn lent(dir: &Path, export: &Path, name: &str) -> io::Result<Self> {
        let here = dir.join("r").join(name);
        fs::create_dir(&here)?;
        borrow(&here)?;
        Ok(Self {
            dir: dir.to_owned(),
            here,
            there: export.join(name),
        })
    }

    /// Run `create`, whose answer the server's side of the way keeps back,
    /// and wait until the server has run it.
    fn unanswered<T>(
        &self,
        create: impl FnOnce() -> io::Result<T>,
        run: impl Fn(&Path) -> bool,
    ) -> io::Result<T> {
        let (lose, held) = (self.dir.join("lose"), self.dir.join("held"));
        fs::write(&lose, LOST)?;
        let made = create()?;
        until("the create on its way", || held.exists())?;
        until("the create run", || run(&self.there))?;
        Ok(made)
    }

    /// The worker dies with the answer still kept back.
    fn killed(&self) -> io::Result<()> {
        signal(&fs::read_to_string(self.dir.join("pid-r"))?, Signal::KILL)?;
        fs::remove_file(self.dir.join("held"))
    }
}

/// A file made and held open: what is written through it is what its name
/// reads, not what the server had when the worker died.
fn file(dir: &Path, export: &Path) -> io::Result<()> {
    let folder = Folder::lent(dir, export, "unanswered-file")?;
    let path = folder.here.join(LOST);
    let open = folder.unanswered(
        || {
            let open = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)?;
            open.write_all_at(b"before", 0)?;
            Ok(open)
        },
        |there| there.join(LOST).exists(),
    )?;
    folder.killed()?;
    // A listing first: the successor learns the folder's names anew from the
    // server, which has the file.
    let listed = fs::read_dir(&folder.here)?
        .filter_map(Result::ok)
        .find(|e| e.file_name() == LOST)
        .map(|e| e.ino());
    let held = open.metadata()?.ino();
    let written = b"written after the kill";
    open.write_all_at(written, 0)?;
    drop(open);
    // With the guest's names and pages dropped, the name is looked up again.
    fs::write("/proc/sys/vm/drop_caches", "3")?;
    let read = fs::read(&path)?;
    check(
        || {
            format!(
                "one file, two nodes: held as {held:#x}, listed as {listed:x?}, read {:?} by name",
                String::from_utf8_lossy(&read)
            )
        },
        listed == Some(held) && read == written,
    )?;
    let open = File::open(&path)?;
    open.sync_all()?;
    check(
        || "the server has something else".into(),
        fs::read(folder.there.join(LOST))? == written,
    )
}

/// A folder a program is in: no path to it is looked up again.
fn folder(dir: &Path, export: &Path) -> io::Result<()> {
    let folder = Folder::lent(dir, export, "unanswered-folder")?;
    let path = folder.here.join(LOST);
    folder.unanswered(|| fs::create_dir(&path), |there| there.join(LOST).is_dir())?;
    let inside = File::open(&path)?;
    folder.killed()?;
    rustix::fs::mkdirat(&inside, "child", Mode::from_raw_mode(0o755))
        .map_err(|e| io::Error::other(format!("mkdir in it: {e}")))?;
    rustix::fs::symlinkat("child", &inside, "link")
        .map_err(|e| io::Error::other(format!("symlink in it: {e}")))?;
    File::open(&folder.here)?.sync_all()?;
    check(
        || "what was made in it is not at the server".into(),
        folder.there.join(LOST).join("child").is_dir(),
    )
}

/// A symbolic link a program holds: its text is read from the successor.
fn link(dir: &Path, export: &Path) -> io::Result<()> {
    let folder = Folder::lent(dir, export, "unanswered-link")?;
    let path = folder.here.join(LOST);
    folder.unanswered(
        || std::os::unix::fs::symlink("the-text", &path),
        |there| there.join(LOST).is_symlink(),
    )?;
    let held = rustix::fs::open(&path, OFlags::PATH | OFlags::NOFOLLOW, Mode::empty())?;
    folder.killed()?;
    let text = rustix::fs::readlinkat(&held, "", Vec::new())
        .map_err(|e| io::Error::other(format!("readlink: {e}")))?;
    check(|| format!("reads {text:?}"), text.as_bytes() == b"the-text")
}

/// The successor's create is on its way again, its answer kept back: the
/// folder is not listed from the server before the handle is here.
fn resent(dir: &Path, export: &Path) -> io::Result<()> {
    let folder = Folder::lent(dir, export, "unanswered-resent")?;
    let path = folder.here.join(LOST);
    let open = folder.unanswered(
        || File::create_new(&path),
        |there| there.join(LOST).exists(),
    )?;
    let held = dir.join("held");
    signal(&fs::read_to_string(dir.join("pid-r"))?, Signal::KILL)?;
    fs::remove_file(&held)?;
    fs::write(dir.join("lose"), LOST)?;
    until("the create sent again", || held.exists())?;
    let here = folder.here.clone();
    let listing = thread::spawn(move || -> io::Result<Vec<u64>> {
        let found = fs::read_dir(here)?.filter_map(Result::ok);
        Ok(found
            .filter(|e| e.file_name() == LOST)
            .map(|e| e.ino())
            .collect())
    });
    thread::sleep(Duration::from_secs(2));
    let early = listing.is_finished();
    fs::remove_file(&held)?;
    let listed = joined("the listing", listing)?;
    let made = open.metadata()?.ino();
    check(
        || {
            format!(
                "listed {listed:x?} {}, made as {made:#x}",
                if early { "early" } else { "after" }
            )
        },
        !early && listed == [made],
    )
}

pub(crate) fn run(dir: &Path, export: &Path) -> io::Result<()> {
    let mut wrong = Vec::new();
    for (name, case) in [
        ("file", file as fn(&Path, &Path) -> io::Result<()>),
        ("folder", folder),
        ("link", link),
        ("resent", resent),
    ] {
        let (dir, export) = (dir.to_owned(), export.to_owned());
        match joined(name, thread::spawn(move || case(&dir, &export))) {
            Ok(()) => println!("LENT unanswered create, {name}: as before"),
            Err(e) => {
                println!("LENT unanswered create, {name}: {e}");
                wrong.push(name);
            }
        }
    }
    check(
        || format!("wrong after a lost answer: {wrong:?}"),
        wrong.is_empty(),
    )
}
