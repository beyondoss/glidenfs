//! The mounted folder against the server binary: programs change files while
//! the worker is killed again and again, and what they were told is what the
//! mount shows and what the server's disk holds. A change run twice would
//! fail its program (the name is there already, or gone) or write bytes the
//! model does not have.
//!
//! One process per role, all this binary: it runs itself under `sudo -n` as
//! the parent that serves and mounts; the parent runs it as each worker and as
//! the program on the mount, because a worker's `exec` would close a file that
//! the parent held there.
//!
//! In a guest made by `mounted-guest.sh` real programs then work on the mount,
//! the worker killed as before.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "client/counts.rs"]
mod counts;
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "../../client/tests/guest/mod.rs"]
mod guest;
#[path = "wirefx/port.rs"]
mod port;
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "client/server.rs"]
mod server;

#[path = "../../client/tests/manager/mod.rs"]
mod manager;
use glidenfs_client::{fuse, mount, mounts, nfs::Route, probe, service::Store};
use server::Server;
use std::sync::{Mutex, Once, OnceLock, PoisonError};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    net::SocketAddr,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const ROLE: &str = "GNFS_MOUNTED_ROLE";
const DIR: &str = "GNFS_MOUNTED_DIR";
const SERVER: &str = "GNFS_MOUNTED_SERVER";
const SECONDS: &str = "GNFS_MOUNTED_SECONDS";
/// Longer than a worker must have served to count as one that worked: from
/// its first reply, not from its start.
const BETWEEN_KILLS: Duration = Duration::from_millis(1300);
/// The real programs' script, there only in the guest.
const WORK: &str = "/srv/work.sh";

fn check(what: impl FnOnce() -> String, held: bool) -> io::Result<()> {
    held.then_some(()).ok_or_else(|| io::Error::other(what()))
}

/// What the program was told is there, by path below the mount.
#[derive(Debug, Eq, PartialEq)]
enum Node {
    Folder,
    File(Vec<u8>),
    Link(PathBuf),
}

type Tree = BTreeMap<PathBuf, Node>;

fn walk(root: &Path, below: &Path, into: &mut Tree) -> io::Result<()> {
    let at = |path: &Path, e: io::Error| io::Error::other(format!("{}: {e}", path.display()));
    for entry in fs::read_dir(root.join(below)).map_err(|e| at(below, e))? {
        let entry = entry.map_err(|e| at(below, e))?;
        let path = below.join(entry.file_name());
        let kind = entry.file_type().map_err(|e| at(&path, e))?;
        let node = if kind.is_dir() {
            walk(root, &path, into)?;
            Node::Folder
        } else if kind.is_symlink() {
            Node::Link(fs::read_link(entry.path()).map_err(|e| at(&path, e))?)
        } else {
            Node::File(fs::read(entry.path()).map_err(|e| at(&path, e))?)
        };
        check(|| format!("{} is listed twice", path.display()), {
            into.insert(path.clone(), node).is_none()
        })?;
    }
    Ok(())
}

/// `left` is how many hidden staged names `root` may hold: a server killed
/// between making an object under one and renaming it leaves it there.
fn same(what: &str, root: &Path, model: &Tree, mut left: usize) -> io::Result<()> {
    let mut found = Tree::new();
    walk(root, Path::new(""), &mut found).map_err(|e| io::Error::other(format!("{what}: {e}")))?;
    found.retain(|path, _| {
        let name = path.file_name().and_then(|n| n.to_str());
        let staged = left > 0 && name.is_some_and(|n| n.starts_with(".glidenfs-new-"));
        left -= usize::from(staged);
        !staged
    });
    for (path, node) in model {
        check(
            || format!("{what}: {} is not as written", path.display()),
            found.get(path) == Some(node),
        )?;
    }
    check(
        || {
            let extra: Vec<_> = found.keys().filter(|k| !model.contains_key(*k)).collect();
            format!("{what}: not written by anyone: {extra:?}")
        },
        found.len() == model.len(),
    )
}

/// A seeded sequence of numbers (xorshift).
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n.max(1) as u64).unwrap_or(0)
    }

    fn bytes(&mut self) -> Vec<u8> {
        let most = if self.below(20) == 0 { 3 << 20 } else { 5000 };
        let length = 1 + self.below(most);
        let first = self.below(251);
        (0..length)
            .map(|i| u8::try_from((first + i) % 251).unwrap_or(0))
            .collect()
    }
}

/// A file held open from one step to the next; no path once it is unlinked.
struct Held {
    path: Option<PathBuf>,
    file: File,
    bytes: Vec<u8>,
}

struct Program {
    mount: PathBuf,
    model: Tree,
    held: Option<Held>,
    dice: Dice,
    made: u32,
    /// What it did, one line a step, off the mount: read when a run fails.
    steps: File,
    /// Where that and what a wrong read leaves are.
    beside: PathBuf,
}

impl Program {
    fn pick(&mut self, wanted: impl Fn(&Node) -> bool) -> Option<PathBuf> {
        let found: Vec<&PathBuf> = self
            .model
            .iter()
            .filter(|(_, node)| wanted(node))
            .map(|(path, _)| path)
            .collect();
        found
            .get(self.dice.below(found.len()))
            .map(|p| (*p).clone())
    }

    /// A name nothing has, in some folder.
    fn fresh(&mut self) -> PathBuf {
        self.made += 1;
        let folder = match self.dice.below(3) {
            0 => PathBuf::new(),
            _ => self.pick(|n| *n == Node::Folder).unwrap_or_default(),
        };
        folder.join(format!("n{}", self.made))
    }

    fn at(&self, path: &Path) -> PathBuf {
        self.mount.join(path)
    }

    /// What the file at `path` holds now is also what the held one holds.
    fn wrote(&mut self, path: &Path, bytes: Vec<u8>) {
        if let Some(held) = &mut self.held
            && held.path.as_deref() == Some(path)
        {
            held.bytes.clone_from(&bytes);
        }
        self.model.insert(path.to_owned(), Node::File(bytes));
    }

    fn bytes_of(&self, path: &Path) -> Vec<u8> {
        match self.model.get(path) {
            Some(Node::File(bytes)) => bytes.clone(),
            _ => Vec::new(),
        }
    }

    /// The name `path` no longer names what it did.
    fn gone(&mut self, path: &Path) {
        self.model.remove(path);
        if let Some(held) = &mut self.held
            && held.path.as_deref() == Some(path)
        {
            held.path = None;
        }
    }

    fn rename(&mut self) -> io::Result<()> {
        let Some(from) = self.pick(|_| true) else {
            return Ok(());
        };
        let folder = self.model.get(&from) == Some(&Node::Folder);
        // Over a file that is there, or to a new name.
        let over = (!folder && self.dice.below(3) == 0)
            .then(|| self.pick(|n| matches!(n, Node::File(_))))
            .flatten()
            .filter(|to| *to != from);
        let to = over.unwrap_or_else(|| self.fresh());
        if to.starts_with(&from) {
            return Ok(());
        }
        self.say(format_args!("rename {from:?} {to:?}"))?;
        fs::rename(self.at(&from), self.at(&to))?;
        self.gone(&to);
        let moved: Vec<PathBuf> = self
            .model
            .keys()
            .filter(|k| k.starts_with(&from))
            .cloned()
            .collect();
        for old in moved {
            let Ok(rest) = old.strip_prefix(&from) else {
                continue;
            };
            let new = if rest.as_os_str().is_empty() {
                to.clone()
            } else {
                to.join(rest)
            };
            if let Some(node) = self.model.remove(&old) {
                self.model.insert(new.clone(), node);
            }
            if let Some(held) = &mut self.held
                && held.path.as_ref() == Some(&old)
            {
                held.path = Some(new);
            }
        }
        Ok(())
    }

    fn remove(&mut self) -> io::Result<()> {
        let Some(path) = self.pick(|_| true) else {
            return Ok(());
        };
        self.say(format_args!("remove {path:?}"))?;
        if self.model.get(&path) == Some(&Node::Folder) {
            if self
                .model
                .keys()
                .any(|k| k != &path && k.starts_with(&path))
            {
                return Ok(());
            }
            fs::remove_dir(self.at(&path))?;
        } else {
            fs::remove_file(self.at(&path))?;
        }
        self.gone(&path);
        Ok(())
    }

    fn holding(&mut self) -> io::Result<()> {
        let Some(mut held) = self.held.take() else {
            let Some(path) = self.pick(|n| matches!(n, Node::File(_))) else {
                return Ok(());
            };
            self.say(format_args!("hold {path:?}"))?;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(self.at(&path))?;
            let bytes = self.bytes_of(&path);
            self.held = Some(Held {
                path: Some(path),
                file,
                bytes,
            });
            return Ok(());
        };
        if self.dice.below(8) == 0 {
            return Ok(());
        }
        let more = self.dice.bytes();
        let at = self.dice.below(held.bytes.len() + 1);
        self.say(format_args!(
            "write held {:?} at {at} {}",
            held.path,
            more.len()
        ))?;
        held.file.write_all_at(&more, at as u64)?;
        let end = at + more.len();
        held.bytes.resize(held.bytes.len().max(end), 0);
        if let Some(part) = held.bytes.get_mut(at..end) {
            part.copy_from_slice(&more);
        }
        let mut read = vec![0; held.bytes.len()];
        held.file.read_exact_at(&mut read, 0)?;
        if read != held.bytes {
            let path = held.path.clone();
            return Err(self.otherwise("the held file", path.as_deref(), &read, &held.bytes));
        }
        if let Some(path) = &held.path {
            self.model
                .insert(path.clone(), Node::File(held.bytes.clone()));
        }
        self.held = Some(held);
        Ok(())
    }

    /// Keep what was read, what was written, what the server's disk has and
    /// what a second read says with the guest's cached pages dropped.
    fn otherwise(&self, what: &str, path: Option<&Path>, read: &[u8], written: &[u8]) -> io::Error {
        let at = read.iter().zip(written).position(|(a, b)| a != b);
        let mut said = format!(
            "{what} reads otherwise: {} bytes, {} written, first other at {at:?}",
            read.len(),
            written.len()
        );
        let kept = |name: &str, bytes: &[u8]| fs::write(self.beside.join(name), bytes);
        let after = || -> io::Result<String> {
            kept("read.bin", read)?;
            kept("written.bin", written)?;
            let Some(path) = path else {
                return Ok("; no name".into());
            };
            let export = PathBuf::from(fs::read_to_string(self.beside.join("export"))?);
            let work = self.mount.file_name().unwrap_or_default();
            let there = fs::read(export.join("v000").join(work).join(path))?;
            kept("server.bin", &there)?;
            let file = File::open(self.at(path))?;
            rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed)?;
            let mut again = Vec::new();
            (&file).read_to_end(&mut again)?;
            kept("again.bin", &again)?;
            Ok(format!(
                "; server {} bytes, as written {}; read again {} bytes, as written {}, ino {}",
                there.len(),
                there == written,
                again.len(),
                again == written,
                std::os::unix::fs::MetadataExt::ino(&file.metadata()?),
            ))
        };
        match after() {
            Ok(more) => said.push_str(&more),
            Err(e) => said.push_str(&format!("; then {e}")),
        }
        io::Error::other(said)
    }

    fn say(&mut self, what: std::fmt::Arguments<'_>) -> io::Result<()> {
        writeln!(self.steps, "{what}")
    }

    fn step(&mut self) -> io::Result<()> {
        match self.dice.below(12) {
            0 => {
                let path = self.fresh();
                self.say(format_args!("mkdir {path:?}"))?;
                fs::create_dir(self.at(&path))?;
                self.model.insert(path, Node::Folder);
            }
            1 => {
                let (path, bytes) = (self.fresh(), self.dice.bytes());
                self.say(format_args!("create {path:?} {}", bytes.len()))?;
                let mut file = File::create_new(self.at(&path))?;
                file.write_all(&bytes)?;
                if self.dice.below(4) == 0 {
                    file.sync_all()?;
                }
                self.wrote(&path, bytes);
            }
            2 => {
                if let Some(path) = self.pick(|n| matches!(n, Node::File(_))) {
                    let more = self.dice.bytes();
                    self.say(format_args!("append {path:?} {}", more.len()))?;
                    let file = OpenOptions::new().append(true).open(self.at(&path));
                    file?.write_all(&more)?;
                    let mut bytes = self.bytes_of(&path);
                    bytes.extend(more);
                    self.wrote(&path, bytes);
                }
            }
            3 => {
                if let Some(path) = self.pick(|n| matches!(n, Node::File(_))) {
                    let mut bytes = self.bytes_of(&path);
                    let length = self.dice.below(bytes.len() + 100);
                    self.say(format_args!("truncate {path:?} {length}"))?;
                    let file = OpenOptions::new().write(true).open(self.at(&path))?;
                    file.set_len(length as u64)?;
                    bytes.resize(length, 0);
                    self.wrote(&path, bytes);
                }
            }
            4 => self.rename()?,
            5 => self.remove()?,
            6 => {
                let (path, to) = (self.fresh(), PathBuf::from(format!("t{}", self.made)));
                self.say(format_args!("symlink {path:?}"))?;
                std::os::unix::fs::symlink(&to, self.at(&path))?;
                self.model.insert(path, Node::Link(to));
            }
            7 | 8 => self.holding()?,
            9 => {
                if let Some(path) = self.pick(|n| matches!(n, Node::File(_))) {
                    let mut read = Vec::new();
                    self.say(format_args!("read {path:?}"))?;
                    File::open(self.at(&path))?.read_to_end(&mut read)?;
                    let written = self.bytes_of(&path);
                    if read != written {
                        let what = path.display().to_string();
                        return Err(self.otherwise(&what, Some(&path), &read, &written));
                    }
                }
            }
            10 => {
                if let Some(path) = self.pick(|_| true) {
                    self.say(format_args!("stat {path:?}"))?;
                    let found = fs::symlink_metadata(self.at(&path))?;
                    let right = match self.model.get(&path) {
                        Some(Node::File(bytes)) => found.len() == bytes.len() as u64,
                        Some(Node::Folder) => found.is_dir(),
                        Some(Node::Link(_)) => found.is_symlink(),
                        None => false,
                    };
                    check(|| format!("stat of {}: {found:?}", path.display()), right)?;
                }
            }
            _ => {
                // Kept small: every file is read at the end.
                if self.model.len() > 60 {
                    self.remove()?;
                }
            }
        }
        Ok(())
    }
}

/// The program on the mount, then the same tree asked of the server's disk.
fn program(dir: &Path, seconds: u64) -> io::Result<()> {
    let work = PathBuf::from(format!("w{seconds}"));
    let mount = dir.join("mnt").join(&work);
    // A run before this one, of the same length, left its tree.
    if mount.exists() {
        fs::remove_dir_all(&mount)?;
    }
    fs::create_dir(&mount)?;
    let seed = 0x9e37_79b9_7f4a_7c15 ^ seconds;
    let mut program = Program {
        mount,
        model: Tree::new(),
        held: None,
        beside: dir.to_owned(),
        dice: Dice(seed),
        made: 0,
        steps: OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("steps"))?,
    };
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut steps = 0_u32;
    while Instant::now() < deadline {
        program
            .step()
            .map_err(|e| io::Error::other(format!("step {steps}: {e}")))?;
        steps += 1;
    }
    program.held = None;
    same("the mount", &program.mount, &program.model, 0)?;
    // What was answered from the lent folder is at the server once fsync says so.
    File::open(&program.mount)?.sync_all()?;
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?);
    same(
        "the server",
        &export.join("v000").join(&work),
        &program.model,
        usize::from(std::env::var_os(SERVER_KILLED).is_some()),
    )?;
    println!(
        "MOUNTED seed {seed:#x}, {steps} steps, {} names at the end",
        program.model.len()
    );
    Ok(())
}

fn again(role: &str) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env(ROLE, role);
    Ok(command)
}

/// Where this worker counts what it asked of the server.
static COUNTED: OnceLock<PathBuf> = OnceLock::new();

/// Set for the program under which the server is killed, once.
const SERVER_KILLED: &str = "GNFS_SERVER_KILLED";

/// Once this worker has replied to anything.
static SERVED: Once = Once::new();

/// Write down that this worker serves; since when, the file's time says.
fn say_served(dir: &Path) {
    let staged = dir.join("served.new");
    let written = fs::write(&staged, std::process::id().to_string())
        .and_then(|()| fs::rename(&staged, dir.join("served")));
    if let Err(e) = written {
        eprintln!("the worker could not say that it serves: {e}");
    }
}

/// The running worker's id, once it has served for [`BETWEEN_KILLS`].
fn served_long(dir: &Path) -> io::Result<Option<String>> {
    let served = dir.join("served");
    let pid = match fs::read_to_string(&served) {
        Ok(pid) => pid,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let since = fs::metadata(&served)?.modified()?.elapsed();
    let long = since.is_ok_and(|since| since >= BETWEEN_KILLS);
    Ok((long && fs::read_to_string(dir.join("pid"))? == pid).then_some(pid))
}

fn worker(dir: &Path) -> io::Result<()> {
    let _first = COUNTED.set(dir.to_path_buf());
    probe::watch(|point, _| {
        if let Some(dir) = COUNTED.get() {
            counts::note(dir, "mnt", point);
            if point == probe::Point::Replied {
                SERVED.call_once(|| say_served(dir));
            }
        }
    });
    let server: SocketAddr = std::env::var(SERVER)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mounts = mounts::Mounts::new(Store::from_env())?;
    mounts.adopt()?;
    mounts.add(mounts::Spec {
        target: dir.join("mnt"),
        settings: mount::Settings {
            route: Route {
                server,
                privileged_port: false,
                stall: Duration::from_secs(20),
            },
            folder: vec![b"v000".to_vec()],
            ring: dir.join("ring"),
            patience: Duration::from_secs(120),
            boot_id: mount::BOOT_ID.into(),
            snapshots: mount::Snapshots::Never,
        },
    })?;
    // Only now: who reads it looks at the mount.
    fs::write(dir.join("pid.new"), std::process::id().to_string())?;
    fs::rename(dir.join("pid.new"), dir.join("pid"))?;
    mounts.wait(false)
}

/// Run `command` on the mount, killing the worker all along if asked: how
/// often it was killed.
fn run(dir: &Path, mut command: Command, limit: Duration, kill: bool) -> io::Result<u32> {
    let mut child: Child = command.spawn()?;
    let began = Instant::now();
    let (mut kills, mut last, mut at) = (0, String::new(), Instant::now());
    // The longest from one kill to the next: the successor's start, its first
    // reply and the wait after it.
    let mut slowest = Duration::ZERO;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if began.elapsed() > limit {
            stacks(dir, child.id())?;
            child.kill()?;
            return Err(io::Error::other("the program hangs"));
        }
        thread::sleep(Duration::from_millis(10));
        if !kill {
            continue;
        }
        let Some(pid) = served_long(dir)?.filter(|pid| *pid != last) else {
            continue;
        };
        let found = pid.parse().ok().and_then(rustix::process::Pid::from_raw);
        rustix::process::kill_process(
            found.ok_or(io::ErrorKind::InvalidData)?,
            rustix::process::Signal::KILL,
        )?;
        if kills > 0 {
            slowest = slowest.max(at.elapsed());
        }
        (kills, last, at) = (kills + 1, pid, Instant::now());
    };
    println!("MOUNTED slowest from a kill to the next {slowest:?}");
    println!("MOUNTED kills={kills}");
    check(|| format!("the program ended: {status}"), status.success())?;
    Ok(kills)
}

/// Where each thread of the program and of the worker is.
fn stacks(dir: &Path, program: u32) -> io::Result<()> {
    let mut all = String::new();
    for pid in [program.to_string(), fs::read_to_string(dir.join("pid"))?] {
        for task in fs::read_dir(format!("/proc/{pid}/task"))? {
            let task = task?.path();
            all.push_str(&format!("== {pid} {}\n", task.display()));
            for part in ["comm", "syscall", "stack"] {
                // A thread may end while it is looked at.
                all.push_str(&fs::read_to_string(task.join(part)).unwrap_or_default());
            }
        }
    }
    fs::write(dir.join("stuck"), all)
}

/// The memory each mount keeps across its workers: the requests, the holder's
/// state and the client's slots. The ring is a folder beside it.
static MEMORY: Mutex<Vec<(PathBuf, File)>> = Mutex::new(Vec::new());

/// Keep what a failed run leaves, before its mounts are gone.
fn evidence(server: &Path) -> io::Result<()> {
    for (dir, memory) in &*MEMORY.lock().unwrap_or_else(PoisonError::into_inner) {
        let from = format!("/proc/{}/fd/{}", std::process::id(), memory.as_raw_fd());
        let to = dir.join("memory.img");
        Command::new("cp")
            .arg("--sparse=always")
            .arg(from)
            .arg(to)
            .status()?;
    }
    let kept = server.with_extension("mount").join("server");
    fs::create_dir_all(&kept)?;
    Command::new("cp")
        .args(["-a", "--sparse=always"])
        .arg(server.join("v000"))
        .arg(kept.join("tree"))
        .status()?;
    Command::new("find")
        .arg(server)
        .args(["(", "-name", "ownership", "-o", "-name", "mark-*", ")"])
        .args(["-exec", "cp", "--parents", "{}"])
        .arg(&kept)
        .arg(";")
        .status()?;
    Command::new("cp")
        .arg("-a")
        .arg(server.join("v000"))
        .arg(&kept)
        .status()?;
    Ok(())
}

/// The end of what each mount's workers said, and where the threads of a
/// program that hung stood: a full run keeps only this output.
fn said_at_end(dir: &Path) {
    for file in [dir.join("said"), dir.join("other/said"), dir.join("stuck")] {
        // One that was never written has nothing to say.
        let Ok(said) = fs::read(&file) else {
            continue;
        };
        let said = String::from_utf8_lossy(&said);
        let lines: Vec<&str> = said.lines().collect();
        println!("MOUNTED end of {}:", file.display());
        for line in lines.iter().skip(lines.len().saturating_sub(200)) {
            println!("{line}");
        }
    }
}

/// What a sandbox user with one group may and may not do in a folder, one line
/// a call. `$u` runs a command as that user.
const PERMISSIONS: &str = r#"
exec 2>&1
umask 022
u="setpriv --reuid=1000 --regid=1000 --groups=2000 --"
t() { echo "== $*"; $u sh -c "$*" || echo "status $?"; }
mkdir closed open grp sticky sgid
chmod 700 closed; chmod 777 open; chgrp 2000 grp; chmod 770 grp
chmod 1777 sticky; chgrp 2000 sgid; chmod 2775 sgid
for f in secret group pub open/rootfile sticky/rootfile; do echo data >$f; done
chmod 600 secret; chgrp 2000 group; chmod 640 group; chmod 666 sticky/rootfile
t 'cat secret'
t 'cat group pub'
t 'echo more >>pub'
t 'echo more >>group'
t 'touch closed/x'
t 'ls closed'
t 'echo mine >grp/mine; cat grp/mine'
t 'echo mine >open/mine'
t 'rm -f open/rootfile; ls open'
t 'rm -f sticky/rootfile'
t 'mv sticky/rootfile sticky/moved'
t 'chmod 600 pub'
t 'chown 1000 pub'
t 'chgrp 3000 open/mine'
t 'chgrp 2000 open/mine'
t 'chmod 2710 open/mine; stat -c %A open/mine'
t 'ln secret open/linked'
t 'echo >sgid/new; mkdir sgid/made; stat -c "%A %g %n" sgid/new sgid/made'
t 'truncate -s 0 group'
t 'touch pub'
t 'touch -d @0 pub'
t 'ln -s gone open/s; cat open/s'
t 'mkdir pub/x'
t 'rmdir grp'
t "cat $(printf 'n%.0s' $(seq 256))"
find . | LC_ALL=C sort | xargs stat -c '%A %u %g %h %n'
"#;

fn permissions_in(folder: &Path) -> io::Result<String> {
    fs::create_dir(folder)?;
    let out = Command::new("sh")
        .args(["-c", PERMISSIONS])
        .current_dir(folder)
        .output()?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// A user gets in the lent folder exactly what the server's own file system,
/// which checks a plain request, gives that user.
fn permissions(dir: &Path) -> io::Result<()> {
    let lent = permissions_in(&dir.join("mnt").join("permissions"))?;
    let server = permissions_in(&dir.join("plain"))?;
    check(
        || format!("in the lent folder:\n{lent}\nat the server:\n{server}"),
        lent == server && lent.contains("Permission denied"),
    )
}

/// A write takes the set-id bits from a file, unless its program has
/// `CAP_FSETID`. `stat -c %A` asks the kernel for the mode alone, which it may
/// answer from what it was told before the write. `$1`: who writes.
const SET_ID: &str = r#"
exec 2>&1
umask 022
u="setpriv --reuid=1000 --regid=1000 --clear-groups --"
w() {
  printf a >f; chown 1000:1000 f; chmod $2 f
  before=$(stat -c %A f)
  $1 dd if=/dev/zero of=f bs=4096 count=1 $3 conv=notrunc status=none || echo "status $?"
  after=$(stat -c %A f)
  echo "$2 $3 $before -> $after, $(stat -c '%a %s' f)"
  mv f "left-$2-$3"
}
for how in oflag=direct iflag=fullblock; do
  for mode in 6644 6755; do
    case $0 in
      user) w "$u" $mode $how ;;
      root) w "" $mode $how ;;
    esac
  done
done
"#;

const USER_WRITES: &str = "\
6644 oflag=direct -rwSr-Sr-- -> -rw-r-Sr--, 2644 4096
6755 oflag=direct -rwsr-sr-x -> -rwxr-xr-x, 755 4096
6644 iflag=fullblock -rwSr-Sr-- -> -rw-r-Sr--, 2644 4096
6755 iflag=fullblock -rwsr-sr-x -> -rwxr-xr-x, 755 4096
";

const ROOT_WRITES: &str = "\
6644 oflag=direct -rwSr-Sr-- -> -rwSr-Sr--, 6644 4096
6755 oflag=direct -rwsr-sr-x -> -rwsr-sr-x, 6755 4096
6644 iflag=fullblock -rwSr-Sr-- -> -rwSr-Sr--, 6644 4096
6755 iflag=fullblock -rwsr-sr-x -> -rwsr-sr-x, 6755 4096
";

fn set_id_in(folder: &Path, who: &str, expected: &str) -> io::Result<()> {
    fs::create_dir_all(folder)?;
    fs::set_permissions(folder, Permissions::from_mode(0o755))?;
    let out = Command::new("sh")
        .args(["-c", SET_ID, who])
        .current_dir(folder)
        .output()?;
    let said = String::from_utf8_lossy(&out.stdout);
    check(
        || format!("{who} writing in {}:\n{said}", folder.display()),
        said == expected,
    )
}

/// On the server's own file system, in the lent folder, and through a server
/// that lends nothing, where the server's write takes the bits.
fn set_id(dir: &Path, export: &Path) -> io::Result<()> {
    let lent = dir.join("mnt");
    let before = counts::read(dir, "mnt")?;
    for (who, expected) in [("user", USER_WRITES), ("root", ROOT_WRITES)] {
        set_id_in(&dir.join(format!("plain-{who}")), who, expected)?;
        set_id_in(&lent.join(format!("setid-{who}")), who, expected)?;
    }
    check(
        || "set-id: the folder was not lent".into(),
        counts::read(dir, "mnt")?.0 > before.0,
    )?;
    File::open(lent.join("setid-user"))?.sync_all()?;
    let at_server = export.join("v000/setid-user/left-6644-oflag=direct");
    let mode = fs::metadata(at_server)?.mode() & 0o7777;
    check(|| format!("the server holds {mode:o}"), mode == 0o2644)?;
    // Root's write keeps them at the server too. This fixture's server is not
    // confined; `volume::disk::entry` holds a confined one to it.
    File::open(lent.join("setid-root"))?.sync_all()?;
    let at_server = export.join("v000/setid-root/left-6644-oflag=direct");
    let mode = fs::metadata(at_server)?.mode() & 0o7777;
    check(
        || format!("the server holds {mode:o} after root's write"),
        mode == 0o6644,
    )?;

    let server = Server::without_fsetid("mounted-setid")?;
    let other = server.root().with_extension("mount");
    let target = other.join("mnt");
    let supervisor = mounted(&other, &target, server.address())?;
    let result = set_id_in(&target.join("setid"), "user", USER_WRITES)
        .and_then(|()| cut_by_another(&target.join("cut")));
    unmounted(&target, supervisor)?;
    result
}

/// A truncation, then a write, by one who does not own the file takes its
/// set-id bits and is not refused.
fn cut_by_another(folder: &Path) -> io::Result<()> {
    const CUT: &str = r#"
exec 2>&1
u="setpriv --reuid=1000 --regid=1000 --clear-groups --"
for how in cut write; do
  printf a >f; chmod 6777 f
  case $how in
    cut) $u truncate -s 0 f || echo "status $?" ;;
    write) $u dd if=/dev/zero of=f bs=1 count=1 conv=notrunc status=none || echo "status $?" ;;
  esac
  stat -c %a f
done
"#;
    fs::create_dir_all(folder)?;
    fs::set_permissions(folder, Permissions::from_mode(0o755))?;
    let out = Command::new("sh")
        .args(["-c", CUT])
        .current_dir(folder)
        .output()?;
    let said = String::from_utf8_lossy(&out.stdout);
    check(
        || format!("another's cut and write:\n{said}"),
        said == "777\n777\n",
    )
}

/// The model's program for `seconds`, then the real ones where they are.
fn programs(dir: &Path, server: &mut Server) -> io::Result<()> {
    let (export, address) = (server.root().to_owned(), server.address());
    let export = export.as_path();
    let model = |seconds: u64, kill, server_killed: bool| {
        let mut command = again("program")?;
        if server_killed {
            command.env(SERVER_KILLED, "1");
        }
        command.env(DIR, dir).env(SECONDS, seconds.to_string());
        let before = counts::read(dir, "mnt")?;
        let kills = run(dir, command, Duration::from_secs(seconds + 120), kill)?;
        let after = counts::read(dir, "mnt")?;
        let (applied, plain) = (after.0 - before.0, after.1 - before.1);
        println!("MOUNTED {applied} APPLY answers, {plain} plain changes");
        check(|| "no APPLY: the folder was never lent".into(), applied > 0)?;
        check(|| format!("only {kills} kills"), !kill || kills >= 10)
    };
    model(15, false, false)?;
    permissions(dir)?;
    set_id(dir, export)?;
    model(40, true, false)?;
    // The server dies and comes back under the program: what was answered from
    // the lent folder is there all the same.
    thread::scope(|scope| {
        let restarted = scope.spawn(|| {
            thread::sleep(Duration::from_secs(5));
            let before = server.processes()?;
            server.kill()?;
            server.restart()?;
            let after = server.processes()?;
            println!("MOUNTED server processes {before:?} before, {after:?} after");
            check(
                || "the server is not one process, a new one after the restart".into(),
                before.len() == 1 && after.len() == 1 && before != after,
            )
        });
        model(20, false, true)?;
        restarted
            .join()
            .map_err(|_| io::Error::other("the restart panicked"))?
    })?;
    // Last: a folder taken back is not lent again for half a minute.
    taken_back(dir, address, 10)?;
    if !Path::new(WORK).exists() {
        return Ok(());
    }
    for (name, kill) in [("plain", false), ("killed", true)] {
        let mut command = Command::new("sh");
        command.arg(WORK).arg(dir.join("mnt").join(name));
        command.arg(export.join("v000").join(name));
        let began = Instant::now();
        let kills = run(dir, command, Duration::from_secs(900), kill)?;
        check(|| "no worker was killed".into(), !kill || kills >= 1)?;
        println!("MOUNTED real programs, {name}: {:?}", began.elapsed());
    }
    Ok(())
}

type Supervised = thread::JoinHandle<io::Result<()>>;

/// Mount at `target` with a worker that keeps what it has under `dir`.
fn mounted(dir: &Path, target: &Path, address: SocketAddr) -> io::Result<Supervised> {
    fs::create_dir_all(target)?;
    let supervisor = {
        let dir = dir.to_owned();
        thread::spawn(move || {
            let said = OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("said"))?;
            let mut seen = false;
            manager::keep_running(
                &dir,
                || {
                    let mut command = again("worker")?;
                    command.env(DIR, &dir).env(SERVER, address.to_string());
                    Ok((command, Some(said.try_clone()?)))
                },
                |kept| {
                    let memory = kept.iter().find(|(n, _)| n.ends_with("-memory"));
                    let file = memory.and_then(|(_, fd)| fd.try_clone().ok());
                    if let (false, Some(memory)) = (seen, file) {
                        seen = true;
                        MEMORY
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push((dir.clone(), memory.into()));
                    }
                },
            )
        })
    };
    let began = Instant::now();
    while !dir.join("pid").exists() {
        check(
            || "no worker".into(),
            began.elapsed() < Duration::from_secs(30) && !supervisor.is_finished(),
        )?;
        thread::sleep(Duration::from_millis(20));
    }
    Ok(supervisor)
}

fn unmounted(target: &Path, supervisor: Supervised) -> io::Result<()> {
    fuse::detach(target)?;
    supervisor
        .join()
        .map_err(|_| io::Error::other("the manager panicked"))?
}

/// The model's program for `seconds` while a second mount reads its folder all
/// along, which takes it back from the first again and again.
fn taken_back(dir: &Path, address: SocketAddr, seconds: u64) -> io::Result<()> {
    let other = dir.join("other");
    // Whichever of the two is lent the folder first, the other's use of it
    // takes it back.
    let asked_back = || {
        let mut times = 0;
        for said in [dir.join("said"), other.join("said")] {
            match fs::read_to_string(said) {
                Ok(said) => times += said.matches("is asked back").count(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(times)
    };
    let before = asked_back()?;
    let target = other.join("mnt");
    let supervisor = mounted(&other, &target, address)?;
    let work = target.join(format!("w{seconds}"));
    let stop = AtomicBool::new(false);
    let result = thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                // What it finds is moving under it: only the reading matters.
                drop(walk(&work, Path::new(""), &mut Tree::new()));
                thread::sleep(Duration::from_millis(700));
            }
        });
        // The folder may not be lent yet: after a restart, and for half a
        // minute after a take back. Run until one is seen.
        let began = Instant::now();
        let result = (|| {
            loop {
                let mut command = again("program")?;
                command.env(DIR, dir).env(SECONDS, seconds.to_string());
                run(dir, command, Duration::from_secs(seconds + 180), false)?;
                if asked_back()? > before {
                    return Ok(());
                }
                check(
                    || "nothing was taken back".into(),
                    began.elapsed() < Duration::from_secs(90),
                )?;
            }
        })();
        stop.store(true, Ordering::Relaxed);
        result
    });
    unmounted(&target, supervisor)?;
    result
}

fn parent() -> io::Result<()> {
    let mut server = Server::lending("mounted")?;
    let dir = server.root().with_extension("mount");
    let target = dir.join("mnt");
    fs::create_dir_all(&target)?;
    fs::write(
        dir.join("export"),
        server.root().as_os_str().as_encoded_bytes(),
    )?;
    let address = server.address();
    let supervisor = mounted(&dir, &target, address)?;
    let result = programs(&dir, &mut server);
    if result.is_err() {
        println!("MOUNTED evidence {}", dir.display());
        said_at_end(&dir);
        evidence(server.root())?;
    }
    let ended = unmounted(&target, supervisor);
    result?;
    ended?;
    let said = fs::read_to_string(dir.join("said"))?;
    check(
        || format!("no folder was lent; the workers said: {said}"),
        said.contains("lent: grant"),
    )?;
    fs::remove_dir_all(&dir)
}

fn main() -> io::Result<()> {
    // No named tests: a runner that lists finds none, and nothing runs.
    if std::env::args().any(|arg| arg == "--list") {
        return Ok(());
    }
    let dir = || {
        std::env::var_os(DIR)
            .map(PathBuf::from)
            .ok_or(io::ErrorKind::NotFound)
    };
    match std::env::var(ROLE).as_deref() {
        Ok("worker") => worker(&dir()?),
        Ok("program") => {
            let seconds = std::env::var(SECONDS).ok().and_then(|s| s.parse().ok());
            program(&dir()?, seconds.ok_or(io::ErrorKind::InvalidInput)?)
        }
        Ok("parent") => parent(),
        // The server listens on the loopback, which a bare guest leaves down.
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
            .filter_map(|name| Some(format!("{name}={}", std::env::var(name).ok()?)));
            let status = Command::new("sudo")
                .args(["-n", "env", &format!("{ROLE}=parent")])
                .args(kept)
                .arg(std::env::current_exe()?)
                .status()?;
            check(|| format!("the parent failed: {status}"), status.success())
        }
    }
}
