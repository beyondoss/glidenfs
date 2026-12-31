//! Each request the client reads, sent by a real kernel through a real mount:
//! the server writes down what it read, and the program that made the calls
//! checks that. The replies are checked by what the calls return.
//!
//! Roles of this binary as in `restart.rs`: run under `sudo -n` it mounts,
//! starts a server and makes the calls.
#![allow(clippy::disallowed_methods, reason = "a test may panic")]
#[allow(dead_code, reason = "each test uses what it needs")]
mod guest;
use glidenfs_client::fuse::{
    self, Call, Config, Filesystem, Lock, LockKind, Request, flag,
    reply::{self, Dirents, Space, Stat},
};
use glidenfs_wire::attr::Time;
use rustix::{
    fs::{CWD, FallocateFlags, FileType, FlockOperation, Mode, RenameFlags, SeekFrom, XattrFlags},
    io::Errno,
};
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

const CONFIG: Config = Config {
    slots: 4,
    max_write: 1 << 20,
    flags: flag::POSIX_LOCKS | flag::FLOCK_LOCKS,
};
const ROLE: &str = "GNFS_FUSE_ROLE";
const LOG: &str = "GNFS_FUSE_LOG";

/// A file system of one folder: a name's first letter says what it is, `f` a
/// file, `d` a folder, `l` a symlink; any other name is not there.
struct Recorder {
    log: Mutex<File>,
}

fn node(name: &[u8]) -> Option<u64> {
    match name.first() {
        Some(b'f') => Some(2),
        Some(b'd') => Some(3),
        Some(b'l') => Some(4),
        _ => None,
    }
}

fn attr(node: u64) -> Stat {
    let mode = match node {
        1 | 3 | 6 => 0o040_777,
        4 => 0o120_777,
        _ => 0o100_666,
    };
    Stat {
        ino: node,
        size: 4096,
        blocks: 8,
        times: [(11, 1), (22, 2), (33, 3)].map(|(seconds, nanos)| Time { seconds, nanos }),
        mode,
        nlink: 1,
        ..Stat::default()
    }
}

/// `FOPEN_DIRECT_IO`: every read and write reaches the server.
const DIRECT: u32 = 1;

fn answer(request: Request) {
    let at = request.header().nodeid;
    let Some(call) = request.call() else {
        return request.fail(Errno::NOSYS);
    };
    let entry = |node| reply::entry(node, 0, Duration::ZERO, &attr(node));
    match call {
        // An error number the kernel will not take.
        Call::Lookup { name: b"refused" } => request.fail(Errno::from_raw_os_error(524)),
        Call::Lookup { name } => match node(name) {
            Some(n) => request.reply(&entry(n)),
            None => request.fail(Errno::NOENT),
        },
        // New nodes, of the kind asked for.
        Call::Mkdir { .. } => request.reply(&entry(6)),
        Call::Mknod { mode, .. } => {
            let made = Stat { mode, ..attr(5) };
            request.reply(&reply::entry(5, 0, Duration::ZERO, &made));
        }
        Call::Symlink { .. } => request.reply(&entry(4)),
        Call::Link { node, .. } => request.reply(&entry(node)),
        Call::Getattr { .. } | Call::Setattr { .. } => {
            request.reply(&reply::attributes(Duration::ZERO, &attr(at)));
        }
        Call::Readlink => request.reply(b"over there"),
        Call::Open { .. } => request.reply(&reply::opened(7, DIRECT)),
        Call::Create { .. } => {
            let mut out = entry(2).to_vec();
            out.extend_from_slice(&reply::opened(7, DIRECT));
            request.reply(&out);
        }
        Call::Read { size, .. } => {
            request.reply(&vec![b'r'; usize::try_from(size).unwrap_or(0).min(3)]);
        }
        Call::Write { data, .. } => {
            let taken = u32::try_from(data.len()).unwrap_or(0);
            request.reply(&reply::size(taken));
        }
        Call::Readdir {
            offset, size, plus, ..
        } => {
            let mut listing = Dirents::new(size);
            if offset == 0 {
                listing.push(2, 1, 8, b"f");
            }
            let mut out = Vec::new();
            // READDIRPLUS puts the entry before the name it is of.
            if plus && offset == 0 {
                out.extend_from_slice(&entry(2));
            }
            out.extend_from_slice(listing.bytes());
            request.reply(&out);
        }
        Call::Statfs => request.reply(&reply::statfs(Space {
            blocks: [1000, 600, 500],
            files: [100, 90],
            block: 4096,
        })),
        Call::Getxattr { size: 0, .. } | Call::Listxattr { size: 0 } => {
            request.reply(&reply::size(6));
        }
        Call::Getxattr { .. } => request.reply(b"value!"),
        Call::Listxattr { .. } => request.reply(b"user.\0"),
        Call::Getlk { lock, .. } => request.reply(&reply::lock(Lock {
            kind: LockKind::Write,
            pid: 0,
            ..lock
        })),
        Call::Lseek { offset: from, .. } => request.reply(&(from + 5).to_ne_bytes()),
        Call::CopyFileRange { length, .. } => {
            request.reply(&reply::size(u32::try_from(length).unwrap_or(0)));
        }
        Call::Forget { .. } | Call::BatchForget { .. } => request.done(),
        _ => request.reply(&[]),
    }
}

impl Filesystem for Recorder {
    fn handle(&self, request: Request) {
        if let Some(call) = request.call() {
            let line = format!("{} {call:?}\n", request.header().nodeid);
            let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
            // A lost line fails the check that looks for it.
            let _ = log.write_all(line.as_bytes());
        }
        answer(request);
    }
}

fn server() -> io::Result<()> {
    let device = guest::inherited()?;
    let path = std::env::var_os(LOG).ok_or(io::ErrorKind::NotFound)?;
    let log = Mutex::new(File::create(path)?);
    fuse::serve(&device, CONFIG, Arc::new(Recorder { log }))
}

fn check(what: &str, is: bool) -> io::Result<()> {
    if is {
        return Ok(());
    }
    Err(io::Error::other(what.to_owned()))
}

/// The calls on names.
fn names(mount: &Path) -> io::Result<()> {
    let at = |name: &str| mount.join(name);
    std::fs::create_dir(at("new"))?;
    rustix::fs::mknodat(CWD, at("pipe"), FileType::Fifo, Mode::RUSR, 0)?;
    std::os::unix::fs::symlink("far away", at("sym"))?;
    check(
        "readlink",
        std::fs::read_link(at("l"))? == Path::new("over there"),
    )?;
    std::fs::hard_link(at("f"), at("hard"))?;
    std::fs::rename(at("f"), at("moved"))?;
    rustix::fs::renameat_with(CWD, at("f2"), CWD, at("gone"), RenameFlags::NOREPLACE)?;
    std::fs::remove_file(at("f3"))?;
    std::fs::remove_dir(at("d2"))?;
    let listed: Vec<_> = std::fs::read_dir(mount)?.collect::<io::Result<_>>()?;
    let names: Vec<_> = listed.iter().map(std::fs::DirEntry::file_name).collect();
    check("listing", names == ["f"])?;
    let space = rustix::fs::statvfs(mount)?;
    check(
        "statfs",
        space.f_blocks == 1000 && space.f_bavail == 500 && space.f_ffree == 90,
    )?;
    rustix::fs::setxattr(at("f4"), "user.a", b"12345", XattrFlags::CREATE)?;
    let mut value = [0; 16];
    let got = rustix::fs::getxattr(at("f4"), "user.a", &mut value)?;
    check("getxattr", value.get(..got) == Some(b"value!".as_slice()))?;
    let got = rustix::fs::listxattr(at("f4"), &mut value)?;
    check("listxattr", value.get(..got) == Some(b"user.\0".as_slice()))?;
    rustix::fs::removexattr(at("f4"), "user.a")?;
    let refused = std::fs::metadata(at("refused")).err();
    let answered = refused.and_then(|e| e.raw_os_error());
    check(
        "a refused reply",
        answered == Some(Errno::IO.raw_os_error()),
    )?;
    let attrs = std::fs::metadata(at("f5"))?;
    check("stat", attrs.len() == 4096)?;
    Ok(())
}

/// The calls on an open file.
fn files(mount: &Path) -> io::Result<()> {
    let made = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(mount.join("made"))?;
    drop(made);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(mount.join("f"))?;
    file.write_all_at(b"written", 100)?;
    let mut back = [0; 3];
    file.read_exact_at(&mut back, 200)?;
    check("read", &back == b"rrr")?;
    file.sync_all()?;
    file.sync_data()?;
    file.set_len(12)?;
    rustix::fs::fchmod(&file, Mode::RWXU)?;
    file.set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::new(5, 6))?;
    rustix::fs::fallocate(&file, FallocateFlags::KEEP_SIZE, 8, 16)?;
    let data = rustix::fs::seek(&file, SeekFrom::Data(40))?;
    check("lseek", data == 45)?;
    let other = OpenOptions::new().write(true).open(mount.join("f6"))?;
    let copied = rustix::fs::copy_file_range(&file, Some(&mut 1), &other, Some(&mut 200), 3)?;
    check("copy", copied == 3)?;
    rustix::fs::fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive)?;
    rustix::fs::flock(&file, FlockOperation::LockShared)?;
    Ok(())
}

/// What the server must have read, one fragment of one line each.
const READ: &[&str] = &[
    "1 Lookup { name: [110, 101, 119] }",
    "1 Mkdir { name: [110, 101, 119]",
    "1 Mknod { name: [112, 105, 112, 101]",
    "1 Symlink { name: [115, 121, 109], target: [102, 97, 114, 32, 97, 119, 97, 121] }",
    "4 Readlink",
    "1 Link { node: 2, name: [104, 97, 114, 100] }",
    "1 Rename { name: [102], to: 1, new_name: [109, 111, 118, 101, 100], flags: 0 }",
    "1 Rename { name: [102, 50], to: 1, new_name: [103, 111, 110, 101], flags: 1 }",
    "1 Unlink { name: [102, 51] }",
    "1 Rmdir { name: [100, 50] }",
    "1 Open { directory: true",
    "1 Readdir { handle: 7, offset: 0",
    "1 Release { directory: true, handle: 7, flock: None }",
    "Statfs",
    "2 Setxattr { name: [117, 115, 101, 114, 46, 97], value: [49, 50, 51, 52, 53], flags: 1 }",
    "2 Getxattr { name: [117, 115, 101, 114, 46, 97], size: 16 }",
    "2 Listxattr { size: 16 }",
    "2 Removexattr { name: [117, 115, 101, 114, 46, 97] }",
    "1 Create { name: [109, 97, 100, 101]",
    "2 Write { handle: 7, offset: 100, data: [119, 114, 105, 116, 116, 101, 110], append: false, writeback: false, kill: false, direct: true }",
    "2 Read { handle: 7, offset: 200, size: 3 }",
    "2 Fsync { directory: false, handle: 7, data_only: false }",
    "2 Fsync { directory: false, handle: 7, data_only: true }",
    "size: Some(12)",
    "mode: Some(33216)",
    "modified: Some(Client { time: Time { seconds: 5, nanos: 6 } })",
    "2 Fallocate { handle: 7, offset: 8, length: 16, mode: 1 }",
    "2 Lseek { handle: 7, offset: 40, whence: 3 }",
    "2 CopyFileRange { handle: 7, offset: 1, to: 2, to_handle: 7, to_offset: 200, length: 3 }",
    "kind: Write, pid: ",
    "flock: true",
    "2 Flush { handle: 7",
    "2 Release { directory: false, handle: 7, flock: Some(",
];

fn parent() -> io::Result<()> {
    let dir = PathBuf::from(format!("/tmp/gnfs-calls-{}", std::process::id()));
    let (mount, log) = (dir.join("mnt"), dir.join("log"));
    std::fs::create_dir_all(&mount)?;
    let device = fuse::attach(&mount, CONFIG)?;
    let mut server = Command::new(std::env::current_exe()?);
    server.env(ROLE, "server").env(LOG, &log);
    guest::hand_over(&device, &mut server)?;
    let mut server = server.spawn()?;
    let calls = names(&mount).and_then(|()| files(&mount));
    // A RELEASE follows its `close`: wait for it to be read before the server
    // is killed.
    let began = std::time::Instant::now();
    while began.elapsed() < std::time::Duration::from_secs(10) {
        let read = std::fs::read_to_string(&log)?;
        if READ.iter().all(|line| read.contains(*line)) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    fuse::detach(&mount)?;
    // With every copy of the device closed the mount is gone for good.
    drop(device);
    server.kill()?;
    server.wait()?;
    let read = std::fs::read_to_string(&log)?;
    std::fs::remove_dir_all(&dir)?;
    calls.map_err(|e| io::Error::other(format!("{e}\n{read}")))?;
    let missing: Vec<_> = READ.iter().filter(|line| !read.contains(**line)).collect();
    check(
        &format!("never read: {missing:#?}\n{read}"),
        missing.is_empty(),
    )?;
    println!("FUSE calls: {} requests read as sent", read.lines().count());
    Ok(())
}

fn main() -> io::Result<()> {
    // No named tests: a runner that lists finds none, and nothing runs.
    if std::env::args().any(|arg| arg == "--list") {
        return Ok(());
    }
    match std::env::var(ROLE).as_deref() {
        Ok("server") => server(),
        Ok("parent") => parent(),
        _ => {
            // Fails, never skips, where there is no sudo.
            let status = Command::new("sudo")
                .args(["-n", "env", &format!("{ROLE}=parent")])
                .arg(std::env::current_exe()?)
                .status()?;
            check(&format!("the parent failed: {status}"), status.success())
        }
    }
}
