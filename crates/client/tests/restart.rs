//! The server is killed thousands of times while programs write, read and look
//! names up: no program sees an error or a wrong byte, and nothing hangs.
//! Memory is compacted throughout, which is what
//! turns a kill into EIO when the server's pages can be moved.
//!
//! One process per role, all this binary: it runs itself under `sudo -n` as
//! the parent that mounts, and the parent runs it as each server, handing over
//! the device and the slots as stdin and stdout. No test harness: it would
//! print into the slots.
#![allow(clippy::disallowed_methods, reason = "a test may panic")]
#![allow(clippy::indexing_slicing, reason = "fixed buffers of this test")]
#[allow(dead_code, reason = "each test uses what it needs")]
mod guest;
use glidenfs_client::fuse::{self, Config, Device, Filesystem, Request, flag, opcode};
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const CONFIG: Config = Config {
    slots: 4,
    max_write: 1 << 20,
    flags: flag::ASYNC_READ,
};
/// `GNFS_KILLS` asks for more (30,000 is the full run).
fn kills() -> u32 {
    let asked = std::env::var("GNFS_KILLS").ok();
    asked.and_then(|k| k.parse().ok()).unwrap_or(2000)
}
const WRITERS: usize = 4;
const CHUNK: usize = 1 << 20;
const FILE_BYTES: u64 = 16 << 20;
/// The one file's node id; the root is 1.
const NODE: u64 = 2;
const ROLE: &str = "GNFS_FUSE_ROLE";
const DIR: &str = "GNFS_FUSE_DIR";
const WRITER: &str = "GNFS_FUSE_WRITER";
const BACKING: &str = "GNFS_FUSE_BACKING";

/// One file, `f`, whose bytes are kept in a backing file, so that running a
/// WRITE twice is harmless.
struct Toy {
    backing: File,
    /// One byte per request a dead server left in its slot.
    recovered: File,
}

fn words(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_ne_bytes()).collect()
}

/// `struct fuse_attr`: ino, size, blocks, three times, their nanoseconds,
/// mode, nlink, uid, gid, rdev, blksize, flags.
fn attributes(node: u64) -> Vec<u8> {
    let (mode, size): (u32, u64) = if node == 1 {
        (0o040_755, 4096)
    } else {
        (0o100_666, FILE_BYTES)
    };
    let mut out = words(&[node, size, 0, 0, 0, 0]);
    for field in [0, 0, 0, mode, 1, 0, 0, 0, 4096, 0] {
        out.extend_from_slice(&u32::to_ne_bytes(field));
    }
    out
}

fn number(body: &[u8], at: usize, len: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes[..len].copy_from_slice(&body[at..at + len]);
    u64::from_ne_bytes(bytes)
}

impl Filesystem for Toy {
    fn handle(&self, request: Request) {
        let node = request.header().nodeid;
        let body = request.body();
        // A lost count only fails the test's floor.
        if request.recovered() {
            let _ = (&self.recovered).write_all(b".");
        }
        match request.header().opcode {
            opcode::GETATTR => {
                // attr_valid, its nanoseconds and padding, then the attributes.
                let mut out = words(&[0, 0]);
                out.extend(attributes(node));
                request.reply(&out);
            }
            opcode::LOOKUP if body == b"f\0" => {
                // nodeid, generation, two validity times and their nanoseconds.
                let mut out = words(&[NODE, 0, 60, 60, 0]);
                out.extend(attributes(NODE));
                request.reply(&out);
            }
            opcode::LOOKUP => request.fail(rustix::io::Errno::NOENT),
            // fh, then open_flags = FOPEN_DIRECT_IO: every call reaches here.
            opcode::OPEN => request.reply(&words(&[0, 1])),
            opcode::READ => {
                let (offset, size) = (number(body, 8, 8), number(body, 16, 4));
                let mut data = vec![0; usize::try_from(size).unwrap_or(0)];
                match self.backing.read_exact_at(&mut data, offset) {
                    Ok(()) => request.reply(&data),
                    Err(_) => request.fail(rustix::io::Errno::IO),
                }
            }
            opcode::WRITE => {
                // `struct fuse_write_in` is 40 bytes; the data follows.
                let (offset, size) = (number(body, 8, 8), number(body, 16, 4));
                let data = &body[40..40 + usize::try_from(size).unwrap_or(0)];
                match self.backing.write_all_at(data, offset) {
                    Ok(()) => request.reply(&words(&[size])),
                    Err(_) => request.fail(rustix::io::Errno::IO),
                }
            }
            opcode::FLUSH | opcode::RELEASE => request.reply(&[]),
            opcode::FORGET | opcode::BATCH_FORGET => request.done(),
            _ => request.fail(rustix::io::Errno::NOSYS),
        }
    }
}

fn server() -> io::Result<()> {
    let device = guest::inherited()?;
    let path = PathBuf::from(std::env::var_os(BACKING).ok_or(io::ErrorKind::NotFound)?);
    let backing = OpenOptions::new().read(true).write(true).open(&path)?;
    let recovered = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path.with_file_name("recovered"))?;
    fuse::serve(&device, CONFIG, Arc::new(Toy { backing, recovered }))
}

fn again(role: &str) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env(ROLE, role);
    Ok(command)
}

fn start(device: &Device, backing: &Path) -> io::Result<Child> {
    let mut server = again("server")?;
    server.env(BACKING, backing);
    guest::hand_over(device, &mut server)?;
    server.spawn()
}

/// Write a chunk, read it back, look a missing name up, open and close.
fn write_and_check(mount: &Path, writer: u64, round: u64) -> io::Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(mount.join("f"))?;
    let at = (writer * 4 + round % 4) * CHUNK as u64;
    let mut out = vec![b'a' + u8::try_from(round % 26).unwrap_or(0); CHUNK];
    out[..8].copy_from_slice(&round.to_ne_bytes());
    file.write_all_at(&out, at)?;
    let mut back = vec![0; CHUNK];
    file.read_exact_at(&mut back, at)?;
    if back != out {
        return Err(io::Error::other("read back other bytes"));
    }
    match std::fs::metadata(mount.join("nothing")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => Err(io::Error::other(format!(
            "a missing name answered {other:?}"
        ))),
    }
}

/// Write and check until the stop file appears, one byte of `progress` per
/// round. Exits non-zero on the first error a program sees.
fn writer(dir: &Path, writer: u64) -> io::Result<()> {
    let mut progress = File::create(dir.join(format!("progress-{writer}")))?;
    let mut round = 0;
    while !dir.join("stop").exists() {
        write_and_check(&dir.join("mnt"), writer, round)
            .map_err(|e| io::Error::other(format!("writer {writer} round {round}: {e}")))?;
        progress.write_all(b".")?;
        round += 1;
    }
    Ok(())
}

/// The rounds each writer has finished.
fn rounds(dir: &Path) -> [u64; WRITERS] {
    std::array::from_fn(|writer| {
        std::fs::metadata(dir.join(format!("progress-{writer}"))).map_or(0, |m| m.len())
    })
}

/// Kill the server and start another, [`kills`] times. It holds no file on the
/// mount: a successor's `exec` would close its copy, which asks the server.
///
/// A call out at three deaths is answered EIO by design. So no writer is still
/// in the round it was in two kills ago, however slow the machine.
fn kill_over_and_over(device: &Device, dir: &Path, server: &mut Child) -> io::Result<()> {
    let mut at_kill = [None; 2];
    for kill in 0..kills() {
        // Long enough for a successor to map its slots and serve a few.
        thread::sleep(Duration::from_millis(u64::from(8 + (kill * 7919) % 23)));
        let since = Instant::now();
        while let [Some(before), _] = at_kill
            && rounds(dir)
                .iter()
                .zip(before)
                .any(|(now, then)| *now == then)
        {
            if since.elapsed() > Duration::from_secs(20) {
                return Err(io::Error::other(format!(
                    "programs hang before kill {kill}"
                )));
            }
            thread::sleep(Duration::from_millis(1));
        }
        at_kill = [at_kill[1], Some(rounds(dir))];
        server.kill()?;
        server.wait()?;
        *server = start(device, &dir.join("backing"))?;
    }
    Ok(())
}

fn parent() -> io::Result<()> {
    let dir = PathBuf::from(format!("/tmp/gnfs-fuse-{}", std::process::id()));
    let mount = dir.join("mnt");
    std::fs::create_dir_all(&mount)?;
    File::create(dir.join("backing"))?.set_len(FILE_BYTES)?;
    let device = fuse::attach(&mount, CONFIG)?;
    let mut server = start(&device, &dir.join("backing"))?;
    let mut writers = Vec::new();
    for writer in 0..WRITERS {
        writers.push(
            again("writer")?
                .env(DIR, &dir)
                .env(WRITER, writer.to_string())
                .spawn()?,
        );
    }
    let stop = Arc::new(AtomicBool::new(false));
    let compaction = {
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                if std::fs::write("/proc/sys/vm/compact_memory", "1").is_err() {
                    return false;
                }
            }
            true
        })
    };
    let killed = kill_over_and_over(&device, &dir, &mut server);
    stop.store(true, Ordering::Release);
    File::create(dir.join("stop"))?;
    let mut failed = 0;
    if killed.is_ok() {
        for writer in &mut writers {
            failed += u32::from(!writer.wait()?.success());
        }
    }
    // With the parent gone the mount aborts, so nothing is left stuck.
    fuse::detach(&mount)?;
    server.kill()?;
    server.wait()?;
    let rounds: u64 = rounds(&dir).iter().sum();
    let recovered = std::fs::metadata(dir.join("recovered"))?.len();
    println!(
        "FUSE kills={} recovered={recovered} rounds={rounds} failed_writers={failed}",
        kills()
    );
    let compacted = compaction.join().unwrap_or(false);
    killed?;
    std::fs::remove_dir_all(&dir)?;
    let thin = rounds < u64::from(kills()) || recovered < u64::from(kills());
    if failed != 0 || !compacted || thin {
        return Err(io::Error::other(
            "a program saw the kills, or the run was too thin",
        ));
    }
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
        Ok("writer") => {
            let dir = std::env::var_os(DIR).ok_or(io::ErrorKind::NotFound)?;
            let number = std::env::var(WRITER).ok().and_then(|w| w.parse().ok());
            writer(Path::new(&dir), number.ok_or(io::ErrorKind::InvalidInput)?)
        }
        _ if guest::is_init() => guest::init(|| again("parent")),
        _ => {
            // Fails, never skips, where there is no sudo.
            let status = Command::new("sudo")
                .args(["-n", "env", &format!("{ROLE}=parent")])
                .arg(format!("GNFS_KILLS={}", kills()))
                .arg(std::env::current_exe()?)
                .status()?;
            if !status.success() {
                return Err(io::Error::other(format!("the parent failed: {status}")));
            }
            Ok(())
        }
    }
}
