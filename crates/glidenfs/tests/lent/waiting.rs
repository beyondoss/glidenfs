//! More large writes wait for a folder to be given back than there are places
//! a request may wait in without its slot: none is refused, every byte
//! arrives. The take back is real, and is held up by keeping the holder's own
//! calls back on the way.
use super::{DIR, LENDS, PATIENCE, borrow, check, contents, joined, variable};
use rustix::fs::OFlags;
use std::{
    fs::{self, OpenOptions},
    io,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

/// Programs writing with `O_DIRECT`: one large request each, in the syscall.
const DIRECT: usize = 40;
/// Programs writing into the page cache and syncing: the kernel writes back.
const BUFFERED: usize = 8;
const BYTES: usize = 1 << 20;
const PAGE: usize = 4096;
pub(super) const NUMBER: &str = "GNFS_LENT_WRITER";

fn pattern(n: usize) -> Vec<u8> {
    (0..BYTES)
        .map(|at| u8::try_from((n * 31 + at / PAGE + at) % 251).unwrap_or_default())
        .collect()
}

fn until(what: &str, mut done: impl FnMut() -> bool) -> io::Result<()> {
    let began = Instant::now();
    while !done() {
        check(|| what.to_owned(), began.elapsed() < PATIENCE)?;
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

/// One writer: open, say so, wait for the word, write.
pub(super) fn program(dir: &Path) -> io::Result<()> {
    let n: usize = variable(NUMBER)?.parse().map_err(io::Error::other)?;
    let direct = n < DIRECT;
    let mut options = OpenOptions::new();
    options.write(true);
    if direct {
        options.custom_flags(OFlags::DIRECT.bits().cast_signed());
    }
    let file = options.open(dir.join(format!("w/d/w{n}")))?;
    let mut space = vec![0; BYTES + PAGE];
    let at = space.as_ptr().align_offset(PAGE);
    let bytes = space
        .get_mut(at..at + BYTES)
        .ok_or(io::ErrorKind::InvalidInput)?;
    bytes.copy_from_slice(&pattern(n));
    fs::write(dir.join(format!("ready{n}")), b"")?;
    until("no word to write", || dir.join("go").exists())?;
    file.write_all_at(bytes, 0)?;
    if !direct {
        file.sync_all()?;
    }
    Ok(())
}

/// Whether `child` is inside `pwrite64` or `fsync`.
fn blocked(child: &Child) -> bool {
    let call = fs::read_to_string(format!("/proc/{}/syscall", child.id()));
    call.is_ok_and(|c| c.starts_with("18 ") || c.starts_with("74 "))
}

/// A line of the holder's memory, in kB.
fn memory(dir: &Path, line: &str) -> io::Result<u64> {
    let pid = fs::read_to_string(dir.join("pid-w"))?;
    let status = fs::read_to_string(format!("/proc/{}/status", pid.trim()))?;
    status
        .lines()
        .find_map(|l| l.strip_prefix(line))
        .and_then(|l| l.trim().strip_suffix(" kB")?.parse().ok())
        .ok_or_else(|| io::Error::other(format!("no {line} of {pid}")))
}

pub(super) fn run(dir: &Path) -> io::Result<()> {
    let (held, other) = (dir.join("w").join("d"), dir.join("a").join("d"));
    fs::create_dir_all(&held)?;
    borrow(&held)?;
    let all = DIRECT + BUFFERED;
    for n in 0..all {
        fs::File::create(held.join(format!("w{n}")))?;
    }
    let mut writers = Vec::new();
    for n in 0..all {
        let mut command = Command::new(std::env::current_exe()?);
        command.env(super::ROLE, "writer").env(DIR, dir);
        writers.push(command.env(NUMBER, n.to_string()).spawn()?);
    }
    until("the writers did not open", || {
        (0..all).all(|n| dir.join(format!("ready{n}")).exists())
    })?;
    let before = memory(dir, "VmRSS:")?;
    // The holder's calls go no further, so it cannot give the folder back.
    fs::write(dir.join("unlent"), b"")?;
    let listed: PathBuf = other.clone();
    let taking = thread::spawn(move || contents(&listed).map(|_| ()));
    thread::sleep(Duration::from_secs(1));
    check(
        || "the take back did not wait".into(),
        !taking.is_finished(),
    )?;
    fs::write(dir.join("go"), b"")?;
    thread::sleep(Duration::from_secs(3));
    let waiting = writers.iter().filter(|w| blocked(w)).count();
    let (now, peak) = (memory(dir, "VmRSS:")?, memory(dir, "VmHWM:")?);
    println!(
        "WAITING {waiting} of {all} writers of {BYTES} bytes; holder VmRSS {before} kB before, \
         {now} kB while they wait, VmHWM {peak} kB"
    );
    fs::remove_file(dir.join("unlent"))?;
    for (n, mut writer) in writers.into_iter().enumerate() {
        let began = Instant::now();
        let status = loop {
            if let Some(status) = writer.try_wait()? {
                break status;
            }
            check(|| format!("writer {n} hangs"), began.elapsed() < LENDS)?;
            thread::sleep(Duration::from_millis(10));
        };
        check(|| format!("writer {n}: {status}"), status.success())?;
    }
    joined("the take back", taking)?;
    check(|| format!("only {waiting} waited"), waiting > 24)?;
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?);
    for n in 0..all {
        for folder in [&other, &export.join("v000").join("d")] {
            let path = folder.join(format!("w{n}"));
            let began = Instant::now();
            while fs::read(&path)? != pattern(n) {
                check(
                    || format!("{} never had what was written", path.display()),
                    began.elapsed() < PATIENCE,
                )?;
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    println!("WAITING every byte arrived");
    Ok(())
}
