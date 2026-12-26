//! The guest's own disk is full: the folder the client's log is in is a small
//! file system of its own, filled while a folder is lent. No program hangs or
//! is told of it, the server answers meanwhile, and with room again the folder
//! is lent as before. What is filled is never the machine's disk.
use super::{borrow, check, counts, locked::Script, mounted, rare, unmounted};
use rustix::fs::{FallocateFlags, fallocate};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

/// The longest one call may take with the disk full.
const EACH: Duration = Duration::from_secs(5);
/// Room for two segments and the small files.
const SIZE: &str = "size=20m,nr_inodes=64";
const BYTES: usize = 1 << 20;

/// A `tmpfs` at a folder, unmounted when dropped.
struct Disk(PathBuf);

impl Disk {
    fn at(folder: &Path) -> io::Result<Self> {
        fs::create_dir_all(folder)?;
        let status = Command::new("mount")
            .args(["-t", "tmpfs", "-o", SIZE, "tmpfs"])
            .arg(folder)
            .status()?;
        check(|| format!("no tmpfs: {status}"), status.success())?;
        Ok(Self(folder.to_owned()))
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        // Lazily: a worker that was not ended still has it open.
        if let Err(e) = Command::new("umount").arg("-l").arg(&self.0).status() {
            eprintln!("GUESTFULL {} stays mounted: {e}", self.0.display());
        }
    }
}

/// Take every block of `disk`.
fn fill_blocks(disk: &Path) -> io::Result<()> {
    let filler = File::create(disk.join("filler"))?;
    let mut size = 0;
    for step in [1 << 20, 4096] {
        while fallocate(&filler, FallocateFlags::empty(), size, step).is_ok() {
            size += step;
        }
    }
    Ok(())
}

/// Take every inode of `disk`.
fn fill_inodes(disk: &Path) -> io::Result<()> {
    for i in 0.. {
        match File::create(disk.join(format!("filler{i}"))) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::StorageFull => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn free(disk: &Path) -> io::Result<()> {
    for entry in fs::read_dir(disk)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with("filler") {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Wait until the log holds nothing: the next change needs a segment.
fn drained(disk: &Path) -> io::Result<()> {
    let began = Instant::now();
    loop {
        let mut held = false;
        for entry in fs::read_dir(disk)? {
            held |= entry?.path().extension().is_some_and(|e| e == "ring");
        }
        if !held {
            return Ok(());
        }
        check(
            || "the log was never let go".into(),
            began.elapsed() < super::PATIENCE,
        )?;
        thread::sleep(Duration::from_millis(50));
    }
}

/// `work`, which must end right within [`EACH`].
fn within<T: Send + 'static>(
    what: &str,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let work = thread::spawn(work);
    let began = Instant::now();
    while !work.is_finished() {
        check(
            || format!("GUESTFULL {what}: hangs"),
            began.elapsed() < EACH,
        )?;
        thread::sleep(Duration::from_millis(5));
    }
    work.join()
        .map_err(|_| io::Error::other(format!("{what} panicked")))?
        .map_err(|e| io::Error::other(format!("GUESTFULL {what}: {e}")))
}

fn pattern(n: usize) -> Vec<u8> {
    (0..BYTES)
        .map(|at| u8::try_from((n * 31 + at / 4096 + at) % 251).unwrap_or_default())
        .collect()
}

/// Every call a program makes, each right and in time, and its bytes at the
/// other mount.
fn every_call(folder: &Path, other: &Path, tag: &str) -> io::Result<()> {
    let (made, moved) = (folder.join(tag), folder.join(format!("{tag}-moved")));
    let gone = folder.join(format!("{tag}-gone"));
    let at = made.clone();
    let mut file = within(&format!("{tag}: create"), move || File::create(at))?;
    let mut file = within(&format!("{tag}: write"), move || {
        file.write_all(&pattern(1))?;
        Ok(file)
    })?;
    within(&format!("{tag}: fsync"), move || {
        file.flush()?;
        file.sync_all()
    })?;
    let at = made.clone();
    within(&format!("{tag}: open"), move || {
        let mut read = Vec::new();
        File::open(at)?.read_to_end(&mut read)?;
        check(|| "other bytes".into(), read == pattern(1))
    })?;
    let to = moved.clone();
    within(&format!("{tag}: rename"), move || fs::rename(made, to))?;
    let at = gone.clone();
    within(&format!("{tag}: a second file"), move || {
        fs::write(at, b"g")
    })?;
    let at = gone.clone();
    within(&format!("{tag}: rm"), move || fs::remove_file(at))?;
    let listed = folder.to_owned();
    let name = format!("{tag}-moved");
    let unwanted = format!("{tag}-gone");
    within(&format!("{tag}: readdir"), move || {
        let names: Vec<_> = fs::read_dir(listed)?
            .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
            .collect::<io::Result<_>>()?;
        check(
            || format!("lists {names:?}"),
            names.contains(&name) && !names.contains(&unwanted),
        )
    })?;
    let there = other.join(format!("{tag}-moved"));
    within(&format!("{tag}: at the other mount"), move || {
        check(|| "other bytes".into(), fs::read(there)? == pattern(1))
    })
}

/// The server, not the log, made the changes since `before`.
fn went_plain(dir: &Path, mount: &str, before: (u64, u64)) -> io::Result<()> {
    check(
        || "nothing went to the server the plain way".into(),
        counts::read(dir, mount)?.1 > before.1,
    )
}

/// A way to leave the client's disk with no room.
type Fill = fn(&Path) -> io::Result<()>;

/// The disk fills while a folder is lent to mount `f`.
pub(super) fn program(dir: &Path) -> io::Result<()> {
    let (disk, folder) = (dir.join("ring-f"), dir.join("f").join("gfull"));
    let other = dir.join("b").join("gfull");
    fs::create_dir(&folder)?;
    borrow(&folder)?;
    println!("GUESTFULL lent");
    let fills: [(&str, Fill); 2] = [("blocks", fill_blocks), ("inodes", fill_inodes)];
    for (tag, fill) in fills {
        drained(&disk)?;
        fill(&disk)?;
        let before = counts::read(dir, "f")?;
        every_call(&folder, &other, tag)?;
        went_plain(dir, "f", before)?;
        println!("GUESTFULL every call right with no {tag}");
        free(&disk)?;
        borrow(&folder)?;
        println!("GUESTFULL lent again after {tag}");
    }
    filled_with_a_page_mapped(dir, &disk, &folder, &other)?;
    println!("GUESTFULL a mapped page written ahead of the give-back");
    free(&disk)?;
    borrow(&folder)?;
    filled_while_writing(dir, &disk, &folder, &other)?;
    println!("GUESTFULL filled in the middle of a write");
    let pid = dir.join("pid-f");
    super::signal(&fs::read_to_string(&pid)?, rustix::process::Signal::KILL)?;
    every_call(&folder, &other, "successor")?;
    println!("GUESTFULL a successor starts and serves on the full disk");
    free(&disk)?;
    borrow(&folder)?;
    println!("GUESTFULL lent at the end");
    Ok(())
}

/// The disk fills with a page of a lent file only in a mapping: the folder
/// goes back, and the page, which the log still has room for, is at the server
/// first.
fn filled_with_a_page_mapped(
    dir: &Path,
    disk: &Path,
    folder: &Path,
    other: &Path,
) -> io::Result<()> {
    drained(disk)?;
    let mapped = folder.join("mapped");
    fs::write(&mapped, [b'1'; 8192])?;
    let path = mapped.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let mut script = Script::start(&["stored", path])?;
    let said = script.line()?;
    check(|| format!("the mapper said {said:?}"), said == "mapped")?;
    let mut file = File::create(folder.join("filling"))?;
    file.write_all(&pattern(0))?;
    fill_blocks(disk)?;
    script.tell()?;
    let said = script.line()?;
    check(|| format!("the mapper said {said:?}"), said == "stored")?;
    // Until one needs a segment there is no room for: the server answers it.
    let before = counts::read(dir, "f")?;
    for n in 1..16 {
        file = within(&format!("filling: write {n}"), move || {
            file.write_all(&pattern(n))?;
            Ok(file)
        })?;
    }
    went_plain(dir, "f", before)?;
    let read = fs::read(other.join("mapped"))?;
    check(
        || "the mapped page is not at the other mount".into(),
        read.get(10..16) == Some(b"mapped"),
    )?;
    script.tell()?;
    script.ended("the mapper")
}

fn filled_while_writing(dir: &Path, disk: &Path, folder: &Path, other: &Path) -> io::Result<()> {
    const CHUNKS: usize = 24;
    drained(disk)?;
    let before = counts::read(dir, "f")?;
    let big = folder.join("big");
    let mut file = File::create(&big)?;
    for n in 0..CHUNKS {
        if n == 2 {
            fill_blocks(disk)?;
        }
        file = within(&format!("big: write {n}"), move || {
            file.write_all(&pattern(n))?;
            Ok(file)
        })?;
    }
    within("big: fsync", move || file.sync_all())?;
    went_plain(dir, "f", before)?;
    for (name, at) in [("here", big), ("there", other.join("big"))] {
        within(&format!("big: read {name}"), move || {
            let read = fs::read(at)?;
            let right = read.len() == CHUNKS * BYTES
                && read.chunks(BYTES).enumerate().all(|(n, c)| c == pattern(n));
            check(|| format!("{} bytes, not as written", read.len()), right)
        })?;
    }
    Ok(())
}

/// Mount `h` was made with its disk already full.
pub(super) fn from_the_start(dir: &Path) -> io::Result<()> {
    let (disk, folder) = (dir.join("ring-h"), dir.join("h").join("gstart"));
    let other = dir.join("b").join("gstart");
    within("start: mkdir", {
        let folder = folder.clone();
        move || fs::create_dir(folder)
    })?;
    every_call(&folder, &other, "start")?;
    println!("GUESTFULL a mount made on a full disk serves");
    free(&disk)?;
    borrow(&folder)?;
    println!("GUESTFULL and is lent once there is room");
    Ok(())
}

/// Two mounts, each with a disk of its own for its log. The first stays up
/// while the second is made, so that what it holds is asked back and not
/// waited out.
pub(super) fn run(dir: &Path, server: SocketAddr, server_id: u32) -> io::Result<()> {
    let first = Disk::at(&dir.join("ring-f"))?;
    let f = mounted(dir, "f", server)?;
    rare::run(dir, "guestfull", server_id)?;
    let second = Disk::at(&dir.join("ring-h"))?;
    fill_blocks(&second.0)?;
    let h = mounted(dir, "h", server)?;
    rare::run(dir, "guestfull-start", server_id)?;
    unmounted(dir, "h", h)?;
    unmounted(dir, "f", f)?;
    drop((first, second));
    Ok(())
}
