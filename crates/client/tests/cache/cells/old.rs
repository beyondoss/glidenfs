//! A descriptor opened while the folder was owned, kept while it is taken back
//! and another sandbox changes the file.
use super::*;
use rustix::fs::FlockOperation::{LockExclusive, Unlock};

const BEFORE: [u8; 100] = [b'x'; 100];

struct Held {
    a: PathBuf,
    b: PathBuf,
    file: File,
}

fn held(m: &Mounts, name: &str, append: bool) -> io::Result<Held> {
    let (a, b) = m.file(name, &BEFORE)?;
    control(&b, "own")?;
    let file = OpenOptions::new()
        .read(true)
        .write(!append)
        .append(append)
        .open(&a)?;
    all(&file)?;
    file.metadata()?;
    control(&b, "recall")?;
    Ok(Held { a, b, file })
}

fn grow(b: &Path) -> io::Result<()> {
    OpenOptions::new()
        .append(true)
        .open(b)?
        .write_all(&[b'b'; 100])
}

fn grown() -> Vec<u8> {
    [[b'x'; 100], [b'b'; 100]].concat()
}

fn cut(b: &Path) -> io::Result<()> {
    OpenOptions::new().write(true).open(b)?.set_len(10)
}

fn locked<T>(file: &File, under: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    rustix::fs::flock(file, LockExclusive)?;
    let done = under();
    rustix::fs::flock(file, Unlock)?;
    done
}

pub(super) fn lock_and_read(m: &Mounts) -> io::Result<()> {
    let h = held(m, "old-read", false)?;
    grow(&h.b)?;
    let got = locked(&h.file, || all(&h.file))?;
    same("under the lock", &got, &grown())
}

pub(super) fn length(m: &Mounts) -> io::Result<()> {
    let h = held(m, "old-stat", false)?;
    grow(&h.b)?;
    let len = h.file.metadata()?.len();
    check(&format!("fstat says {len}, want 200"), len == 200)
}

pub(super) fn seek_end(m: &Mounts) -> io::Result<()> {
    let mut h = held(m, "old-seek", false)?;
    grow(&h.b)?;
    let end = h.file.seek(io::SeekFrom::End(0))?;
    check(&format!("the end is {end}, want 200"), end == 200)
}

/// The take back marks the length as old, and without the writeback cache that
/// is enough for `lseek` to ask. With it only the time does (6.1 `dir.c:1166`,
/// `inode.c:270`).
pub(super) fn seek_end_later(m: &Mounts) -> io::Result<()> {
    let mut h = held(m, "old-seek-later", false)?;
    grow(&h.b)?;
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let end = h.file.seek(io::SeekFrom::End(0))?;
    check(&format!("the end is {end}, want 200"), end == 200)
}

pub(super) fn append(m: &Mounts) -> io::Result<()> {
    let mut h = held(m, "old-append", true)?;
    grow(&h.b)?;
    rustix::fs::flock(&h.file, LockExclusive)?;
    h.file.write_all(&[b'c'; 100])?;
    rustix::fs::flock(&h.file, Unlock)?;
    let want = [grown(), vec![b'c'; 100]].concat();
    same("server", &server(&h.b, "user.server")?, &want)
}

pub(super) fn position(m: &Mounts) -> io::Result<()> {
    let mut h = held(m, "old-position", true)?;
    grow(&h.b)?;
    h.file.write_all(&[b'c'; 100])?;
    let at = h.file.stream_position()?;
    check(&format!("position {at}, want 300"), at == 300)
}

pub(super) fn mapping(m: &Mounts) -> io::Result<()> {
    let h = held(m, "old-map", false)?;
    let early = Map::new(&h.file, 100, false)?;
    same("before", &early.read(0, 4), b"xxxx")?;
    open(&h.b)?.write_all_at(&[b'2'; 100], 0)?;
    grow(&h.b)?;
    let len = h.file.metadata()?.len();
    same("the old mapping", &early.read(0, 4), b"2222")?;
    check(&format!("fstat says {len}, want 200"), len == 200)?;
    let late = Map::new(&h.file, 200, false)?;
    same("a new mapping", &late.read(150, 4), b"bbbb")
}

pub(super) fn truncated(m: &Mounts) -> io::Result<()> {
    let h = held(m, "old-cut", false)?;
    cut(&h.b)?;
    let len = h.file.metadata()?.len();
    let got = all(&h.file)?;
    check(
        &format!("fstat says {len}, read gives {} bytes, want 10", got.len()),
        len == 10 && got == BEFORE[..10],
    )
}

pub(super) fn append_after_truncate(m: &Mounts) -> io::Result<()> {
    let mut h = held(m, "old-cut-append", true)?;
    cut(&h.b)?;
    rustix::fs::flock(&h.file, LockExclusive)?;
    h.file.write_all(&[b'c'; 10])?;
    rustix::fs::flock(&h.file, Unlock)?;
    let want = [[b'x'; 10], [b'c'; 10]].concat();
    same("server", &server(&h.b, "user.server")?, &want)
}

pub(super) fn mtime(m: &Mounts) -> io::Result<()> {
    let h = held(m, "old-mtime", false)?;
    let before = h.file.metadata()?.modified()?;
    open(&h.b)?.write_all_at(b"2", 0)?;
    check(
        "mtime did not move",
        h.file.metadata()?.modified()? != before,
    )
}

pub(super) fn new_open(m: &Mounts) -> io::Result<()> {
    let h = held(m, "old-reopen", false)?;
    let before = h.file.metadata()?.modified()?;
    let (a, b) = (h.a.clone(), h.b.clone());
    drop(h);
    cut(&b)?;
    let now = std::fs::metadata(&a)?;
    let got = all(&open(&a)?)?;
    check(
        &format!(
            "stat says {}, read gives {} bytes, want 10",
            now.len(),
            got.len()
        ),
        now.len() == 10 && got.len() == 10,
    )?;
    check("mtime did not move", now.modified()? != before)
}

pub(super) fn shared_mapping(m: &Mounts) -> io::Result<()> {
    let h = held(m, "old-shm", false)?;
    let early = Map::new(&h.file, 100, true)?;
    grow(&h.b)?;
    let late_file = open(&h.a)?;
    let late = Map::new(&late_file, 100, true)?;
    late.write(0, b"late");
    same("read through the first", &early.read(0, 4), b"late")?;
    early.write(8, b"early");
    same("read through the second", &late.read(8, 5), b"early")
}

pub(super) fn direct_mapping(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("direct", &BEFORE)?;
    control(&b, "direct")?;
    let file = open(&a)?;
    let release = rustix::system::uname()
        .release()
        .to_string_lossy()
        .into_owned();
    let mut parts = release
        .split(['.', '-'])
        .map_while(|n| n.parse::<u32>().ok());
    let from_6_6 = (parts.next(), parts.next()) >= (Some(6), Some(6));
    let mapped = Map::new(&file, 100, true).is_ok();
    check(
        &format!("on {release}: mapped {mapped}"),
        mapped == from_6_6,
    )
}
