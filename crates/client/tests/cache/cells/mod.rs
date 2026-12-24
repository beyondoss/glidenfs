//! The programs: one check per cell of design section 5. `a` is the sandbox
//! under test, `b` the other one.
mod held;
mod locked;
mod old;
mod shared;

use super::{again, map::Map};
pub use locked::writer;
use rustix::fs::{FlockOperation, XattrFlags};
use std::{
    fs::{File, OpenOptions},
    io::{self, Seek, Write},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

/// Writers of the append test, half on each mount, and their lines.
const WRITERS: usize = 16;
const LINES: usize = 1000;
const WRITER: &str = "GNFS_FUSE_WRITER";

struct Mounts {
    a: PathBuf,
    b: PathBuf,
}

fn check(what: &str, is: bool) -> io::Result<()> {
    if is {
        return Ok(());
    }
    Err(io::Error::other(what.to_owned()))
}

fn same(what: &str, got: &[u8], want: &[u8]) -> io::Result<()> {
    let show = |b: &[u8]| {
        let head = String::from_utf8_lossy(&b[..b.len().min(24)]).into_owned();
        format!("{} bytes {head:?}", b.len())
    };
    check(
        &format!("{what}: read {}, want {}", show(got), show(want)),
        got == want,
    )
}

fn control(path: &Path, what: &str) -> io::Result<()> {
    Ok(rustix::fs::setxattr(
        path,
        "user.ctl",
        what.as_bytes(),
        XattrFlags::empty(),
    )?)
}

/// What the server holds, past every cache.
fn server(path: &Path, name: &str) -> io::Result<Vec<u8>> {
    let mut value = vec![0; 1 << 16];
    let got = rustix::fs::getxattr(path, name, &mut value)?;
    value.truncate(got);
    Ok(value)
}

fn count(path: &Path, name: &str) -> io::Result<u64> {
    let value = server(path, name)?;
    String::from_utf8_lossy(&value)
        .parse()
        .map_err(|_| io::Error::other("no count"))
}

fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).open(path)
}

fn all(file: &File) -> io::Result<Vec<u8>> {
    let mut out = vec![0; 1 << 16];
    let mut got = 0;
    loop {
        let n = file.read_at(&mut out[got..], got as u64)?;
        if n == 0 {
            out.truncate(got);
            return Ok(out);
        }
        got += n;
    }
}

impl Mounts {
    /// A file both sandboxes can name, made by the other one.
    fn file(&self, name: &str, bytes: &[u8]) -> io::Result<(PathBuf, PathBuf)> {
        let (a, b) = (self.a.join(name), self.b.join(name));
        std::fs::write(&b, bytes)?;
        Ok((a, b))
    }
}

type Cell = fn(&Mounts) -> io::Result<()>;

const CELLS: &[(&str, Cell)] = &[
    ("requests to write a file", shared::requests_to_write),
    (
        "owned: names and attributes",
        held::owned_names_and_attributes,
    ),
    ("owned: clean pages", held::owned_clean_pages),
    ("owned: dirty mapped pages", held::owned_dirty_pages),
    ("taken back", held::taken_back),
    ("taken back under load", held::taken_back_under_load),
    (
        "not owned: names and attributes",
        shared::shared_names_and_attributes,
    ),
    ("not owned: clean pages", shared::shared_clean_pages),
    (
        "not owned: open across a change",
        shared::open_across_a_change,
    ),
    ("not owned: same mtime", shared::same_mtime),
    (
        "not owned: append with an old size",
        shared::append_with_an_old_size,
    ),
    ("not owned: dirty mapped pages", shared::shared_dirty_pages),
    ("not owned: mapped reads", shared::mapped_reads),
    ("locked: fresh and flushed", locked::locked),
    ("restored: at the first request", held::restored),
    ("restored: mapping only", held::restored_mapping),
    ("lost: dirty mapped pages", held::lost_dirty_pages),
    ("16 writers lock, append, unlock", locked::appenders),
    ("old fd: flock and read after an append", old::lock_and_read),
    ("old fd: fstat after an append", old::length),
    ("old fd: lseek(SEEK_END)", old::seek_end),
    (
        "old fd: lseek(SEEK_END) a second later",
        old::seek_end_later,
    ),
    ("old fd: O_APPEND under a lock", old::append),
    ("old fd: position after O_APPEND", old::position),
    ("old fd: mmap after fstat", old::mapping),
    ("old fd: fstat and read after a truncate", old::truncated),
    (
        "old fd: O_APPEND after a truncate",
        old::append_after_truncate,
    ),
    ("old fd: mtime after a change", old::mtime),
    ("new open after a truncate", old::new_open),
    (
        "descriptors from before and after share a mapping",
        old::shared_mapping,
    ),
    ("MAP_SHARED on a file opened DIRECT_IO", old::direct_mapping),
];

/// A cell that has not ended by now hangs.
const LIMIT: Duration = Duration::from_secs(120);

pub fn run(dir: &Path) -> io::Result<()> {
    let mut failed = 0;
    for (name, cell) in CELLS {
        let mounts = Mounts {
            a: dir.join("a"),
            b: dir.join("b"),
        };
        let (done, ended) = std::sync::mpsc::channel();
        let began = Instant::now();
        thread::spawn(move || done.send(cell(&mounts)));
        match ended.recv_timeout(LIMIT) {
            Ok(Ok(())) => println!("CELL PASS {name} ({} ms)", began.elapsed().as_millis()),
            Ok(Err(e)) => {
                failed += 1;
                println!("CELL FAIL {name}: {e}");
            }
            Err(e) => {
                println!("CELL FAIL {name}: hung or panicked ({e})");
                std::process::exit(3);
            }
        }
    }
    println!("CELLS {} run, {failed} failed", CELLS.len());
    check("a cell failed", failed == 0)
}
