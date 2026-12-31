//! The programs: one check per cell of what the kernel may answer. `a` is the sandbox
//! under test, `b` the other one.
mod held;
mod locked;
mod old;
mod privileges;
mod shared;

use super::{again, map::Map};
pub use locked::writer;
pub use privileges::apply;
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

/// What a cell does without the writeback cache, and with it.
#[derive(Clone, Copy)]
enum Verdict {
    Holds,
    Breaks,
    /// A race under the writeback cache: broken in most runs, not all.
    Races,
}

use Verdict::{Breaks, Holds, Races};

const HOLDS: [Verdict; 2] = [Holds, Holds];
const CACHE_BREAKS: [Verdict; 2] = [Holds, Breaks];
const CACHE_RACES: [Verdict; 2] = [Holds, Races];
const NEVER: [Verdict; 2] = [Breaks, Breaks];

/// Descriptors opened while owned.
const CELLS: &[(&str, Cell, [Verdict; 2])] = &[
    (
        "owned: names and attributes",
        held::owned_names_and_attributes,
        CACHE_BREAKS,
    ),
    ("owned: clean pages", held::owned_clean_pages, HOLDS),
    ("owned: dirty mapped pages", held::owned_dirty_pages, HOLDS),
    ("taken back", held::taken_back, CACHE_BREAKS),
    ("taken back under load", held::taken_back_under_load, HOLDS),
    (
        "not owned: names and attributes",
        shared::shared_names_and_attributes,
        CACHE_BREAKS,
    ),
    (
        "not owned: clean pages",
        shared::shared_clean_pages,
        CACHE_BREAKS,
    ),
    (
        "not owned: open across a change",
        shared::open_across_a_change,
        CACHE_BREAKS,
    ),
    ("not owned: same mtime", shared::same_mtime, CACHE_BREAKS),
    (
        "not owned: append with an old size",
        shared::append_with_an_old_size,
        HOLDS,
    ),
    (
        "not owned: append into a read page",
        shared::append_into_a_read_page,
        HOLDS,
    ),
    (
        "not owned: append beside a growth",
        shared::append_beside_a_growth,
        HOLDS,
    ),
    (
        "not owned: pwrite at the end beside a growth",
        shared::pwrite_beside_a_growth,
        HOLDS,
    ),
    (
        "not owned: fcntl O_APPEND beside a growth",
        shared::fcntl_append_beside_a_growth,
        HOLDS,
    ),
    (
        "not owned: RWF_APPEND beside a growth",
        shared::rwf_append_beside_a_growth,
        HOLDS,
    ),
    (
        "not owned: write over a read page",
        shared::write_over_a_read_page,
        HOLDS,
    ),
    (
        "not owned: write beside a dirty mapped page",
        shared::write_beside_a_dirty_page,
        HOLDS,
    ),
    (
        "not owned: dirty mapped pages",
        shared::shared_dirty_pages,
        HOLDS,
    ),
    (
        "not owned: mapped reads",
        shared::mapped_reads,
        CACHE_BREAKS,
    ),
    ("locked: fresh and flushed", locked::locked, HOLDS),
    (
        "locked: append to a longer file",
        locked::append_under_a_lock,
        HOLDS,
    ),
    (
        "locked: append to a file cut short",
        locked::append_after_a_cut,
        CACHE_BREAKS,
    ),
    (
        "locked: beside a read of the last page",
        locked::lock_beside_a_read,
        HOLDS,
    ),
    ("restored: at the first request", held::restored, HOLDS),
    ("restored: mapping only", held::restored_mapping, HOLDS),
    ("lost: dirty mapped pages", held::lost_dirty_pages, HOLDS),
    (
        "16 writers lock, append, unlock",
        locked::appenders,
        CACHE_RACES,
    ),
    (
        "old fd: flock and read after an append",
        old::lock_and_read,
        HOLDS,
    ),
    ("old fd: fstat after an append", old::length, CACHE_BREAKS),
    ("old fd: lseek(SEEK_END)", old::seek_end, CACHE_BREAKS),
    (
        "old fd: lseek(SEEK_END) a second later",
        old::seek_end_later,
        CACHE_BREAKS,
    ),
    ("old fd: O_APPEND under a lock", old::append, HOLDS),
    // The one false cell without the writeback cache: no lock, no request
    // before the write, so the kernel takes its own length (6.1 file.c:1356).
    (
        "old fd: position after O_APPEND, unlocked",
        old::position,
        NEVER,
    ),
    ("old fd: mmap after fstat", old::mapping, CACHE_BREAKS),
    (
        "old fd: fstat and read after a truncate",
        old::truncated,
        CACHE_BREAKS,
    ),
    (
        "old fd: O_APPEND after a truncate",
        old::append_after_truncate,
        HOLDS,
    ),
    ("old fd: mtime after a change", old::mtime, CACHE_BREAKS),
    ("new open after a truncate", old::new_open, HOLDS),
    (
        "descriptors from before and after share a mapping",
        old::shared_mapping,
        HOLDS,
    ),
    // Why DIRECT_IO only for `O_APPEND`: before 6.6 it cannot be mapped
    // shared (6.1 file.c:2507).
    (
        "DIRECT_IO maps shared from 6.6 on",
        old::direct_mapping,
        HOLDS,
    ),
    ("privileges, as ext4", privileges::as_ext4, HOLDS),
    ("requests to write a file", shared::requests_to_write, HOLDS),
];

/// A cell that has not ended by now hangs.
const LIMIT: Duration = Duration::from_secs(120);

pub fn run(dir: &Path) -> io::Result<()> {
    let writeback = usize::from(std::env::var_os(super::WRITEBACK).is_some());
    let mut wrong = 0;
    for (name, cell, holds) in CELLS {
        let mounts = Mounts {
            a: dir.join("a"),
            b: dir.join("b"),
        };
        let (done, ended) = std::sync::mpsc::channel();
        let began = Instant::now();
        let cell = *cell;
        thread::spawn(move || done.send(cell(&mounts)));
        let result = match ended.recv_timeout(LIMIT) {
            Ok(result) => result,
            Err(e) => {
                println!("CELL WRONG {name}: hung or panicked ({e})");
                std::process::exit(3);
            }
        };
        let expected = holds.get(writeback).copied().unwrap_or(Holds);
        let as_expected = match expected {
            Holds => result.is_ok(),
            Breaks => result.is_err(),
            Races => true,
        };
        wrong += u32::from(!as_expected);
        let verdict = match (&result, as_expected) {
            (Ok(()), true) => "PASS",
            (Err(_), true) => "RED",
            _ => "WRONG",
        };
        let why = result.err().map_or_else(String::new, |e| format!(": {e}"));
        println!(
            "CELL {verdict} {name} ({} ms){why}",
            began.elapsed().as_millis()
        );
    }
    println!(
        "CELLS writeback={writeback}: {} run, {wrong} not as the table says",
        CELLS.len()
    );
    check("a cell is not as the table says", wrong == 0)
}
