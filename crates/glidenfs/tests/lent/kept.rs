//! More files deleted while open than the server keeps for one owner: the ones
//! past its count are removed by the server, as any full grant's calls are. No
//! call fails, every open file keeps its bytes and takes more, and nothing the
//! log had is lost.
use super::{PATIENCE, at, borrow, check};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

/// What this phase's server keeps for one owner.
pub(super) const MOST: usize = 8;
const FILES: usize = 20;

/// The files are there before anything is lent: the holder has created none.
pub(super) fn made(export: &Path) -> io::Result<()> {
    let folder = export.join("v000").join("k");
    fs::create_dir(&folder)?;
    (0..FILES).try_for_each(|n| fs::write(folder.join(format!("f{n}")), was(n)))
}

fn was(n: usize) -> String {
    format!("content of f{n:02}")
}

/// Every second name is taken by a rename over it, the others by a remove.
fn replaced(n: usize) -> bool {
    n % 2 == 1
}

/// The hidden names at the server: an owner's, and those for plain opens, which
/// carry no owner.
fn kept(export: &Path) -> io::Result<(usize, usize)> {
    let (mut owned, mut plain) = (0, 0);
    for entry in fs::read_dir(export.join(".glidenfs-new-kept"))? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with(&format!("{:032x}-", 0)) {
            plain += 1;
        } else {
            owned += 1;
        }
    }
    Ok((owned, plain))
}

/// A folder's link count is 2 and one for each folder a listing shows.
fn counted(folder: &Path) -> io::Result<()> {
    let mut shown = 0;
    for entry in fs::read_dir(folder).map_err(at(folder))? {
        shown += u64::from(entry?.file_type()?.is_dir());
    }
    let links = fs::metadata(folder).map_err(at(folder))?.nlink();
    check(
        || format!("{links} links with {shown} folders in {}", folder.display()),
        links == 2 + shown,
    )
}

pub(super) fn run(dir: &Path) -> io::Result<()> {
    let folder = dir.join("k").join("k");
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?).join("v000");
    borrow(&folder)?;
    let mut open = Vec::new();
    for n in 0..FILES {
        let path = folder.join(format!("f{n}"));
        let options = OpenOptions::new().read(true).write(true).open(&path);
        open.push(options.map_err(at(&path))?);
    }
    for n in 0..FILES {
        let path = folder.join(format!("f{n}"));
        if replaced(n) {
            let new = folder.join(format!("t{n}"));
            fs::write(&new, b"new").map_err(at(&new))?;
            fs::rename(&new, &path).map_err(at(&path))?;
        } else {
            fs::remove_file(&path).map_err(at(&path))?;
        }
    }
    File::open(&folder)?.sync_all().map_err(at(&folder))?;
    for (n, file) in open.iter().enumerate() {
        let mut read = vec![0; was(n).len()];
        file.read_exact_at(&mut read, 0)?;
        check(
            || format!("open f{n} reads {read:?}"),
            read == was(n).as_bytes(),
        )?;
        file.write_all_at(b"MORE", 0)?;
        file.sync_all()?;
        file.read_exact_at(&mut read, 0)?;
        check(
            || format!("open f{n} lost a write"),
            read.starts_with(b"MORE"),
        )?;
    }
    // As many for the owner as it said it had room for, and not one more. The
    // others are open at the server, which keeps those for as long.
    let (owned, plain) = kept(&export)?;
    check(
        || format!("the server keeps {owned} files of the owner's and {plain} for their opens"),
        (owned, plain) == (MOST, FILES - MOST),
    )?;
    let wanted: Vec<String> = (0..FILES)
        .filter(|n| replaced(*n))
        .map(|n| format!("f{n}"))
        .collect();
    let began = Instant::now();
    for seen in [&folder, &export.join("k")] {
        loop {
            let mut names = Vec::new();
            for entry in fs::read_dir(seen)? {
                let name = entry?.file_name().to_string_lossy().into_owned();
                if !name.starts_with("probe") {
                    names.push(name);
                }
            }
            names.sort_by_key(|name| name[1..].parse::<usize>().unwrap_or(usize::MAX));
            if names == wanted {
                break;
            }
            check(
                || format!("{} holds {names:?}", seen.display()),
                began.elapsed() < PATIENCE,
            )?;
            thread::sleep(Duration::from_millis(100));
        }
        for name in &wanted {
            check(
                || format!("{name} in {}", seen.display()),
                fs::read(seen.join(name))? == b"new",
            )?;
        }
    }
    drop(open);
    let began = Instant::now();
    while kept(&export)?.1 != 0 {
        check(
            || "files nobody has open are kept".into(),
            began.elapsed() < PATIENCE,
        )?;
        thread::sleep(Duration::from_millis(100));
    }
    // The server has made its hidden folder: the root does not count it.
    let root = dir.join("k");
    counted(&root)?;
    borrow(&root)?;
    let more = root.join("more");
    fs::create_dir(&more).map_err(at(&more))?;
    counted(&root)?;
    // The log goes on: nothing was ended.
    let after = folder.join("after");
    fs::write(&after, b"after").map_err(at(&after))?;
    File::open(&after)?.sync_all().map_err(at(&after))?;
    check(
        || "what was written after".into(),
        fs::read(export.join("k").join("after"))? == b"after",
    )?;
    println!("KEPT {FILES} files deleted while open, {MOST} kept for the log: none lost");
    Ok(())
}
