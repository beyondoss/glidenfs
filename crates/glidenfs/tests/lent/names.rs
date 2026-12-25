//! The names of a lent folder that the guest kernel dropped are still known,
//! and a folder is listed with no request for each name. Counted on the wire.
use super::{PATIENCE, borrow, check, within};
use std::{
    fs::{self, File},
    io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

const FILES: usize = 300;

/// The requests of the server `work` makes by NFS.
fn requests(dir: &Path, work: impl FnOnce() -> io::Result<()>) -> io::Result<u64> {
    let (counting, noted) = (dir.join("counting"), dir.join("requests"));
    fs::write(&noted, "")?;
    fs::write(&counting, "")?;
    let done = work();
    fs::remove_file(&counting)?;
    done?;
    Ok(fs::metadata(&noted)?.len())
}

/// Have the guest kernel drop what it knows of every name and file not held.
fn forgotten() -> io::Result<()> {
    rustix::fs::sync();
    fs::write("/proc/sys/vm/drop_caches", "3")?;
    // FORGET has no answer to wait for.
    thread::sleep(Duration::from_secs(1));
    Ok(())
}

fn stat_all(folder: &Path, names: impl Iterator<Item = String>) -> io::Result<()> {
    for name in names {
        fs::metadata(folder.join(name))?;
    }
    Ok(())
}

fn files() -> impl Iterator<Item = String> {
    (0..FILES).map(|n| format!("f{n}"))
}

pub(crate) fn run(dir: &Path, export: &Path) -> io::Result<()> {
    let (there, held) = (export.join("names"), dir.join("k").join("names"));
    let other = dir.join("a").join("names");
    fs::create_dir_all(other.join("listed"))?;
    for name in files() {
        fs::write(other.join("listed").join(name), b"x")?;
    }
    borrow(&held)?;
    // Held open: no path to it is looked up again.
    let (_kept, path) = within(&held)?;
    let listed: PathBuf = path.join("listed");

    let first = requests(dir, || stat_all(&listed, files()))?;
    println!("LENT names, {FILES} files listed and read: {first} requests");
    check(
        || format!("a request for each name: {first} for {FILES}"),
        first < FILES as u64 / 10,
    )?;
    forgotten()?;
    let again = requests(dir, || stat_all(&listed, files()))?;
    println!("LENT names, read again after the guest forgot them: {again} requests");
    check(|| format!("forgotten names asked for: {again}"), again == 0)?;

    forgotten()?;
    let changed = requests(dir, || {
        fs::rename(listed.join("f0"), listed.join("g0"))?;
        fs::rename(listed.join("f1"), listed.join("f2"))?;
        fs::remove_file(listed.join("f3"))?;
        stat_all(&listed, ["g0".to_owned(), "f2".to_owned()].into_iter())?;
        for gone in ["f0", "f1", "f3"] {
            check(
                || format!("{gone} is still there"),
                !listed.join(gone).try_exists()?,
            )?;
        }
        Ok(())
    })?;
    println!("LENT names, kept names renamed and removed: {changed} requests");
    check(|| format!("asked for: {changed}"), changed == 0)?;
    File::open(&listed)?.sync_all()?;
    let began = Instant::now();
    while there.join("listed/f3").exists() || !there.join("listed/g0").exists() {
        check(
            || "the server has not the changes".into(),
            began.elapsed() < PATIENCE,
        )?;
        thread::sleep(Duration::from_millis(20));
    }

    // A folder renamed over an open one (xfstests generic/035).
    let over = path.join("over");
    for folder in ["a", "b"] {
        fs::create_dir_all(over.join(folder))?;
    }
    let open = File::open(over.join("b"))?;
    fs::rename(over.join("a"), over.join("b"))?;
    let links = open
        .metadata()
        .map_err(|e| io::Error::other(format!("fstat of the replaced folder: {e}")))?
        .nlink();
    let parent = fs::metadata(&over)?.nlink();
    println!("LENT names, a folder renamed over an open one: {links} links, {parent} above");
    check(
        || format!("links: {links} of the replaced folder, {parent} above"),
        links == 0 && parent == 3,
    )?;
    let open = File::open(over.join("b"))?;
    fs::remove_dir(over.join("b"))?;
    let links = open
        .metadata()
        .map_err(|e| io::Error::other(format!("fstat of the removed folder: {e}")))?
        .nlink();
    check(|| format!("links of a removed folder: {links}"), links == 0)?;

    // Another mount's change takes the folder back: the names are the server's.
    fs::rename(other.join("listed/f5"), other.join("listed/moved"))?;
    forgotten()?;
    let after = requests(dir, || {
        check(
            || "a name moved elsewhere is still found".into(),
            !listed.join("f5").try_exists()?,
        )?;
        stat_all(&listed, ["moved".to_owned()].into_iter())
    })?;
    println!("LENT names, after the folder went back: {after} requests");
    check(|| "nothing was asked".into(), after > 0)
}
