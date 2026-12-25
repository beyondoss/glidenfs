//! A guest, a server or both crash with changes unsaved. Saving goes on, and
//! nothing is told it is saved that is not.
use super::{
    PATIENCE, borrow, check, joined, mounted, rare, server::Server, signal_server, unmounted,
    variable,
};
use rustix::process::Signal;
use std::{
    fs::{self, File},
    io,
    net::SocketAddr,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

/// An entry of a small change takes one page of the ring.
const PAGE: usize = 4096;

fn until(what: &str, done: impl FnMut() -> bool) -> io::Result<()> {
    rare::until(what, PATIENCE, done)
}

/// The newest segment of the ring under `root`.
fn newest_segment(root: &Path, newest: &mut Option<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if path.is_dir() {
            newest_segment(&path, newest)?;
        } else if path.extension().is_some_and(|e| e == "ring")
            && newest
                .as_ref()
                .is_none_or(|n| n.file_name() < path.file_name())
        {
            *newest = Some(path);
        }
    }
    Ok(())
}

/// What a guest that crashed may have lost of its log: the last `entries`,
/// which its disk was never told to keep.
fn cut_ring(ring: &Path, entries: usize) -> io::Result<()> {
    let mut newest = None;
    newest_segment(ring, &mut newest)?;
    let path = newest.ok_or_else(|| io::Error::other("no segment to cut"))?;
    let bytes = fs::read(&path)?;
    let written = bytes
        .chunks(PAGE)
        .take_while(|page| page.iter().any(|b| *b != 0))
        .count();
    check(
        || format!("only {written} pages in the ring"),
        written > entries + 1,
    )?;
    let file = fs::OpenOptions::new().write(true).open(path)?;
    file.write_all_at(
        &vec![0; entries * PAGE],
        ((written - entries) * PAGE) as u64,
    )
}

/// Longer than the grace a restarted server makes everyone wait.
const LONG: Duration = Duration::from_secs(240);

/// Run `work`, which hangs where the log is stuck.
fn bounded(what: &str, work: impl FnOnce() -> io::Result<()> + Send + 'static) -> io::Result<()> {
    let work = thread::spawn(work);
    rare::until(what, LONG, || work.is_finished())?;
    joined(what, work)
}

/// The guest's disk keeps less of the log than the server has applied.
pub(super) fn cut_short(dir: &Path, address: SocketAddr, server: u32) -> io::Result<()> {
    fs::write(dir.join("boot-k"), "the first boot")?;
    let k = mounted(dir, "k", address)?;
    rare::run(dir, "before-cut", server)?;
    unmounted(dir, "k", k)?;
    signal_server(&server.to_string(), Signal::CONT)?;
    cut_ring(&dir.join("ring-k"), 8)?;
    fs::write(dir.join("boot-k"), "the second boot")?;
    let k = mounted(dir, "k", address)?;
    rare::run(dir, "after-cut", server)?;
    unmounted(dir, "k", k)
}

/// The server applies all of it, none of it synced, and is left stopped.
pub(super) fn before_cut(holder: &Path, export: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    borrow(holder)?;
    for i in 0..20 {
        File::create(holder.join(format!("a{i}")))?;
    }
    until("the server has them", || {
        (0..20).all(|i| export.join(format!("a{i}")).exists())
    })?;
    signal_server(&variable(super::PID)?, Signal::STOP)
}

/// New work in another folder takes positions the server must not take for
/// ones it has run.
pub(super) fn after_cut(mount: &Path, export: &Path) -> io::Result<()> {
    let (mount, export) = (mount.to_path_buf(), export.to_path_buf());
    bounded("work after a cut log", move || {
        let other = mount.join("other");
        fs::create_dir(&other)?;
        borrow(&other)?;
        for i in 0..20 {
            File::create(other.join(format!("b{i}")))?;
        }
        File::open(&other)?.sync_all()?;
        rare::same_at_the_server(&other, &export.join("other"))?;
        rare::same_at_the_server(&mount.join("cut"), &export.join("cut"))
    })?;
    println!("LENT a log cut short of the server loses nothing made after");
    Ok(())
}

/// A server restart with the answers to a create, a delete and a create of
/// one name never read: no handle ever comes for the first.
pub(super) fn unread(dir: &Path, server: &mut Server) -> io::Result<()> {
    let mut program = rare::command(dir, "unread", server.id())?.spawn()?;
    until("the changes run", || dir.join("ran").exists())?;
    server.kill()?;
    fs::write(dir.join("drop"), "")?;
    fs::remove_file(dir.join("held"))?;
    server.restart()?;
    fs::write(dir.join("restarted"), "")?;
    let status = program.wait()?;
    fs::remove_file(dir.join("drop"))?;
    check(|| format!("unread ended: {status}"), status.success())
}

pub(super) fn answers_unread(dir: &Path, export: &Path) -> io::Result<()> {
    let holder = dir.join("u").join("unread");
    let export = export.join("unread");
    fs::create_dir(&holder)?;
    borrow(&holder)?;
    let name = "name-never-answered";
    fs::write(dir.join("lose"), name)?;
    let path = holder.join(name);
    File::create_new(&path)?;
    fs::remove_file(&path)?;
    fs::write(&path, "two")?;
    until("all three run", || {
        dir.join("held").exists() && fs::read(export.join(name)).is_ok_and(|b| b == b"two")
    })?;
    fs::write(dir.join("ran"), "")?;
    until("the server again", || dir.join("restarted").exists())?;
    bounded("saving after unread answers", move || {
        let file = File::create(holder.join("after"))?;
        file.write_all_at(b"after", 0)?;
        file.sync_all()?;
        File::open(&holder)?.sync_all()?;
        rare::same_at_the_server(&holder, &export)
    })?;
    println!("LENT saving goes on after answers never read");
    Ok(())
}

/// Server and guest crash together, and the guest's disk lost the end of its
/// log, which the server's mark is past.
pub(super) fn both(dir: &Path, server: &mut Server) -> io::Result<()> {
    fs::write(dir.join("boot-m"), "the first boot")?;
    let m = mounted(dir, "m", server.address())?;
    rare::run(dir, "before-both", server.id())?;
    server.kill()?;
    unmounted(dir, "m", m)?;
    cut_ring(&dir.join("ring-m"), 100)?;
    server.restart()?;
    fs::write(dir.join("boot-m"), "the second boot")?;
    let m = mounted(dir, "m", server.address())?;
    rare::run(dir, "after-both", server.id())?;
    unmounted(dir, "m", m)
}

/// Renames of one name, none synced: each moves the server's mark.
pub(super) fn before_both(holder: &Path, export: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    borrow(holder)?;
    for i in 0..10 {
        fs::write(holder.join(format!("f{i}")), format!("f{i}"))?;
    }
    File::create(holder.join("x"))?.sync_all()?;
    File::open(holder)?.sync_all()?;
    for _ in 0..100 {
        fs::rename(holder.join("x"), holder.join("y"))?;
        fs::rename(holder.join("y"), holder.join("x"))?;
    }
    fs::rename(holder.join("x"), holder.join("last"))?;
    until("the server has the last rename", || {
        export.join("last").exists()
    })
}

/// New deletes and renames are done, not skipped as the lost ones' repeat.
pub(super) fn after_both(holder: &Path, export: &Path) -> io::Result<()> {
    let (holder, export) = (holder.to_path_buf(), export.to_path_buf());
    bounded("work after both crashed", move || {
        borrow(&holder)?;
        for i in 0..5 {
            fs::remove_file(holder.join(format!("f{i}")))?;
            fs::rename(
                holder.join(format!("f{}", i + 5)),
                holder.join(format!("g{i}")),
            )?;
        }
        File::open(&holder)?.sync_all()?;
        let gone = (0..10).all(|i| !export.join(format!("f{i}")).exists());
        let moved = (0..5).all(|i| export.join(format!("g{i}")).exists());
        check(
            || format!("said saved, and at the server: gone {gone}, moved {moved}"),
            gone && moved,
        )?;
        rare::same_at_the_server(&holder, &export)
    })?;
    println!("LENT deletes and renames after both crashed are done");
    Ok(())
}
