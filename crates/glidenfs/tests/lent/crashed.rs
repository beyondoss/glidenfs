//! A guest, a server or both crash with changes unsaved. Saving goes on, and
//! nothing is told it is saved that is not.
use super::{
    LENDS, PATIENCE, PID, borrow, check, forget_owners, joined, mounted, mounted_saying, rare,
    server::Server, signal_server, unmounted, variable, within,
};
use rustix::process::Signal;
use std::{
    fs::{self, File},
    io,
    net::SocketAddr,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    process::Command,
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

/// The directory under `root` the server keeps its owners in.
fn owners_kept(root: &Path) -> io::Result<Option<PathBuf>> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_name() == "ownership" {
            return Ok(Some(root.to_path_buf()));
        }
        if entry.file_type()?.is_dir()
            && let Some(kept) = owners_kept(&entry.path())?
        {
            return Ok(Some(kept));
        }
    }
    Ok(None)
}

/// Copy the table and the marks, a mark's attribute with its file.
fn copy(from: &Path, to: &Path) -> io::Result<()> {
    for entry in fs::read_dir(from)? {
        let name = entry?.file_name();
        let kept = name.to_string_lossy();
        if kept == "ownership" || kept.starts_with("mark-") {
            let status = Command::new("cp")
                .arg("-a")
                .arg(from.join(&name))
                .arg(to.join(&name))
                .status()?;
            check(|| format!("cp ended: {status}"), status.success())?;
        }
    }
    Ok(())
}

/// The server's table of owners goes back while a holder that has saved is
/// idle and holds nothing: once destroyed, once to an older copy.
pub(super) fn restored(dir: &Path, server: &mut Server) -> io::Result<()> {
    for (name, reader, older) in [("i", "ir", false), ("o", "or", true)] {
        let said = dir.join(format!("said-{name}"));
        let holder = mounted_saying(dir, name, server.address(), Some(File::create(&said)?))?;
        let other = mounted(dir, reader, server.address())?;
        rare::run(dir, &format!("saved-{name}"), server.id())?;
        let copied = dir.join("older");
        let kept = owners_kept(server.root())?;
        let kept = kept.ok_or_else(|| io::Error::other("the server kept no owners"))?;
        if older {
            fs::create_dir(&copied)?;
            copy(&kept, &copied)?;
        }
        rare::run(dir, &format!("given-back-{name}"), server.id())?;
        let closing = if older {
            // Unsent when the server dies: the holder has something to say to
            // the next one, which begins with HELLO.
            rare::run(dir, &format!("unsent-{name}"), server.id())?;
            None
        } else {
            // Open at the server when it dies, and closed while it is down:
            // the CLOSE fails, and must not leave the holder waiting for it
            // for good.
            let second = format!("{name}/restored-{name}/second");
            Some(File::open(dir.join(second))?)
        };
        server.kill()?;
        let closing = closing.map(|open| {
            thread::spawn(move || {
                drop(open);
                io::Result::Ok(())
            })
        });
        if older {
            copy(&copied, &kept)?;
        } else {
            let forgotten = forget_owners(server.root())?;
            check(|| "the server kept no owners".into(), forgotten > 0)?;
        }
        server.restart()?;
        if let Some(closing) = closing {
            joined("closing", closing)?;
        }
        // The older table still has the holder, short of what it saved, and
        // the server says so to its HELLO: waited for with no program there,
        // whose calls could have the holder's grant ended first. A destroyed
        // table has no holder, and the loss is heard at the next grant.
        if older {
            until("the loss to be said to a HELLO", || {
                fs::read_to_string(&said).is_ok_and(|said| said.contains("that it had saved: lost"))
            })?;
        }
        if let Err(e) = rare::run(dir, &format!("restored-{name}"), server.id()) {
            println!("LENT {name} said: {}", fs::read_to_string(&said)?);
            return Err(e);
        }
        unmounted(dir, name, holder)?;
        unmounted(dir, reader, other)?;
        let said = fs::read_to_string(said)?;
        check(
            || format!("the loss was not said: {said}"),
            said.contains("that it had saved: lost"),
        )?;
    }
    println!("LENT a table of owners destroyed or restored is said, and saving goes on");
    Ok(())
}

/// Borrow, and save something.
pub(super) fn saved(holder: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    borrow(holder)?;
    let file = File::create(holder.join("first"))?;
    file.write_all_at(b"first", 0)?;
    file.sync_all()?;
    File::open(holder)?.sync_all()
}

/// Save more, past any copy taken, and be asked for the folder: nothing is
/// left unsent and nothing is held.
pub(super) fn given_back(holder: &Path, elsewhere: &Path) -> io::Result<()> {
    borrow(holder)?;
    for i in 0..20 {
        File::create(holder.join(format!("more{i}")))?;
    }
    let file = File::create(holder.join("second"))?;
    file.write_all_at(b"second", 0)?;
    file.sync_all()?;
    File::open(holder)?.sync_all()?;
    check(
        || "the other mount reads another second file".into(),
        fs::read(elsewhere.join("second"))? == b"second",
    )
}

/// Lent the folder, with the server silent: a change that stays in the log.
/// The server is left stopped.
pub(super) fn unsent(holder: &Path) -> io::Result<()> {
    borrow(holder)?;
    let (_held, path) = within(holder)?;
    signal_server(&variable(PID)?, Signal::STOP)?;
    fs::write(path.join("unsent"), b"unsent")
}

/// The holder is lent the folder again, and what it saves then reaches the
/// server.
pub(super) fn after_restore(
    holder: &Path,
    export: &Path,
    said: &Path,
    unsent: bool,
) -> io::Result<()> {
    let (holder, export, said) = (
        holder.to_path_buf(),
        export.to_path_buf(),
        said.to_path_buf(),
    );
    bounded("saving after the table of owners went back", move || {
        // The holder learns of its loss when it next asks for a folder, and
        // what is open then fails: so these writes may, and the saving that
        // is checked begins once the loss is said.
        rare::until("the loss to be said", LENDS, || {
            let heard = fs::read_to_string(&said)
                .is_ok_and(|said| said.contains("that it had saved: lost"));
            if !heard {
                let _written = fs::write(holder.join("asking"), b"asking");
                let _removed = fs::remove_file(holder.join("asking"));
            }
            heard
        })?;
        borrow(&holder)?;
        let file = File::create(holder.join("after"))?;
        file.write_all_at(b"after", 0)?;
        file.sync_all()?;
        let folder = File::open(&holder)?;
        // What was made there and never sent is lost, and the folder says so
        // once.
        if unsent {
            let said = folder.sync_all().err().and_then(|e| e.raw_os_error());
            check(
                || format!("the folder of a lost file: fsync said {said:?}"),
                said == Some(rustix::io::Errno::IO.raw_os_error()),
            )?;
        }
        folder.sync_all()?;
        rare::same_at_the_server(&holder, &export)
    })
}
