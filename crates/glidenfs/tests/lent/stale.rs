//! An answer the server gave before a change made here says nothing of what was
//! changed: it is held back on the way, the change is made, and it arrives.
use super::{LENDS, check, counts, joined};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::FileExt,
    path::Path,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const WRITTEN: &[u8] = b"written here";

/// Each folder's `sub/target`, empty, made at the server before the mount has
/// seen the export: behind the server's back, so nothing may be lent yet.
fn plant(export: &Path, folders: &[&str]) -> io::Result<()> {
    for folder in folders {
        let sub = export.join(folder).join("sub");
        fs::create_dir_all(&sub)?;
        File::create(sub.join("target"))?;
        File::create(sub.join("other"))?;
    }
    Ok(())
}

/// `folder/sub/target`, open, so the kernel keeps it and its name.
fn opened(folder: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(folder.join("sub/target"))
}

/// Have the proxy keep back the answer to the next request that says `naming`
/// (any that does more than keep the session, if empty), and `ask` it.
fn held<T: Send + 'static>(
    dir: &Path,
    naming: &str,
    ask: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<JoinHandle<io::Result<T>>> {
    let staged = dir.join("hold.new");
    fs::write(&staged, naming)?;
    fs::rename(staged, dir.join("hold"))?;
    let asking = thread::spawn(ask);
    let began = Instant::now();
    while !dir.join("held").exists() {
        check(
            || format!("nothing was asked of {naming:?}"),
            began.elapsed() < LENDS && !asking.is_finished(),
        )?;
        thread::sleep(Duration::from_millis(5));
    }
    Ok(asking)
}

/// Write, let the held answer in, and see that what was written stands.
fn written_under<T>(
    what: &str,
    dir: &Path,
    path: &Path,
    open: Option<File>,
    asking: JoinHandle<io::Result<T>>,
    old: &mut Vec<String>,
) -> io::Result<()> {
    let before = counts::read(dir, "p")?;
    // With no open given, one made now, under the grant.
    let file = match open {
        Some(file) => file,
        None => OpenOptions::new().write(true).open(path)?,
    };
    file.write_all_at(WRITTEN, 0)?;
    fs::remove_file(dir.join("held"))?;
    joined(what, asking)?;
    let size = fs::metadata(path)?.len();
    let read = fs::read(path)?;
    if size != WRITTEN.len() as u64 || read != WRITTEN {
        old.push(format!("{what}: size {size}, {read:?}"));
        return Ok(());
    }
    // Else the write went the plain way and nothing was tried.
    file.sync_all()?;
    check(
        || format!("{what}: the folder was not lent"),
        counts::read(dir, "p")?.0 > before.0,
    )?;
    println!("LENT {what}: an old answer changed nothing");
    Ok(())
}

pub(crate) fn run(dir: &Path, mount: &Path, export: &Path) -> io::Result<()> {
    let folders = ["plain", "attributes", "learnt", "trusted"];
    plant(export, &folders)?;
    // Everything is opened with nothing lent, so that once the export is lent
    // no `sub` has been learnt and no `target` is known to be up to date.
    let unlent = dir.join("unlent");
    File::create(&unlent)?;
    let [plain, attributes, learnt, trusted] = folders.map(|folder| mount.join(folder));
    let _plain = opened(&plain)?;
    let kept = opened(&attributes)?;
    let written = opened(&learnt)?;
    let asked_late = opened(&trusted)?;
    let mut old = Vec::new();

    // A lookup sent the plain way, answered after the folder is lent and the
    // file written.
    let path = plain.join("sub/target");
    let asked = path.clone();
    let asking = held(dir, "target", move || fs::metadata(asked))?;
    fs::remove_file(&unlent)?;
    // The ask was waiting at the proxy, so it takes no longer than a call. A
    // probe would ask for the folder over what is lent, and wait for ever.
    thread::sleep(Duration::from_secs(3));
    written_under("plain lookup", dir, &path, None, asking, &mut old)?;

    // The attributes of an open file, asked for under the grant.
    let path = attributes.join("sub/target");
    let asking = held(dir, "", move || kept.metadata())?;
    written_under("getattr", dir, &path, None, asking, &mut old)?;

    // The object's attributes among those of a folder being learnt: the first
    // request here is its listing, the folder itself being known. An open made
    // here would wait for the folder to be learnt, so the old one writes.
    let path = learnt.join("sub/target");
    let other = learnt.join("sub/other");
    fs::metadata(learnt.join("sub"))?;
    let asking = held(dir, "", move || fs::metadata(other))?;
    written_under("folder learnt", dir, &path, Some(written), asking, &mut old)?;
    check(
        || format!("old answers laid over writes: {old:?}"),
        old.is_empty(),
    )?;
    given_back_meanwhile(dir, asked_late)
}

/// The attributes of an open file are asked for under the grant, and the
/// folder goes to another before the answer is here: the guest kernel is not
/// trusted with them, and asks again.
fn given_back_meanwhile(dir: &Path, file: File) -> io::Result<()> {
    let asking = held(dir, "", move || file.metadata().map(|_| file))?;
    // Returns once the folder has been given back: the holder's own calls are
    // on another connection.
    let rival = dir.join("b").join("trusted").join("beside");
    joined("the rival", thread::spawn(move || fs::write(rival, b"b")))?;
    fs::remove_file(dir.join("held"))?;
    let file = joined("the held getattr", asking)?;
    // Nothing gets through: only what the kernel was trusted with answers.
    fs::write(dir.join("cut"), b"")?;
    let again = thread::spawn(move || file.metadata().map(drop));
    thread::sleep(Duration::from_millis(500));
    let trusted = again.is_finished();
    fs::remove_file(dir.join("cut"))?;
    joined("the getattr again", again)?;
    check(
        || "the kernel was trusted with a file of a folder given back".into(),
        !trusted,
    )?;
    println!("LENT no trust after the folder went back");
    Ok(())
}
