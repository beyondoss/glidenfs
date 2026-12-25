//! A delete that ran at the server, its worker killed before the program is
//! answered, the folder lent in between.
use super::{LENDS, PATIENCE, check, joined, signal, within, without_server};
use rustix::process::Signal;
use std::{
    fs::{self, File},
    io,
    path::Path,
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

/// What is deleted.
const NAME: &str = "deleted-once";
/// NFSv4.1 REMOVE (RFC 8881 §18.25).
const REMOVE: u32 = 28;

fn until(what: &str, mut done: impl FnMut() -> bool) -> io::Result<()> {
    let began = Instant::now();
    while !done() {
        check(
            || format!("{what}: not in time"),
            began.elapsed() < PATIENCE && began.elapsed() < LENDS,
        )?;
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

pub(crate) fn run(dir: &Path, export: &Path) -> io::Result<()> {
    let (unlent, held) = (dir.join("unlent"), dir.join("held"));
    let (here, there) = (dir.join("k").join("crossed"), export.join("crossed"));
    // Nothing is lent to this mount yet: what it asks to borrow stays on the
    // way.
    fs::write(&unlent, b"")?;
    fs::create_dir(&here)?;
    let path = here.join(NAME);
    File::create(&path)?;
    fs::metadata(&path)?;
    // The answer to the REMOVE, and only that: the operation and the name as
    // they are on the wire.
    let mut naming = REMOVE.to_be_bytes().to_vec();
    naming.extend(u32::try_from(NAME.len()).unwrap_or(0).to_be_bytes());
    naming.extend(NAME.as_bytes());
    fs::write(dir.join("hold.new"), &naming)?;
    fs::rename(dir.join("hold.new"), dir.join("hold"))?;
    let (deleted, inside) = (path.clone(), here.clone());
    let deleting = thread::spawn(move || fs::remove_file(deleted));
    until("the delete on its way", || held.exists())?;
    until("the delete run", || !there.join(NAME).exists())?;
    // The borrow goes on, on the link's own connection. Nothing tells when the
    // grant is here; whether it was is seen below.
    fs::remove_file(&unlent)?;
    thread::sleep(Duration::from_secs(3));
    signal(&fs::read_to_string(dir.join("pid-k"))?, Signal::KILL)?;
    fs::remove_file(&held)?;
    let answer = joined("the delete", thread::spawn(move || Ok(deleting.join())))?
        .map_err(|_| io::Error::other("the delete panicked"))?;
    // The name made anew with the server stopped: the folder was lent, so the
    // above was about that, and nothing of the delete still holds the name.
    let (_descriptor, inside) = within(&inside)?;
    // A name still held keeps the write waiting for ever: a new worker ends
    // the record, so that this fails and does not hang.
    let worker = fs::read_to_string(dir.join("pid-k"))?;
    let (written, waiting) = mpsc::channel::<()>();
    let rescue = thread::spawn(move || {
        if waiting.recv_timeout(Duration::from_secs(10)) == Err(RecvTimeoutError::Timeout) {
            drop(signal(&worker, Signal::KILL));
        }
    });
    let alone = without_server(move || fs::write(inside.join(NAME), b""))?.is_some();
    drop(written);
    rescue.join().map_err(|_| io::Error::other("the rescue panicked"))?;
    println!("LENT a delete over a kill: told {answer:?}, the folder lent: {alone}");
    check(
        || format!("the delete ran, and its program was told: {answer:?}"),
        answer.is_ok(),
    )?;
    check(|| "the name is still held after its delete".into(), alone)
}
