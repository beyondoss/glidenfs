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
/// Far longer than the scenario takes.
const STUCK: Duration = Duration::from_secs(30);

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

/// A record that is never ended keeps calls on its names waiting for ever, also
/// ones made here with no limit on the wait. A new worker ends such records, so
/// one is started while the scenario is stuck, and the test then fails.
pub(crate) fn run(dir: &Path, export: &Path) -> io::Result<()> {
    let worker = dir.join("pid-k");
    let (ended, running) = mpsc::channel::<()>();
    let rescue = thread::spawn(move || {
        let mut stuck = false;
        while running.recv_timeout(STUCK) == Err(RecvTimeoutError::Timeout) {
            stuck = true;
            drop(fs::read_to_string(&worker).and_then(|pid| signal(&pid, Signal::KILL)));
        }
        stuck
    });
    let done = deleted(dir, export);
    drop(ended);
    let stuck = rescue
        .join()
        .map_err(|_| io::Error::other("the rescue panicked"))?;
    check(|| "a name was still held after its request".into(), !stuck)?;
    done
}

fn deleted(dir: &Path, export: &Path) -> io::Result<()> {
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
    // The borrow goes on, on the link's own connection, and the worker says
    // when it holds the grant. A call in the folder cannot tell: the delete
    // holds the folder until it is answered.
    let granted = || -> io::Result<usize> {
        let said = fs::read_to_string(dir.join("said-k"))?;
        Ok(said.matches("lent: grant").count())
    };
    let before = granted()?;
    fs::remove_file(&unlent)?;
    until("the folder lent", || {
        granted().is_ok_and(|now| now > before)
    })?;
    signal(&fs::read_to_string(dir.join("pid-k"))?, Signal::KILL)?;
    fs::remove_file(&held)?;
    let answer = joined("the delete", thread::spawn(move || Ok(deleting.join())))?
        .map_err(|_| io::Error::other("the delete panicked"))?;
    // The name made anew with the server stopped: the folder was lent, so the
    // above was about that, and nothing of the delete still holds the name.
    let (_descriptor, inside) = within(&inside)?;
    let alone = without_server(move || fs::write(inside.join(NAME), b""))?.is_some();
    println!("LENT a delete over a kill: told {answer:?}, the folder lent: {alone}");
    check(
        || format!("the delete ran, and its program was told: {answer:?}"),
        answer.is_ok(),
    )?;
    check(|| "the name is still held after its delete".into(), alone)
}
