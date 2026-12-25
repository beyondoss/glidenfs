//! An unmount hands everything back, so the next mount waits for nothing; and
//! with a server that does not answer it still ends.
use super::{
    PID, borrow, check, mounted, mounted_saying, rare, signal_server, through, unmounted, variable,
    within,
};
use rustix::{
    fs::{Timespec, Timestamps, futimens},
    process::Signal,
};
use std::{
    fs::{self, File},
    io::{self, Write},
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// What a later mount may take to show what was written before the unmount.
const AT_ONCE: Duration = Duration::from_secs(1);
/// An unmount gives a silent server ten seconds.
const BOUNDED: Duration = Duration::from_secs(20);
const UNSYNCED: &[u8] = b"written just before the unmount";
const SYNCED: &[u8] = b"fsynced before the server stopped";
/// Files left unsent: two changes each, each held [`super::SLOWED`] on the
/// way, so twice an unmount's ten seconds in all.
const BACKLOG: usize = 100;
const LIMIT: Duration = Duration::from_secs(10);
/// Years 0 and 2147483647 (generic/634): past what ext4 keeps.
const FAR: [(&str, i64); 2] = [
    ("oldest", -62_167_219_200),
    ("newest", 67_767_976_233_532_799),
];

/// What the mount says the times of the files of [`FAR`] are.
fn times(folder: &Path) -> io::Result<String> {
    let mut all = String::new();
    for (name, _) in FAR {
        let had = fs::metadata(folder.join(name))?;
        all += &format!("{name}: {} {}\n", had.mtime(), had.mtime_nsec());
    }
    Ok(all)
}

/// Set times out of range while lent, and note what the lent folder then says.
fn set_far(folder: &Path) -> io::Result<()> {
    for (name, seconds) in FAR {
        let file = File::create(folder.join(name))?;
        let time = Timespec {
            tv_sec: seconds,
            tv_nsec: 7,
        };
        let times = Timestamps {
            last_access: time,
            last_modification: time,
        };
        futimens(&file, &times)?;
    }
    // Beside the mounts, where the test reads it with this one gone.
    let beside = folder
        .ancestors()
        .nth(2)
        .ok_or(io::ErrorKind::InvalidInput)?;
    fs::write(beside.join("times"), times(folder)?)
}

/// Changes logged while the server cannot be reached, which then takes them
/// one slowly after another.
pub(super) fn backlog(dir: &Path) -> io::Result<()> {
    let folder = dir.join("e").join("backlog");
    fs::create_dir(&folder)?;
    borrow(&folder)?;
    let (_held, path) = within(&folder)?;
    let cut = dir.join("cut");
    fs::write(&cut, b"")?;
    for i in 0..BACKLOG {
        fs::write(path.join(format!("{i}")), format!("{i}"))?;
    }
    fs::write(dir.join("slow"), b"")?;
    fs::remove_file(&cut)
}

/// Written, not fsynced, and the mount goes.
pub(super) fn written(folder: &Path) -> io::Result<()> {
    fs::create_dir(folder)?;
    borrow(folder)?;
    fs::write(folder.join("unsynced"), UNSYNCED)?;
    set_far(folder)
}

/// One file fsynced, one not, and the server stops answering.
pub(super) fn cut_off(folder: &Path) -> io::Result<()> {
    fs::create_dir(folder)?;
    borrow(folder)?;
    let mut synced = File::create(folder.join("synced"))?;
    synced.write_all(SYNCED)?;
    synced.sync_all()?;
    File::open(folder)?.sync_all()?;
    fs::write(folder.join("unsent"), b"never sent")?;
    signal_server(&variable(PID)?, Signal::STOP)
}

pub(super) fn run(dir: &Path, server: u32, address: SocketAddr) -> io::Result<()> {
    let said = dir.join("said-e");
    let e = mounted_saying(dir, "e", address, Some(File::create(&said)?))?;
    rare::run(dir, "left", server)?;
    unmounted(dir, "e", e)?;
    // The server took the goodbye: every grant went back before it was said.
    let said = fs::read_to_string(said)?;
    check(
        || format!("an unmount with nothing left said: {said}"),
        !said.contains("without a goodbye"),
    )?;
    let began = Instant::now();
    let f = mounted(dir, "f", address)?;
    fs::metadata(dir.join("f"))?;
    let read = fs::read(dir.join("f").join("left").join("unsynced"))?;
    let took = began.elapsed();
    check(|| format!("after the unmount: {read:?}"), read == UNSYNCED)?;
    check(|| format!("the next mount took {took:?}"), took < AT_ONCE)?;
    let lent = fs::read_to_string(dir.join("times"))?;
    let kept = times(&dir.join("f").join("left"))?;
    check(
        || format!("times in the lent folder:\n{lent}after it went back:\n{kept}"),
        lent == kept,
    )?;
    unmounted(dir, "f", f)?;
    println!("LENT unmounted, and the next mount was answered in {took:?}");

    let e = mounted(dir, "e", address)?;
    rare::run(dir, "cut-off", server)?;
    let began = Instant::now();
    unmounted(dir, "e", e)?;
    let took = began.elapsed();
    signal_server(&server.to_string(), Signal::CONT)?;
    check(|| format!("the unmount took {took:?}"), took < BOUNDED)?;
    let f = mounted(dir, "f", address)?;
    let read = fs::read(dir.join("f").join("cut-off").join("synced"))?;
    check(|| format!("what was fsynced: {read:?}"), read == SYNCED)?;
    unmounted(dir, "f", f)?;
    println!("LENT unmounted past a stopped server in {took:?}");

    // The mount before this one is the one that ended without a goodbye.
    let said = dir.join("said-after");
    let log = File::create(&said)?;
    let e = mounted_saying(dir, "e", through(address, dir.join("cut"))?, Some(log))?;
    rare::run(dir, "backlog", server)?;
    let began = Instant::now();
    unmounted(dir, "e", e)?;
    let took = began.elapsed();
    // On the server's own disk, now: the relay goes on carrying what it was
    // given, which a guest that is deleted here would not.
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?).join("v000");
    for i in 0..BACKLOG {
        let kept = fs::read_to_string(export.join("backlog").join(format!("{i}")));
        check(
            || format!("after the unmount, file {i} at the server: {kept:?}"),
            kept.as_ref().is_ok_and(|kept| *kept == format!("{i}")),
        )?;
    }
    fs::remove_file(dir.join("slow"))?;
    check(|| format!("the unmount took only {took:?}"), took > LIMIT)?;
    let said = fs::read_to_string(said)?;
    check(
        || format!("after a mount that said no goodbye: {said}"),
        !said.contains("without a goodbye"),
    )?;
    println!("LENT unmounted after the server had taken it all, {took:?}");
    Ok(())
}
