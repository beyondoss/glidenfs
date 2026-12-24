//! An unmount hands everything back, so the next mount waits for nothing; and
//! with a server that does not answer it still ends.
use super::{PID, borrow, check, mounted, rare, signal_server, unmounted, variable};
use rustix::process::Signal;
use std::{
    fs::{self, File},
    io::{self, Write},
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};

/// What a later mount may take to show what was written before the unmount.
const AT_ONCE: Duration = Duration::from_secs(1);
/// An unmount gives a silent server ten seconds.
const BOUNDED: Duration = Duration::from_secs(20);
const UNSYNCED: &[u8] = b"written just before the unmount";
const SYNCED: &[u8] = b"fsynced before the server stopped";

/// Written, not fsynced, and the mount goes.
pub(super) fn written(folder: &Path) -> io::Result<()> {
    fs::create_dir(folder)?;
    borrow(folder)?;
    fs::write(folder.join("unsynced"), UNSYNCED)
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
    let e = mounted(dir, "e", address)?;
    rare::run(dir, "left", server)?;
    unmounted(dir, "e", e)?;
    let began = Instant::now();
    let f = mounted(dir, "f", address)?;
    fs::metadata(dir.join("f"))?;
    let read = fs::read(dir.join("f").join("left").join("unsynced"))?;
    let took = began.elapsed();
    check(|| format!("after the unmount: {read:?}"), read == UNSYNCED)?;
    check(|| format!("the next mount took {took:?}"), took < AT_ONCE)?;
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
    Ok(())
}
