//! On a real kernel: what it may answer without the client,
//! held against it while a second sandbox changes the same files.
//!
//! One file system in memory, mounted twice by this process, which opens
//! nothing on either mount: mount `a` is the sandbox under test, mount `b` the
//! other one, whose changes `a`'s kernel cannot see coming. The programs are
//! child processes. Every cell says whether it holds without the writeback
//! cache and with it; both runs must come out as their column says, so what the
//! cache breaks stays red . `guest.sh` runs this as PID 1
//! of the 6.1 guest.
#![allow(clippy::disallowed_methods, reason = "a test may panic")]
#![allow(clippy::indexing_slicing, reason = "fixed buffers of this test")]
mod cells;
#[path = "../guest/mod.rs"]
mod guest;
mod map;
mod model;
mod store;

use glidenfs_client::{
    cache,
    fuse::{self, Config, Notifier, flag},
};
use std::{io, path::PathBuf, process::Command, sync::Arc, thread, time::Duration};

const ROLE: &str = "GNFS_FUSE_ROLE";
const DIR: &str = "GNFS_FUSE_DIR";
/// Requests held at once, per mount: more than the eight lockers that wait.
const SLOTS: usize = 24;

/// The second run asks for the writeback cache, to keep red what it breaks.
const WRITEBACK: &str = "GNFS_WRITEBACK";

fn config() -> Config {
    let writeback = std::env::var_os(WRITEBACK).is_some();
    Config {
        slots: SLOTS,
        max_write: 128 << 10,
        flags: cache::INIT_FLAGS | if writeback { flag::WRITEBACK_CACHE } else { 0 },
    }
}

fn again(role: &str) -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env(ROLE, role);
    Ok(command)
}

/// Mount twice, serve both, and run the programs.
fn parent() -> io::Result<()> {
    let dir = PathBuf::from(format!("/tmp/gnfs-cache-{}", std::process::id()));
    let config = config();
    let mut devices = Vec::new();
    for name in ["a", "b"] {
        std::fs::create_dir_all(dir.join(name))?;
        devices.push(fuse::attach(&dir.join(name), config)?);
    }
    let notifiers = [Notifier::new(&devices[0])?, Notifier::new(&devices[1])?];
    let store = Arc::new(store::Store::new(notifiers));
    for (mount, device) in devices.into_iter().enumerate() {
        let served = store::Served {
            store: Arc::clone(&store),
            mount,
        };
        thread::spawn(move || {
            if let Err(e) = fuse::serve(&device, config, Arc::new(served)) {
                eprintln!("serve: {e}");
                std::process::exit(2);
            }
        });
    }
    // The timer that notices a new generation when no request does.
    let poll = Arc::clone(&store);
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_millis(100));
            poll.observe_generation();
        }
    });
    let status = again("programs")?.env(DIR, &dir).status()?;
    for name in ["a", "b"] {
        fuse::detach(&dir.join(name))?;
    }
    if !status.success() {
        return Err(io::Error::other(format!("cells failed: {status}")));
    }
    Ok(())
}

/// Both runs, one after the other, each with mounts of its own.
fn both() -> io::Result<()> {
    let off = again("parent")?.status()?;
    let on = again("parent")?.env(WRITEBACK, "1").status()?;
    if !off.success() || !on.success() {
        return Err(io::Error::other(format!("off: {off}, writeback: {on}")));
    }
    Ok(())
}

fn main() -> io::Result<()> {
    // No named tests: a runner that lists finds none, and nothing runs.
    if std::env::args().any(|arg| arg == "--list") {
        return Ok(());
    }
    let dir = || {
        std::env::var_os(DIR)
            .map(PathBuf::from)
            .ok_or(io::ErrorKind::NotFound)
    };
    match std::env::var(ROLE).as_deref() {
        Ok("parent") => parent(),
        Ok("programs") => cells::run(&dir()?),
        Ok("writer") => cells::writer(&dir()?),
        Ok("both") => both(),
        _ if guest::is_init() => guest::init(|| again("both")),
        Ok("apply") => cells::apply(),
        _ => {
            // Fails, never skips, where there is no sudo.
            let status = Command::new("sudo")
                .args(["-n", "env", &format!("{ROLE}=both")])
                .arg(std::env::current_exe()?)
                .status()?;
            if !status.success() {
                return Err(io::Error::other(format!("the parent failed: {status}")));
            }
            Ok(())
        }
    }
}
