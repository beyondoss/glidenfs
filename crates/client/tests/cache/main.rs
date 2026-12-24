//! Design section 5 on a real kernel: what it may answer without the client,
//! held against it while a second sandbox changes the same files.
//!
//! One file system in memory, mounted twice by this process, which opens
//! nothing on either mount: mount `a` is the sandbox under test, mount `b` the
//! other one, whose changes `a`'s kernel cannot see coming. The programs are
//! child processes. `GNFS_RULE` asks for the writeback cache: `wb` alone,
//! to show what it breaks (audit F1), `ids` and `push` with a rule that tries
//! to repair it (`model::Rule`). `guest.sh` runs this as PID 1 of the 6.1
//! guest.
#![allow(clippy::indexing_slicing, reason = "fixed buffers of this test")]
mod cells;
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

fn config() -> Config {
    let writeback = model::Rule::asked() != model::Rule::Off;
    Config {
        slots: SLOTS,
        max_write: 128 << 10,
        flags: cache::INIT_FLAGS
            | if writeback { flag::WRITEBACK_CACHE } else { 0 }
            // `FUSE_HANDLE_KILLPRIV_V2`: not asked by the client yet.
            | if std::env::var_os("GNFS_KILLPRIV").is_some() {
                1 << 28
            } else {
                0
            },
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
    let again_fds = [devices[0].fuse.try_clone()?, devices[1].fuse.try_clone()?];
    let store = Arc::new(store::Store::new(notifiers, again_fds));
    for (mount, device) in devices.into_iter().enumerate() {
        let served = store::Served {
            store: Arc::clone(&store),
            mount,
        };
        thread::spawn(move || {
            if let Err(e) = fuse::serve(device, config, Arc::new(served)) {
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

/// PID 1 of a guest: the file systems a run needs, then the run, then off.
fn init() -> io::Result<()> {
    use rustix::mount::{MountFlags, mount};
    for (kind, at) in [
        ("devtmpfs", "/dev"),
        ("proc", "/proc"),
        ("sysfs", "/sys"),
        ("tmpfs", "/tmp"),
    ] {
        // devtmpfs may be mounted already.
        let _ = mount(kind, at, kind, MountFlags::empty(), c"");
    }
    let status = again("parent")?.status()?;
    println!("GUEST EXIT {}", status.code().unwrap_or(-1));
    rustix::system::reboot(rustix::system::RebootCommand::Restart)?;
    Ok(())
}

fn main() -> io::Result<()> {
    if std::process::id() == 1 && std::env::var_os(ROLE).is_none() {
        return init();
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
        _ => {
            // Fails, never skips, where there is no sudo.
            let mut sudo = Command::new("sudo");
            sudo.args(["-n", "env", &format!("{ROLE}=parent")]);
            for name in ["GNFS_RULE", "GNFS_KILLPRIV"] {
                if let Ok(value) = std::env::var(name) {
                    sudo.arg(format!("{name}={value}"));
                }
            }
            let status = sudo.arg(std::env::current_exe()?).status()?;
            if !status.success() {
                return Err(io::Error::other(format!("the parent failed: {status}")));
            }
            Ok(())
        }
    }
}
