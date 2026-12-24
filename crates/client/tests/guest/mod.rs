//! A test as PID 1 of a guest (`guest.sh`).
use std::{io, process::Command};

pub fn is_init() -> bool {
    std::process::id() == 1
}

/// The file systems a test needs, then `run`, then off.
pub fn init(run: impl FnOnce() -> io::Result<Command>) -> io::Result<()> {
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
    // Only now: finding this binary again reads /proc.
    let status = run()?.status()?;
    println!("GUEST EXIT {}", status.code().unwrap_or(-1));
    rustix::system::reboot(rustix::system::RebootCommand::Restart)?;
    Ok(())
}
