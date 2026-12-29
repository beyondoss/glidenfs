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

/// The mount a toy server's parent hands it as stdin and stdout. Stdout
/// becomes stderr, so that nothing printed lands in the slots.
#[allow(dead_code, reason = "for the tests with a toy server")]
pub fn inherited() -> io::Result<glidenfs_client::fuse::Device> {
    let fuse = rustix::io::dup(rustix::stdio::stdin())?;
    let memory = rustix::io::dup(rustix::stdio::stdout())?;
    rustix::stdio::dup2_stdout(rustix::stdio::stderr())?;
    Ok(glidenfs_client::fuse::Device::kept(
        fuse, memory, None, None,
    ))
}

/// Give `server`, a command yet to be run, what [`inherited`] takes.
#[allow(dead_code, reason = "for the tests with a toy server")]
pub fn hand_over(device: &glidenfs_client::fuse::Device, server: &mut Command) -> io::Result<()> {
    let (fuse, memory) = device.descriptors();
    server.stdin(std::process::Stdio::from(fuse.try_clone_to_owned()?));
    server.stdout(std::process::Stdio::from(memory.try_clone_to_owned()?));
    Ok(())
}
