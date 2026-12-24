//! An unconfined server's own open helper: the real one, started through
//! `sudo`, since it needs a capability an ordinary process cannot give it.
//! There is no stand-in and no skip.
use super::*;
use std::{
    path::PathBuf,
    process::{Command, Stdio},
    sync::OnceLock,
};

/// Start a helper for the file system `root` is on.
pub(in crate::volume) fn start(root: &File) -> io::Result<Opener> {
    Opener::new(lanes(root, 1)?)
}

/// Start a helper with `count` lanes and keep their ends.
pub(super) fn lanes(root: &File, count: usize) -> io::Result<Vec<OwnedFd>> {
    let (control, theirs) = handover::pair()?;
    // `setsid`: a sudo with a terminal would relay stdin through a pipe.
    let status = Command::new("setsid")
        .args(["--wait", "sudo", "-n"])
        .arg(helper()?)
        .arg("--open-detach")
        .args([
            rustix::process::getuid().as_raw().to_string(),
            rustix::process::getgid().as_raw().to_string(),
        ])
        .arg("-")
        .stdin(Stdio::from(theirs))
        .stdout(Stdio::from(root.try_clone()?))
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("the open helper: {status}")));
    }
    handover::lanes(&control, count)
}

/// The helper's binary, built beside the running one if it is not there.
fn helper() -> io::Result<&'static PathBuf> {
    static HELPER: OnceLock<PathBuf> = OnceLock::new();
    static BUILDING: Mutex<()> = Mutex::new(());
    if let Some(path) = HELPER.get() {
        return Ok(path);
    }
    let _one = crate::sync::lock_io(&BUILDING)?;
    let exe = std::env::current_exe()?;
    let mut profile = exe.parent().ok_or(io::ErrorKind::NotFound)?;
    if profile.ends_with("deps") {
        profile = profile.parent().ok_or(io::ErrorKind::NotFound)?;
    }
    let path = profile.join("glidenfs-prepare");
    if !path.exists() {
        let mut build = Command::new(env!("CARGO"));
        build
            .args(["build", "-p", "glidenfs-prepare", "--target-dir"])
            .arg(profile.parent().ok_or(io::ErrorKind::NotFound)?)
            .current_dir(env!("CARGO_MANIFEST_DIR"));
        if profile.ends_with("release") {
            build.arg("--release");
        }
        let status = build.status()?;
        if !status.success() {
            return Err(io::Error::other(format!("building the helper: {status}")));
        }
    }
    Ok(HELPER.get_or_init(|| path))
}
