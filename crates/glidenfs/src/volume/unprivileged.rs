//! Fixture: run a test body as a non-root uid, so the server's own file
//! permission checks (DAC) apply. Root bypasses them, and the in-process
//! server uses the descriptors of its own uid.
//!
//! A uid is per process, so the body runs in a child process: the test
//! re-executes this test binary for one exact test, as the unprivileged
//! user (`Command::uid`, which needs root to switch and is a no-op when the
//! process already is not root). The child's output goes to pipes, never to
//! the parent's stdout: see the `RLIMIT_FSIZE` test in `gaps.rs`, whose child
//! can fail on a print for a reason unrelated to the code under test.
use std::{
    io,
    os::unix::process::CommandExt,
    process::{Command, Output},
};

/// Marks the child process.
const CHILD: &str = "GLIDENFS_UNPRIVILEGED_CHILD";
/// `nobody`: a uid that owns nothing in the test trees.
const NOBODY: u32 = 65534;

/// Run `body` as a non-root user. `test` is the exact name of the calling
/// test (`module::path::name`); the parent starts the child and passes only if
/// the child's run of the same test passes. The child checks that it is not root.
pub(super) fn run(test: &str, body: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    if std::env::var_os(CHILD).is_some() {
        if rustix::process::geteuid().is_root() {
            return Err(io::Error::other("the unprivileged child is root"));
        }
        return body();
    }
    let out = child(test)?;
    // A name that matches no test also exits 0, so require that it ran one.
    if out.status.success() && String::from_utf8_lossy(&out.stdout).contains("running 1 test") {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "unprivileged child of {test} failed ({}):\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )))
}

fn child(test: &str) -> io::Result<Output> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1");
    if rustix::process::geteuid().is_root() {
        command.gid(NOBODY).uid(NOBODY);
    }
    command.output()
}

/// The fixture must not be a no-op: the child really runs as a non-root user.
#[test]
fn the_child_runs_without_root() -> io::Result<()> {
    run("volume::unprivileged::the_child_runs_without_root", || {
        assert!(!rustix::process::geteuid().is_root());
        let dir = std::env::temp_dir().join(format!("glidenfs-unpriv-{}", std::process::id()));
        std::fs::create_dir(&dir)?;
        let file = dir.join("f");
        std::fs::write(&file, b"x")?;
        let mut perms = std::fs::metadata(&file)?.permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o444);
        std::fs::set_permissions(&file, perms)?;
        // DAC applies: an owner cannot write a file without the write bit.
        let denied = std::fs::OpenOptions::new().write(true).open(&file);
        std::fs::remove_dir_all(&dir)?;
        assert_eq!(
            denied.err().map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
        Ok(())
    })
}
