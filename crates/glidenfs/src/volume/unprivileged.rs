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
pub(crate) fn run(test: &str, body: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    run_in_groups(test, &[], body)
}

/// As [`run`], with the child a member of the supplementary `groups` (its
/// primary group stays `nobody`), so a test can make a directory whose group
/// is not the caller's effective group. A non-empty list needs `setpriv`,
/// because a supplementary group list cannot be set without `unsafe`.
pub(crate) fn run_in_groups(
    test: &str,
    groups: &[u32],
    body: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if std::env::var_os(CHILD).is_some() {
        if rustix::process::geteuid().is_root() {
            return Err(io::Error::other("the unprivileged child is root"));
        }
        return body();
    }
    let out = child(test, groups)?;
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

fn child(test: &str, groups: &[u32]) -> io::Result<Output> {
    let exe = std::env::current_exe()?;
    let args = ["--exact", test, "--nocapture", "--test-threads=1"];
    let root = rustix::process::geteuid().is_root();
    let mut command = if groups.is_empty() {
        let mut direct = Command::new(exe);
        direct.args(args).env(CHILD, "1");
        if root {
            direct.gid(NOBODY).uid(NOBODY);
        }
        direct
    } else {
        // `setpriv` sets the supplementary groups; `sudo` lets a user who is
        // not root run it, as that same user.
        let (uid, gid) = if root {
            (NOBODY, NOBODY)
        } else {
            (
                rustix::process::geteuid().as_raw(),
                rustix::process::getegid().as_raw(),
            )
        };
        let list = groups
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut setpriv = if root {
            Command::new("setpriv")
        } else {
            let mut sudo = Command::new("sudo");
            sudo.args(["-n", "setpriv"]);
            sudo
        };
        setpriv
            .args(["--reuid", &uid.to_string(), "--regid", &gid.to_string()])
            .args(["--groups", &list])
            .arg("env")
            .arg(format!("{CHILD}=1"))
            .arg(exe)
            .args(args);
        setpriv
    };
    command.output()
}
