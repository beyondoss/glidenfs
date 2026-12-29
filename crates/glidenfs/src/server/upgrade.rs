//! `glidenfs upgrade`: start this binary as the successor of the server that
//! runs, and wait until it serves. The confined server cannot run a program,
//! so something else has to: under systemd this is the unit's `ExecReload=`,
//! which leaves the successor in the unit's cgroup.
use std::{
    ffi::{OsStr, OsString},
    io::{self, BufRead, BufReader},
    path::Path,
    process::{Command, Stdio},
};

/// `args` are the running server's own, which the successor gets as they are.
/// An error says that the old server goes on.
pub(crate) fn upgrade(args: &[OsString]) -> io::Result<()> {
    let [control, socket, ..] = args else {
        return Err(super::usage());
    };
    if control != "--control" {
        return Err(super::usage());
    }
    let door = super::takeover::beside(Path::new(socket));
    let mut successor = Command::new(std::env::current_exe()?)
        .args([OsStr::new("--handoff-from"), door.as_os_str()])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let said = successor
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no pipe from the successor"))?;
    for line in BufReader::new(said).lines() {
        if line? == "READY" {
            return super::say(format_args!("upgraded to process {}", successor.id()));
        }
    }
    let status = successor.wait()?;
    Err(io::Error::other(format!(
        "not upgraded, the old server goes on: the successor ended with {status}"
    )))
}
