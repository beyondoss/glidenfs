//! The server process of one export, as the supervisor starts it.
//!
//! Stdin is a socket: the listener arrives on it (`SCM_RIGHTS`), with it the
//! namespace and two mounts of a handed-over export, then the controller's
//! lines. Stdout carries `READY IDENTITY`, `BEAT` and revocation
//! answers back. The supervisor keeps its own copy of the listener, so a
//! connection that arrives while no process runs waits instead of being
//! refused.
#[cfg(feature = "fixture")]
mod fault;

use super::{
    Flags, Setup, confine::confine, group, owned::Settings, revocation::Directory, say, usage,
};
use crate::volume::{VolumeRoot, reopen};
use rustix::process::Pid;
use std::{
    ffi::OsString,
    io,
    net::TcpListener,
    os::fd::OwnedFd,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// The first word of an export process's command line.
pub(crate) const FLAG: &str = "--export-child";
/// Before the supervisor's process id, for a handed-over export.
pub(crate) const OWNED: &str = "--owned";
/// The first word of the command line of a revocation marker's writer.
pub(crate) const PERSIST_FLAG: &str = "--persist-child";
/// Heartbeats closer together than this are dropped.
const BEAT_EVERY: Duration = Duration::from_millis(500);

/// Serve one export. `args` is, for an export handed over as descriptors,
/// `--owned PID` of the supervisor; then the number of exports the supervisor
/// serves, the server's flags and this export's four words.
pub(crate) fn serve(args: &[OsString], stop: &AtomicBool) -> io::Result<()> {
    let (supervisor, args) = match args {
        [flag, pid, settings, rest @ ..] if flag == OWNED => {
            let settings = Settings::parse(settings.to_str().ok_or_else(usage)?)?;
            (Some((process_id(pid)?, settings)), rest)
        }
        _ => (None, args),
    };
    // A process must not outlive its supervisor: it would hold the export's
    // lock and listener against the next one. A supervisor that died before
    // this call is seen as a failed receive or heartbeat. A confined process
    // arms this after its credentials change, which would clear it.
    if supervisor.is_none() {
        rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
    }
    name()?;
    let [exports, rest @ ..] = args else {
        return Err(usage());
    };
    let exports = exports
        .to_str()
        .and_then(|n| n.parse().ok())
        .ok_or_else(usage)?;
    let (flags, words) = Flags::parse(rest)?;
    let group = group(&flags, words, exports)?;
    crate::report::scope(group.port);
    #[cfg(feature = "fixture")]
    let faults = fault::Faults::new(group.root);
    #[cfg(feature = "fixture")]
    faults.at_start()?;
    let (listener, root) = match supervisor {
        None => {
            let [listener] = receive()?;
            (listener, VolumeRoot::open(group.root)?)
        }
        Some((supervisor, settings)) => {
            let [listener, namespace, tree, private] = receive()?;
            confine(namespace, supervisor, settings)?;
            let root = VolumeRoot::within(tree, private)?;
            // Where a Kerberos export keeps its keytab and replay cache.
            rustix::process::fchdir(&root.private)?;
            #[cfg(feature = "fixture")]
            probe()?;
            (listener, root)
        }
    };
    // All of it on a thread of its own: the main thread never does the
    // export's disk work, so it never switches identity, and keeps the
    // parent-death signal.
    let serve = || -> io::Result<()> {
        let mut setup = Setup::new(&flags, exports)?;
        setup.add(group, root, || Ok(TcpListener::from(listener)))?;
        let identity = setup.identity();
        let ready = || match identity {
            Some(id) => say(format_args!("READY {}", hex(&id))),
            None => say(format_args!("READY -")),
        };
        let last = Mutex::new(None::<Instant>);
        let beat = || {
            #[cfg(feature = "fixture")]
            faults.at_beat();
            let Ok(mut last) = crate::sync::lock_io(&last) else {
                return;
            };
            if last.is_some_and(|at| at.elapsed() < BEAT_EVERY) {
                return;
            }
            *last = Some(Instant::now());
            // Nobody to tell: the supervisor is gone.
            if say(format_args!("BEAT")).is_err() {
                stop.store(true, Ordering::Release);
            }
        };
        setup.run(stop, &ready, &beat)
    };
    std::thread::scope(|scope| {
        let serving = scope.spawn(serve);
        crate::report::joined("export", serving.join())?
    })
}

/// Write one handed-over export's revocation marker, confined as its server
/// is, for a supervisor that has no process serving it. Success means the
/// marker is durable.
pub(crate) fn persist(args: &[OsString]) -> io::Result<()> {
    let [supervisor] = args else {
        return Err(usage());
    };
    name()?;
    let [namespace, private] = receive()?;
    confine(namespace, process_id(supervisor)?, Settings::default())?;
    let private = reopen(private)?;
    std::thread::scope(|scope| {
        let write = scope.spawn(|| Directory::of(&private)?.persist());
        crate::report::joined("marker writer", write.join())?
    })
}

/// Exec'd through /proc/self/exe, this process and every thread it starts
/// unnamed would be called "exe" in ps and in the kernel's reports.
fn name() -> io::Result<()> {
    Ok(rustix::thread::set_name(c"glidenfs")?)
}

fn process_id(word: &OsString) -> io::Result<Pid> {
    word.to_str()
        .and_then(|w| w.parse().ok())
        .and_then(Pid::from_raw)
        .ok_or_else(usage)
}

/// The test of confinement, run as this process's child so that it has
/// exactly what the server has.
#[cfg(feature = "fixture")]
fn probe() -> io::Result<()> {
    let Some(program) = std::env::var_os("GLIDENFS_CONFINE_PROBE") else {
        return Ok(());
    };
    let status = std::process::Command::new(program)
        .stdin(std::process::Stdio::null())
        .stdout(std::io::stderr())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("confinement probe: {status}")))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The descriptors the supervisor sends with the first byte on stdin.
fn receive<const N: usize>() -> io::Result<[OwnedFd; N]> {
    Ok(crate::handover::receive(io::stdin(), &mut [0])?.1)
}
