//! The server process of one export, as the supervisor starts it.
//!
//! Stdin is a socket: the listener arrives on it (`SCM_RIGHTS`), with it the
//! namespace and two mounts of a handed-over export, then the controller's
//! lines. Stdout carries `READY IDENTITY`, `BEAT BUSY` or `BEAT IDLE` and
//! revocation answers back. The supervisor keeps its own copy of the listener, so a
//! connection that arrives while no process runs waits instead of being
//! refused.
#[cfg(feature = "fixture")]
mod fault;

use super::{
    Flags, Setup, confine::confine, group, owned::Settings, revocation::Directory, say, usage,
};
use crate::{
    export::Export,
    volume::{VolumeRoot, reopen},
};
use rustix::process::Pid;
use std::{
    ffi::OsString,
    io,
    net::TcpListener,
    os::fd::OwnedFd,
    path::Path,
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
/// Before the number of exports, for a folder that is a restored copy.
pub(crate) const RESTORED: &str = "--restored";
/// The first word of the command line of a revocation marker's writer.
pub(crate) const PERSIST_FLAG: &str = "--persist-child";
/// Heartbeats closer together than this are dropped.
const BEAT_EVERY: Duration = Duration::from_millis(500);

/// Serve one export. `args` is, for an export handed over as descriptors,
/// `--owned PID` of the supervisor; `--restored` until the client records of a
/// restored copy are reported gone; then the number of exports the supervisor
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
    // Set up before confinement, which leaves a process no way to make one.
    let told = termination()?;
    let (restored, args) = match args {
        [flag, rest @ ..] if flag == RESTORED => (true, rest),
        _ => (false, args),
    };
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
    let (listener, root) = opened(supervisor, group.root)?;
    // All of it on a thread of its own: the main thread never does the
    // export's disk work, so it never switches identity, and keeps the
    // parent-death signal.
    let serve = || -> io::Result<()> {
        let mut setup = Setup::new(&flags, exports)?;
        setup.wake_on(told);
        if restored {
            setup.restored();
        }
        setup.add(group, root, || Ok(TcpListener::from(listener)))?;
        // Said before anything is served, so a later process keeps what
        // this one's clients write.
        if restored {
            say(format_args!("DISCARDED"))?;
        }
        let identity = setup.identity();
        let export = setup.export();
        let ready = || match identity {
            Some(id) => say(format_args!("READY {}", hex(&id))),
            None => say(format_args!("READY -")),
        };
        let last = Mutex::new(None::<Instant>);
        let beat = || {
            #[cfg(feature = "fixture")]
            faults.at_beat();
            heartbeat(&last, stop, export.as_deref());
        };
        setup.run(stop, &ready, &beat)
    };
    std::thread::scope(|scope| {
        let serving = scope.spawn(serve);
        crate::report::joined("export", serving.join())?
    })
}

/// The listener and the volume, confined first when it was handed over.
#[cfg_attr(not(any(test, feature = "fixture")), allow(unused_variables))]
fn opened(supervisor: Option<(Pid, Settings)>, path: &Path) -> io::Result<(OwnedFd, VolumeRoot)> {
    let Some((supervisor, settings)) = supervisor else {
        #[cfg(not(any(test, feature = "fixture")))]
        return Err(super::handed_only());
        #[cfg(any(test, feature = "fixture"))]
        {
            let [listener] = receive()?;
            return Ok((listener, VolumeRoot::open(path)?));
        }
    };
    let [listener, namespace, tree, private] = receive()?;
    confine(namespace, supervisor, settings)?;
    let root = VolumeRoot::within(tree, private)?;
    // Where a Kerberos export keeps its keytab and replay cache.
    rustix::process::fchdir(&root.private)?;
    #[cfg(feature = "fixture")]
    probe()?;
    Ok((listener, root))
}

/// `BEAT`, at most every [`BEAT_EVERY`], with whether a client holds the
/// export. Said every time: one the supervisor was not yet ready for is
/// covered by the next.
fn heartbeat(last: &Mutex<Option<Instant>>, stop: &AtomicBool, export: Option<&Export>) {
    let Ok(mut last) = crate::sync::lock_io(last) else {
        return;
    };
    if last.is_some_and(|at| at.elapsed() < BEAT_EVERY) {
        return;
    }
    *last = Some(Instant::now());
    // Nobody to tell: the supervisor is gone.
    let busy = export.is_some_and(|export| export.core.busy());
    let word = if busy { "BUSY" } else { "IDLE" };
    if say(format_args!("BEAT {word}")).is_err() {
        stop.store(true, Ordering::Release);
    }
}

/// A pipe that SIGTERM and SIGINT write to, registered after the flag they
/// set: whoever wakes on it finds the flag set.
fn termination() -> io::Result<OwnedFd> {
    let (told, tell) = io::pipe()?;
    let (told, tell) = (OwnedFd::from(told), OwnedFd::from(tell));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::low_level::pipe::register(signal, tell.try_clone()?)?;
    }
    Ok(told)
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
