//! The server process of one export, as the supervisor starts it.
//!
//! Stdin is a socket: the listener arrives on it (`SCM_RIGHTS`), with it the
//! namespace and two mounts of a handed-over export, then the controller's
//! lines. Stdout carries `READY IDENTITY`, `BEAT BUSY` or `BEAT IDLE` and
//! revocation answers back, and `SAVED TOKEN` as a clean stop ends. The supervisor keeps its own copy of the listener, so a
//! connection that arrives while no process runs waits instead of being
//! refused.
#[cfg(feature = "fixture")]
mod fault;

use super::{
    Flags, Setup, confine::confine, group, owned::Settings, revocation::Directory, room, say, usage,
};
use crate::volume::Token;
use crate::{
    export::Export,
    volume::{Opener, VolumeRoot, reopen},
};
use rustix::process::Pid;
use std::{
    ffi::{OsStr, OsString},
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
/// Before the server's flags, for a folder that is a restored copy.
pub(crate) const RESTORED: &str = "--restored";
/// Its argument is the hash of the state the last clean stop saved.
pub(crate) const RESUME: &str = "--resume";
/// The first word of the command line of a revocation marker's writer.
pub(crate) const PERSIST_FLAG: &str = "--persist-child";
/// What stands for no cgroup on a process's command line.
pub(crate) const NO_CELL: &str = "-";
/// The exports this process serves.
const EXPORTS: usize = 1;
/// Heartbeats closer together than this are dropped.
const BEAT_EVERY: Duration = Duration::from_millis(500);

/// Serve one export. `args` is, for an export handed over as descriptors,
/// `--owned PID SETTINGS CELL`: the supervisor, the identity settings and the
/// export's cgroup; `--restored` until the client records of a
/// restored copy are reported gone; then the server's flags and this export's
/// four words.
pub(crate) fn serve(args: &[OsString], stop: &AtomicBool) -> io::Result<()> {
    // PROTOTYPE: a handed-over export's process starts twice, outside its
    // room and inside it (`room`).
    let (owner, args) = match args {
        [flag, pid, settings, cell, inside, rest @ ..]
            if flag == OWNED && inside == room::INSIDE =>
        {
            let settings = Settings::parse(settings.to_str().ok_or_else(usage)?)?;
            let owner = Owner {
                supervisor: process_id(pid)?,
                settings,
                cell: cell.clone(),
            };
            (Some(owner), rest)
        }
        [flag, pid, _, _, rest @ ..] if flag == OWNED => {
            let owned = args.get(..4).ok_or_else(usage)?;
            return room::stand_outside(owned, rest, process_id(pid)?, stop);
        }
        [flag, pid, settings, cell, rest @ ..] if flag == OWNED => {
            let settings = Settings::parse(settings.to_str().ok_or_else(usage)?)?;
            let owner = Owner {
                supervisor: process_id(pid)?,
                settings,
                cell: cell.clone(),
            };
            (Some(owner), rest)
        }
        _ => (None, args),
    };
    // A process must not outlive its supervisor: it would hold the export's
    // lock and listener against the next one. A supervisor that died before
    // this call is seen as a failed receive or heartbeat. A confined process
    // arms this after its credentials change, which would clear it.
    if owner.is_none() {
        rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
    }
    name()?;
    // Set up before confinement, which leaves a process no way to make one.
    let told = termination()?;
    let (restored, saved, args) = folder_words(args)?;
    let (flags, words) = Flags::parse(args)?;
    // A process of its own: every bound is one export's, however many the
    // server has.
    let group = group(&flags, words, EXPORTS)?;
    crate::report::scope(group.port);
    #[cfg(feature = "fixture")]
    let faults = fault::Faults::new(group.root);
    #[cfg(feature = "fixture")]
    faults.at_start()?;
    let (listener, root) = opened(owner, group.root)?;
    // All of it on a thread of its own: the main thread never does the
    // export's disk work, so it never switches identity, and keeps the
    // parent-death signal.
    let serve = || -> io::Result<()> {
        let mut setup = Setup::new(&flags, EXPORTS)?;
        setup.wake_on(told);
        if restored {
            setup.restored();
        }
        setup.add(group, root, saved.as_ref(), || {
            Ok(TcpListener::from(listener))
        })?;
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
        setup.run(stop, &ready, &beat)?;
        save(export.as_deref())
    };
    std::thread::scope(|scope| {
        let serving = scope.spawn(serve);
        crate::report::joined("export", serving.join())?
    })
}

/// `[--restored] [--resume TOKEN]`: what is said of the folder, and the rest.
fn folder_words(args: &[OsString]) -> io::Result<(bool, Option<Token>, &[OsString])> {
    let (restored, args) = match args {
        [flag, rest @ ..] if flag == RESTORED => (true, rest),
        _ => (false, args),
    };
    match args {
        [flag, token, rest @ ..] if flag == RESUME => {
            let token = Token::from_hex(token.as_encoded_bytes()).map_err(io::Error::other)?;
            Ok((restored, Some(token), rest))
        }
        _ => Ok((restored, None, args)),
    }
}

/// Drained, and nothing runs: what is left is what the next instance may take
/// up. Failing to save costs that instance a grace period.
fn save(export: Option<&Export>) -> io::Result<()> {
    match export.map(Export::save) {
        Some(Ok(Some(token))) => say(format_args!("SAVED {token}")),
        Some(Err(e)) => {
            crate::report::report(format_args!("state not saved: {e}"));
            Ok(())
        }
        Some(Ok(None)) | None => Ok(()),
    }
}

/// What a handed-over export's process is confined by.
struct Owner {
    supervisor: Pid,
    settings: Settings,
    /// Its cgroup.
    cell: OsString,
}

/// The listener and the volume, confined first when it was handed over.
#[cfg_attr(not(any(test, feature = "fixture")), allow(unused_variables))]
fn opened(owner: Option<Owner>, path: &Path) -> io::Result<(OwnedFd, VolumeRoot)> {
    let Some(owner) = owner else {
        #[cfg(not(any(test, feature = "fixture")))]
        return Err(super::handed_only());
        #[cfg(any(test, feature = "fixture"))]
        {
            let [listener] = receive()?;
            return Ok((listener, VolumeRoot::open(path)?));
        }
    };
    let (_, fds) = crate::handover::message(io::stdin(), &mut [0])?;
    let mut fds = fds.into_iter();
    let (Some(listener), Some(namespace), Some(tree), Some(private)) =
        (fds.next(), fds.next(), fds.next(), fds.next())
    else {
        return Err(crate::invalid("an export's descriptors"));
    };
    let opener = Opener::new(fds.collect())?;
    member(&owner.cell)?;
    drop(namespace);
    #[cfg(feature = "fixture")]
    let program = probe_program()?;
    confine(
        None::<OwnedFd>,
        owner.supervisor,
        owner.settings,
        Some(&tree),
    )?;
    let mut root = VolumeRoot::within(tree, private)?;
    // Before READY: a helper that does not open what this serves is no export.
    opener.check(&root)?;
    root.opener = Some(opener);
    // Where a Kerberos export keeps its keytab and replay cache.
    rustix::process::fchdir(&root.private)?;
    // A break-in holds what the server holds: the test's program gets these.
    #[cfg(feature = "fixture")]
    if program.is_some() {
        use std::os::fd::AsFd;
        for fd in [listener.as_fd(), root.private.as_fd()] {
            rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::empty())?;
        }
    }
    #[cfg(feature = "fixture")]
    probe(program)?;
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
    let [supervisor, cell] = args else {
        return Err(usage());
    };
    name()?;
    let [namespace, private] = receive()?;
    member(cell)?;
    confine(
        Some(namespace),
        process_id(supervisor)?,
        Settings::default(),
        None,
    )?;
    let private = reopen(private)?;
    std::thread::scope(|scope| {
        let write = scope.spawn(|| Directory::of(&private)?.persist());
        crate::report::joined("marker writer", write.join())?
    })
}

/// Refuse unless this process is in `cell`. What it and anything it starts
/// does there keeps the export's host ids claimed, so it asks before it takes
/// them. [`NO_CELL`] is an export of a test build that nothing limits.
fn member(cell: &OsStr) -> io::Result<()> {
    #[cfg(any(test, feature = "fixture"))]
    if cell == NO_CELL {
        return Ok(());
    }
    let own = std::process::id().to_string();
    #[allow(clippy::disallowed_methods, reason = "cgroupfs, not an export")]
    let procs = std::fs::read_to_string(Path::new(cell).join("cgroup.procs"))?;
    if procs.lines().any(|p| p == own) {
        Ok(())
    } else {
        Err(crate::invalid("not in the export's cgroup"))
    }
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

/// PROTOTYPE: the isolation test's program, `GLIDENFS_CONFINE_PROBE`, opened
/// while the host's files can still be named.
#[cfg(feature = "fixture")]
fn probe_program() -> io::Result<Option<std::fs::File>> {
    #[allow(clippy::disallowed_methods, reason = "a test program, not the export")]
    let program = std::env::var_os("GLIDENFS_CONFINE_PROBE").map(std::fs::File::open);
    program.transpose()
}

/// Start it as this process's child, so that it has exactly what the server
/// has, and leave it running: it takes its orders from the volume.
#[cfg(feature = "fixture")]
fn probe(program: Option<std::fs::File>) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let Some(program) = program else {
        return Ok(());
    };
    std::process::Command::new(format!("/proc/self/fd/{}", program.as_raw_fd()))
        .stdin(std::process::Stdio::piped())
        .stdout(io::stderr())
        .spawn()
        .map(drop)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The descriptors the supervisor sends with the first byte on stdin.
fn receive<const N: usize>() -> io::Result<[OwnedFd; N]> {
    Ok(crate::handover::receive(io::stdin(), &mut [0])?.1)
}
