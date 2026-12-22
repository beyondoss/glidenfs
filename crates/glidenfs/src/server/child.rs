//! The server process of one export, as the supervisor starts it.
//!
//! Stdin is a socket: the listener arrives on it (`SCM_RIGHTS`), then the
//! controller's lines. Stdout carries `READY IDENTITY`, `BEAT` and revocation
//! answers back. The supervisor keeps its own copy of the listener, so a
//! connection that arrives while no process runs waits instead of being
//! refused.
#[cfg(feature = "fixture")]
mod fault;

use super::{Flags, Setup, group, say, usage};
use crate::volume::VolumeRoot;
use std::{
    ffi::OsString,
    io,
    mem::MaybeUninit,
    net::TcpListener,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// The first word of an export process's command line.
pub(crate) const FLAG: &str = "--export-child";
/// Heartbeats closer together than this are dropped.
const BEAT_EVERY: Duration = Duration::from_millis(500);

/// Serve one export. `args` is the number of exports the supervisor serves,
/// then the server's flags and this export's four words.
pub(crate) fn serve(args: &[OsString], stop: &AtomicBool) -> io::Result<()> {
    // A process must not outlive its supervisor: it would hold the export's
    // lock and listener against the next one. A supervisor that died before
    // this call is seen as a failed receive or heartbeat.
    rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
    // Exec'd through /proc/self/exe, this process and every thread it starts
    // unnamed would be called "exe" in ps and in the kernel's reports.
    rustix::thread::set_name(c"glidenfs")?;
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
    let listener = receive()?;
    let mut setup = Setup::new(&flags, exports)?;
    let root = VolumeRoot::open(group.root)?;
    setup.add(group, root, || Ok(listener))?;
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
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The listener the supervisor sends as the first byte's ancillary data.
fn receive() -> io::Result<TcpListener> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    recvmsg(
        io::stdin(),
        &mut [io::IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    control
        .drain()
        .find_map(|message| match message {
            RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
            _ => None,
        })
        .map(TcpListener::from)
        .ok_or_else(|| io::Error::other("the supervisor sent no listener"))
}
