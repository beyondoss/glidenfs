//! Trusted loopback test fixture with bounded connection admission.
mod admission;
#[cfg(feature = "krb5i")]
pub(crate) mod control;
use crate::{rpc, session::Sessions};
use std::{
    ffi::OsString,
    io::{self, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    path::Path,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

pub(crate) struct Export {
    pub sessions: Sessions,
    pub volume: crate::volume::Volume,
}

// A failed diagnostic must not unwind a worker or poison filesystem locks.
pub(crate) fn report(message: std::fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr().lock(), "{message}");
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected groups of 127.0.0.1 PORT VOLUME_ROOT 127.0.0.1",
    )
}

#[derive(Clone, Copy)]
enum Peers {
    Single(Ipv4Addr),
    RestartGuests,
}

impl Peers {
    fn fixture(guest: bool, recovery: bool, peer: &str) -> io::Result<Self> {
        match (guest, recovery, peer) {
            (true, true, "10.0.2.2,10.0.2.3") => Ok(Self::RestartGuests),
            (true, _, "10.0.2.2") => Ok(Self::Single(Ipv4Addr::new(10, 0, 2, 2))),
            (false, _, "127.0.0.1") => Ok(Self::Single(Ipv4Addr::LOCALHOST)),
            _ => Err(invalid()),
        }
    }

    fn contains(self, addr: Ipv4Addr) -> bool {
        match self {
            Self::Single(allowed) => allowed == addr,
            Self::RestartGuests => matches!(addr.octets(), [10, 0, 2, 2 | 3]),
        }
    }
}

/// Run one or more local fixture listeners. Only for trusted test environments.
/// Each group of four arguments supplies loopback, port, export root and peer.
pub fn serve(args: &[OsString]) -> io::Result<()> {
    serve_until(args, &AtomicBool::new(false))
}

/// Run local listeners until cancellation. Each admitted RPC gets a reply
/// attempt. A slow write or filesystem call can delay termination.
pub fn serve_until(args: &[OsString], stop: &AtomicBool) -> io::Result<()> {
    let (recovery, args) = match args {
        [flag, rest @ ..] if flag == "--recovery" => (true, rest),
        _ => (false, args),
    };
    #[cfg(feature = "krb5i")]
    let (service, args) = match args {
        [flag, service, rest @ ..] if flag == "--krb5i" => {
            (Some(service.to_str().ok_or_else(invalid)?), rest)
        }
        _ => (None, args),
    };
    #[cfg(not(feature = "krb5i"))]
    let service: Option<&str> = None;
    #[cfg(feature = "krb5i")]
    let (controlled, args) = match args {
        [control, rest @ ..] if service.is_some() && control == "--control-stdin" => (true, rest),
        _ => (false, args),
    };
    if !args.len().is_multiple_of(4) {
        return Err(invalid());
    }
    let pool = admission::Pool::new(args.len() / 4)?;
    let mut replay = crate::session::Partition::new(args.len() / 4)?;
    let mut listeners = Vec::new();
    #[cfg(feature = "krb5i")]
    let mut grants = Vec::new();
    // Only the disposable, restricted QEMU fixture binds the guest interface.
    let guest =
        service.is_none() && args.len() == 4 && Path::new("/run/glidenfs-fixture").is_file();
    let local = if guest {
        Ipv4Addr::new(10, 0, 2, 15)
    } else {
        Ipv4Addr::LOCALHOST
    };
    let mut roots = Vec::new();
    let mut identities = std::collections::HashSet::new();
    for group in args.chunks(4) {
        let [addr, port, root, peer] = group else {
            return Err(invalid());
        };
        let allowed = match service {
            None => Peers::fixture(guest, recovery, peer.to_str().ok_or_else(invalid)?)?,
            Some(_) => Peers::Single(Ipv4Addr::LOCALHOST),
        };
        if addr.to_str().and_then(|s| s.parse().ok()) != Some(local)
            || !Path::new(root).join("v000").is_dir()
        {
            return Err(invalid());
        }
        let port: u16 = port
            .to_str()
            .and_then(|p| p.parse().ok())
            .filter(|&p| p >= 1024)
            .ok_or_else(invalid)?;
        let path = Path::new(root).join("v000").canonicalize()?;
        if roots
            .iter()
            .any(|other: &std::path::PathBuf| path.starts_with(other) || other.starts_with(&path))
        {
            return Err(invalid());
        }
        roots.push(path);
        let mut sessions = replay.sessions()?;
        let path = Path::new(root).join("v000");
        let volume = if recovery {
            let (volume, owner) = crate::volume::Volume::recover(
                &path,
                args.len() / 4,
                service,
                peer.to_str().ok_or_else(invalid)?,
            )?;
            if !identities.insert(owner) {
                return Err(io::Error::other("duplicate export identity"));
            }
            sessions.set_owner(owner);
            volume
        } else {
            crate::volume::Volume::new(&path)?
        };
        #[cfg(feature = "krb5i")]
        let sessions = match service {
            None => sessions,
            Some(name) => {
                let mut sessions = sessions;
                sessions.integrity = Some(rpc::krb5i::Acceptor::new(
                    name,
                    peer.to_str().ok_or_else(invalid)?,
                )?);
                sessions
            }
        };
        let export = Export { sessions, volume };
        let export = Arc::new(export);
        #[cfg(feature = "krb5i")]
        if controlled {
            grants.push((port, Arc::clone(&export)))
        }
        listeners.push((TcpListener::bind((local, port))?, export, allowed));
    }
    thread::scope(|scope| {
        // Also stop listeners started before a spawn or READY failure.
        let _stop = StopOnExit(stop);
        let mut workers = Vec::new();
        let pool = &pool;
        for (index, (listener, export, allowed)) in listeners.into_iter().enumerate() {
            export.volume.start_grace();
            workers.push(thread::Builder::new().spawn_scoped(scope, move || {
                let _stop = StopOnExit(stop);
                let result = accept(listener, &export, allowed, stop, pool, index);
                stop.store(true, Ordering::Release);
                let drained = export.volume.drain();
                result.and(drained)
            })?);
        }
        {
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "READY")?;
            stdout.flush()?;
        }
        #[cfg(feature = "krb5i")]
        if controlled {
            control::run(&grants, stop)?;
        }
        for worker in workers {
            worker
                .join()
                .map_err(|_| io::Error::other("listener stopped"))??;
        }
        Ok(())
    })
}

struct StopOnExit<'a>(&'a AtomicBool);
impl Drop for StopOnExit<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

// Retain neither a second descriptor nor a live socket after disconnect.
// Dropping the registry wakes all readers before the thread scope joins.
struct Readers<'a> {
    sockets: Vec<Weak<TcpStream>>,
    stop: &'a AtomicBool,
}
impl Drop for Readers<'_> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for socket in self.sockets.iter().filter_map(Weak::upgrade) {
            let _ = socket.shutdown(Shutdown::Read);
        }
    }
}

fn resource_pressure(error: &io::Error) -> bool {
    use rustix::io::Errno;
    matches!(
        Errno::from_io_error(error),
        Some(Errno::MFILE | Errno::NFILE | Errno::NOBUFS | Errno::NOMEM | Errno::AGAIN)
    )
}

const RETRY: Duration = Duration::from_millis(100);

fn accept(
    listener: TcpListener,
    export: &Export,
    allowed: Peers,
    stop: &AtomicBool,
    pool: &admission::Pool,
    index: usize,
) -> io::Result<()> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use std::time::Instant;
    listener.set_nonblocking(true)?;
    thread::scope(|scope| {
        let mut readers = Readers {
            sockets: Vec::new(),
            stop,
        };
        let mut fds = [PollFd::new(&listener, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        let mut last = Instant::now();
        while !stop.load(Ordering::Acquire) {
            if last.elapsed() >= Duration::from_secs(1) {
                last = Instant::now();
                if let Err(e) = export.sessions.expire(&export.volume, last) {
                    report(format_args!("lease cleanup failed with status {}", e.0));
                }
            }
            match poll(&mut fds, Some(&timeout)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Err(e) if resource_pressure(&e.into()) => {
                    thread::sleep(RETRY);
                    continue;
                }
                Err(e) => return Err(e.into()),
                Ok(_) => {}
            }
            let (stream, peer) = match listener.accept() {
                Ok(pair) => pair,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue;
                }
                Err(e) if resource_pressure(&e) => {
                    thread::sleep(RETRY);
                    continue;
                }
                Err(e) => return Err(e),
            };
            if stop.load(Ordering::Acquire) {
                break;
            }
            if !matches!(peer.ip(), std::net::IpAddr::V4(addr) if allowed.contains(addr)) {
                continue;
            }
            if readers.sockets.len() == admission::PER_EXPORT {
                readers.sockets.retain(|s| s.strong_count() != 0);
                if readers.sockets.len() == admission::PER_EXPORT {
                    continue;
                }
            }
            let Some(permit) = pool.acquire(index) else {
                continue;
            };
            let stream = Arc::new(stream);
            readers.sockets.push(Arc::downgrade(&stream));
            let result = thread::Builder::new().spawn_scoped(scope, move || {
                let _permit = permit;
                let _panic = StopOnPanic(stop);
                if let Err(e) = handle(&stream, export, stop)
                    && e.kind() != io::ErrorKind::UnexpectedEof
                {
                    report(format_args!("connection: {e}"));
                }
            });
            if let Err(e) = result {
                // The failed spawn has already dropped its socket and permit.
                if !resource_pressure(&e) {
                    return Err(e);
                }
                thread::sleep(RETRY);
            }
        }
        drop(listener);
        Ok(())
    })
}

struct StopOnPanic<'a>(&'a AtomicBool);
impl Drop for StopOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.store(true, Ordering::Release);
        }
    }
}

fn handle(stream: &TcpStream, export: &Export, stop: &AtomicBool) -> io::Result<()> {
    let timeout = Some(rpc::IDLE);
    stream.set_nodelay(true)?;
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    rpc::tcp_connection(stream, export, stop)
}

#[test]
fn paired_peers_are_explicit_and_recovery_guest_only() {
    let pair = "10.0.2.2,10.0.2.3";
    for (guest, recovery) in [(false, false), (false, true), (true, false)] {
        assert!(Peers::fixture(guest, recovery, pair).is_err());
    }
    assert!(Peers::fixture(true, true, "10.0.2.2,10.0.2.4").is_err());
    let a = Ipv4Addr::new(10, 0, 2, 2);
    let b = Ipv4Addr::new(10, 0, 2, 3);
    let other = Ipv4Addr::new(10, 0, 2, 4);
    assert!(
        Peers::fixture(true, true, pair)
            .is_ok_and(|p| p.contains(a) && p.contains(b) && !p.contains(other))
    );
    assert!(Peers::fixture(true, true, "10.0.2.2").is_ok_and(|p| p.contains(a) && !p.contains(b)));
}
