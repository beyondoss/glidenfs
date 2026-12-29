//! Listeners: one per export, each with its grant and its bounded connection
//! admission. What is admitted is served by the event loop ([`rpc::Loop`]).
mod access;
pub(crate) mod child;
pub(crate) mod commands;
mod confine;
pub(crate) mod owned;
mod setup;
pub(crate) use setup::{Flags, Group, Setup, group, groups};
#[cfg(test)]
mod tests;
use crate::{
    admission::{self, PreAuthSlot},
    export::Export,
    report::{Counter, joined, report},
    rpc::{self, stream::socket::Socket},
};
pub(crate) use access::MOST_PEERS;
use access::{Access, Admitted};
use glidenfs_kernels::{
    admission::{Flavor, Principal},
    claim::{PortPolicy, port_admission},
};
#[cfg(any(test, feature = "fixture"))]
use std::ffi::OsString;
use std::{
    io::{self, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    os::fd::OwnedFd,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

/// The command line or a control command does not match the grammar.
pub(crate) fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected [--recovery] --attested [--owners] groups of ADDRESS PORT VOLUME_ROOT GRANT",
    )
}

/// A release build serves only what `glidenfs-prepare` hands over.
#[cfg(not(any(test, feature = "fixture")))]
pub(crate) fn handed_only() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "this server serves only volumes glidenfs-prepare hands over: start it, or add to it, through glidenfs-prepare",
    )
}

/// Fixture builds only: run local listeners until cancellation, all in this
/// process and unconfined. Each admitted
/// RPC gets a reply attempt. A slow write or filesystem call can delay
/// termination. The server binary runs each export in a process of its own
/// ([`crate::supervise`]); this is the in-process form tests embed.
#[cfg(any(test, feature = "fixture"))]
pub fn serve_until(args: &[OsString], stop: &AtomicBool) -> io::Result<()> {
    let (flags, args) = Flags::parse(args)?;
    let groups = groups(&flags, args, &|_| false, 1)?;
    let mut setup = Setup::new(&flags, groups.len())?;
    for group in groups {
        let bind = group.address();
        let root = crate::volume::VolumeRoot::open(group.root)?;
        setup.add(group, root, None, || TcpListener::bind(bind))?;
    }
    let ready = || say(format_args!("READY"));
    setup.run(stop, &ready, &|| {})
}

/// One line to whoever started this process, in one write.
pub(crate) fn say(line: std::fmt::Arguments<'_>) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stdout.flush()
}

/// What every listener of one process shares.
#[derive(Clone, Copy)]
struct Serving<'a> {
    stop: &'a AtomicBool,
    pool: &'a Arc<crate::pool::Pool>,
    beat: &'a (dyn Fn() + Sync),
    /// Readable once `stop` is being set, so that no listener sleeps on it.
    woken: Option<&'a OwnedFd>,
}

/// Run every listener until `stop`, then drain each export. Each has a thread
/// of its own, but for the last, which this one serves. `started` runs once all of
/// them are listening.
fn run_listeners(
    mut listeners: Vec<(TcpListener, Arc<Export>, Access)>,
    serving: &Serving<'_>,
    started: &dyn Fn() -> io::Result<()>,
) -> io::Result<()> {
    let stop = serving.stop;
    let mine = listeners.pop();
    let event_loop = rpc::Loop::new()?;
    let _end = EndLoop(&event_loop);
    thread::scope(|scope| {
        // Also stop listeners started before a spawn or READY failure.
        let _stop = StopOnExit(stop);
        let event_loop = &event_loop;
        let run = move |index, (listener, export, access): (_, Arc<Export>, _)| {
            let _stop = StopOnExit(stop);
            let result = listen(event_loop, listener, &export, access, serving, index);
            stop.store(true, Ordering::Release);
            let drained = export.drain();
            result.and(drained)
        };
        // Starts State's clock, so grace runs from here.
        let tick = |export: &Arc<Export>| export.core.tick();
        let mut workers = Vec::new();
        let others = listeners.len();
        for (index, one) in listeners.into_iter().enumerate() {
            tick(&one.1);
            workers.push(thread::Builder::new().spawn_scoped(scope, move || run(index, one))?);
        }
        if let Some(one) = &mine {
            tick(&one.1);
        }
        started()?;
        if let Some(one) = mine {
            run(others, one)?;
        }
        for worker in workers {
            joined("listener", worker.join())??;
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

struct EndLoop<'a>(&'a rpc::Loop);
impl Drop for EndLoop<'_> {
    fn drop(&mut self) {
        self.0.shutdown();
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

/// Connections one listener refused, by why.
#[derive(Default)]
struct Refusals {
    /// The export's socket table was full.
    sockets: Counter,
    /// Their source port.
    unprivileged: Counter,
}

/// The admission state of one listener. The checks run in a fixed order. A
/// refusal closes the connection without a reply, except a source port's,
/// whose calls are answered with the reason.
struct Gate<'a> {
    access: &'a Access,
    /// The source ports the export's callers may use.
    ports: PortPolicy,
    sources: &'a admission::Sources,
    pool: &'a Arc<crate::pool::Pool>,
    index: usize,
    /// Peers being told their source port is not taken: a small pool of
    /// their own, so they use none of the export's connections.
    denials: &'a admission::PreAuth,
    refused: Refusals,
}

/// What becomes of an accepted connection.
enum Entry {
    Serve(Admission),
    /// Answer its calls with the refusal (a NULL probe without a credential
    /// is answered as usual), then close.
    Deny(PreAuthSlot),
    Close,
}

/// What an admitted connection holds until its handler ends.
struct Admission {
    principal: Option<Arc<Principal>>,
    source: admission::Slot<IpAddr>,
    permit: crate::pool::Permit,
}

impl Gate<'_> {
    fn admit(&self, stream: &TcpStream, peer: SocketAddr, connections: usize) -> Entry {
        let principal = match self.access.admit(stream, peer) {
            Admitted::Refused => return Entry::Close,
            Admitted::As(who) => Some(who),
        };
        // AUTH_SYS calls are taken only from a source port below
        // 1024, which only a privileged process on the peer can bind, unless
        // the export switches it off. Asked after the grant: a stranger is
        // told nothing. Every call is AUTH_SYS, so once per connection
        // is once per call.
        if !port_admission(self.ports, Flavor::Sys, peer.port()) {
            self.refused.unprivileged.bump(
                "unprivileged_source_ports_refused",
                &format_args!("port {}", peer.port()),
            );
            return self
                .denials
                .acquire(peer.ip())
                .map_or(Entry::Close, Entry::Deny);
        }
        self.take(peer, principal, connections)
            .map_or(Entry::Close, Entry::Serve)
    }

    /// The connection's places, if the listener has them.
    fn take(
        &self,
        peer: SocketAddr,
        principal: Option<Arc<Principal>>,
        connections: usize,
    ) -> Option<Admission> {
        if connections >= admission::PER_EXPORT {
            self.refused.sockets.bump(
                "export_sockets_refused",
                &format_args!("{} live", admission::PER_EXPORT),
            );
            return None;
        }
        // One address cannot take the whole listener (Linux nconnect
        // stays legal): a grant names up to 1,024 of them.
        let source = self.sources.acquire(&peer.ip())?;
        let permit = self.pool.acquire(self.index)?;
        Some(Admission {
            principal,
            source,
            permit,
        })
    }
}

/// Once a second, drop expired leases.
pub(crate) fn expire_leases(export: Option<&Export>) {
    if let Some(export) = export {
        export.core.tick_if_due();
        if let Some(owners) = &export.owners {
            owners.tick(export);
        }
    }
}

/// Wait up to a second for one connection, or until woken (`fds` after the
/// listener's). `None` means nothing to serve yet: a timeout, a signal, a transient error or resource pressure (retried
/// after [`RETRY`]).
fn next_connection(
    listener: &TcpListener,
    fds: &mut [rustix::event::PollFd<'_>],
) -> io::Result<Option<(TcpStream, SocketAddr)>> {
    use rustix::event::{Timespec, poll};
    let timeout = Timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    let ready = polled(poll(fds, Some(&timeout)))?;
    if !ready || fds.first().is_none_or(|fd| fd.revents().is_empty()) {
        return Ok(None);
    }
    settled(listener.accept())
}

/// What the accept loop does with poll(2)'s result: serve (`true`), look
/// again (a timeout, a signal, or resource pressure after [`RETRY`]), or end
/// the listener with the error.
fn polled(result: Result<usize, rustix::io::Errno>) -> io::Result<bool> {
    match result {
        Ok(0) | Err(rustix::io::Errno::INTR) => Ok(false),
        Err(e) if resource_pressure(&e.into()) => {
            thread::sleep(RETRY);
            Ok(false)
        }
        Err(e) => Err(e.into()),
        Ok(_) => Ok(true),
    }
}

/// What the accept loop does with accept(2)'s result: serve, look again (the
/// connection went away, a signal, or resource pressure after [`RETRY`]), or
/// end the listener with the error.
fn settled<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(pair) => Ok(Some(pair)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock
                    | io::ErrorKind::Interrupted
                    | io::ErrorKind::ConnectionAborted
            ) =>
        {
            Ok(None)
        }
        Err(e) if resource_pressure(&e) => {
            thread::sleep(RETRY);
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Run one listener, its connections on the loop, until `stop`; then wait for
/// every request to finish and its reply to leave.
fn listen(
    event_loop: &Arc<rpc::Loop>,
    listener: TcpListener,
    export: &Arc<Export>,
    access: Access,
    serving: &Serving<'_>,
    index: usize,
) -> io::Result<()> {
    // A volume whose request panicked ends this process, as a panic did.
    let fenced = Arc::new(AtomicBool::new(false));
    let served = event_loop.serve(Arc::clone(export), {
        let fenced = Arc::clone(&fenced);
        Box::new(move || fenced.store(true, Ordering::Release))
    });
    let result = accept(listener, export, &access, serving, &served, &fenced, index);
    served.close();
    while !served.closed_within(Duration::from_secs(1)) {}
    result
}

fn accept(
    listener: TcpListener,
    export: &Export,
    access: &Access,
    serving: &Serving<'_>,
    served: &rpc::Served,
    fenced: &AtomicBool,
    index: usize,
) -> io::Result<()> {
    use rustix::event::{PollFd, PollFlags};
    let Serving {
        stop,
        pool,
        beat,
        woken,
    } = *serving;
    listener.set_nonblocking(true)?;
    let sources = admission::sources();
    let denials = admission::PreAuth::named("port_denial_pool_full", "port_denial_source_full");
    let gate = Gate {
        access,
        ports: export.volume.ports(),
        sources: &sources,
        pool,
        index,
        denials: &denials,
        refused: Refusals::default(),
    };
    let mut fds: Vec<_> = std::iter::once(PollFd::new(&listener, PollFlags::IN))
        .chain(woken.map(|fd| PollFd::new(fd, PollFlags::IN)))
        .collect();
    while !stop.load(Ordering::Acquire) && !fenced.load(Ordering::Acquire) {
        expire_leases(Some(export));
        // After the sweep, which takes the export's state locks: a
        // deadlocked export stops beating.
        beat();
        let Some((stream, peer)) = next_connection(&listener, &mut fds)? else {
            continue;
        };
        if stop.load(Ordering::Acquire) {
            break;
        }
        let added = match gate.admit(&stream, peer, served.connections()) {
            Entry::Serve(admitted) => {
                let socket = Arc::new(Socket::new(stream, false));
                let Admission {
                    principal,
                    permit,
                    source,
                } = admitted;
                rpc::configure(&socket)
                    .and_then(|()| served.add(socket, principal, Box::new((source, permit))))
            }
            Entry::Deny(slot) => {
                let socket = Arc::new(Socket::new(stream, true));
                socket
                    .configure(rpc::stream::socket::PRE_AUTH)
                    .and_then(|()| served.deny(socket, Box::new(slot)))
            }
            Entry::Close => continue,
        };
        // A connection that could not be served has given back its places.
        if let Err(e) = added {
            report(format_args!("connection: {e}"));
        }
    }
    Ok(())
}

#[cfg(feature = "fixture")]
#[test]
fn paired_peers_are_explicit_and_recovery_guest_only() {
    use access::Peers;
    use std::net::Ipv4Addr;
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

/// A production build (no `fixture` feature) cannot construct the trusted
/// loopback fixture or ephemeral storage (D6).
#[cfg(all(test, not(feature = "fixture")))]
mod production {
    use super::*;
    use access::{attested, tenant_path};
    use std::net::Ipv4Addr;

    fn root(name: &str) -> io::Result<std::path::PathBuf> {
        let root = std::env::temp_dir().join(format!("glidenfs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("v000"))?;
        Ok(root)
    }

    fn refused(args: &[&std::ffi::OsStr]) -> io::Result<()> {
        // A preset stop flag ends any listener that did start, so a build
        // that wrongly accepts the arguments returns Ok instead of hanging.
        let args: Vec<OsString> = args.iter().map(|a| (*a).to_owned()).collect();
        match serve_until(&args, &AtomicBool::new(true)) {
            Ok(()) => Err(io::Error::other("the production build served a fixture")),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
            Err(e) => Err(e),
        }
    }

    // Kept: startup-argument decoding and the non-fixture build refusal; the integration tests build with the fixture feature, so no wire test reaches this.
    #[test]
    fn trusted_loopback_fixture_is_not_constructible() -> io::Result<()> {
        let dir = root("prod-fixture")?;
        let loopback = std::ffi::OsStr::new("127.0.0.1");
        refused(&[loopback, "20490".as_ref(), dir.as_os_str(), loopback])?;
        refused(&[
            "--recovery".as_ref(),
            loopback,
            "20490".as_ref(),
            dir.as_os_str(),
            loopback,
        ])
    }

    /// Every local process reaches loopback, so it is no tenant's own path.
    // Kept: startup-argument decoding and the non-fixture build refusal; the integration tests build with the fixture feature, so no wire test reaches this.
    #[test]
    fn an_attested_listener_on_loopback_is_refused() -> io::Result<()> {
        let dir = root("prod-attested")?;
        let loopback = std::ffi::OsStr::new("127.0.0.1");
        refused(&[
            "--recovery".as_ref(),
            "--attested".as_ref(),
            loopback,
            "20491".as_ref(),
            dir.as_os_str(),
            loopback,
        ])
    }

    // Kept: startup-argument decoding and the non-fixture build refusal; the integration tests build with the fixture feature, so no wire test reaches this.
    #[test]
    fn attested_grants_are_one_to_1024_peers_on_a_path() {
        let path = Ipv4Addr::new(10, 1, 0, 1);
        assert!(attested(path, "10.1.0.2").is_ok());
        assert!(attested(path, "").is_err());
        assert!(attested(path, "10.1.0.2,nope").is_err());
        let list = |n: u32| {
            (0..n)
                .map(|i| format!("10.1.{}.{}", i / 256, i % 256))
                .collect::<Vec<_>>()
                .join(",")
        };
        assert!(attested(path, &list(1024)).is_ok());
        assert!(attested(path, &list(1025)).is_err());
        assert!(tenant_path("0.0.0.0").is_err());
        assert!(tenant_path("255.255.255.255").is_err());
        assert!(tenant_path("::1").is_err());
    }

    // Kept: startup-argument decoding and the non-fixture build refusal; the integration tests build with the fixture feature, so no wire test reaches this.
    #[test]
    fn ephemeral_storage_is_not_constructible() -> io::Result<()> {
        let dir = root("prod-ephemeral")?;
        let root = crate::volume::VolumeRoot::open(&dir)?;
        let attached = crate::volume::Volume::attach(
            crate::volume::LockedRoot::lock(root.tree)?,
            &root.private,
            1,
            false,
            crate::volume::Shares::solo(),
        );
        assert!(attached.is_err());
        Ok(())
    }
}

#[cfg(test)]
mod admit_tests {
    use super::*;

    /// The bound on a listener's connections, apart from the permit pool: at
    /// 1,088 the next is refused even where the pool has a free permit. Kept
    /// as a unit test: the state cannot be held open by a wire client.
    #[test]
    fn a_listener_refuses_the_connection_past_its_bound() -> io::Result<()> {
        let pool = crate::pool::Pool::new(admission::CONNECTIONS, 1)?;
        let sources = admission::sources();
        let denials = admission::PreAuth::default();
        let gate = Gate {
            access: &Access::Attested(glidenfs_kernels::admission::Grant::Attested {
                path: 0,
                peers: Vec::new(),
            }),
            ports: PortPolicy::Any,
            sources: &sources,
            pool: &pool,
            index: 0,
            denials: &denials,
            refused: Refusals::default(),
        };
        let peer: SocketAddr = ([10, 9, 9, 9], 4000).into();
        assert!(gate.take(peer, None, admission::PER_EXPORT).is_none());
        assert!(gate.take(peer, None, admission::PER_EXPORT - 1).is_some());
        Ok(())
    }
}
