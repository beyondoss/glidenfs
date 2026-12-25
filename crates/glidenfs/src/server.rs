//! Listeners: one per export, each with its grant, its bounded connection
//! admission, its workers and buffers, and a reader thread per connection.
mod access;
pub(crate) mod child;
pub(crate) mod commands;
mod confine;
#[cfg(feature = "krb5i")]
pub(crate) mod control;
pub(crate) mod owned;
mod setup;
pub(crate) use setup::{Flags, Group, Setup, group, groups};
#[cfg(test)]
mod tests;
use crate::identity;
pub(crate) use crate::volume::revocation;
use crate::{
    admission::{self, PreAuthSlot},
    export::Export,
    report::{Counter, joined, report},
    rpc::{self, stream::socket::Socket, workers::StopOnPanic},
};
pub(crate) use access::MOST_PEERS;
use access::{Access, Admitted};
use glidenfs_kernels::{admission::Principal, claim::port_admission};
#[cfg(any(test, feature = "fixture"))]
use std::ffi::OsString;
use std::{
    io::{self, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    os::fd::OwnedFd,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

/// The command line or a control command does not match the grammar.
pub(crate) fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected [--recovery] (--krb5i SERVICE | --attested [--owners]) groups of ADDRESS PORT VOLUME_ROOT GRANT",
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
    /// Worker threads per export.
    threads: usize,
    beat: &'a (dyn Fn() + Sync),
    /// Readable once `stop` is being set, so that no listener sleeps on it.
    woken: Option<&'a OwnedFd>,
}

/// What the thread that runs the listeners does once all of them are up.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Caller {
    /// Serves the last listener itself: nothing else is asked of it, and a
    /// process of one export then has no thread that only waits for another.
    Serves,
    /// Is kept by `started`, which reads the controller until `stop`.
    #[cfg_attr(not(feature = "krb5i"), allow(dead_code))]
    Kept,
}

/// Run every listener until `stop`, then drain each export. Each has a thread
/// of its own, but for the one `caller` serves. `started` runs once all of
/// them are listening.
fn run_listeners(
    mut listeners: Vec<(TcpListener, Option<Arc<Export>>, Access)>,
    serving: &Serving<'_>,
    caller: Caller,
    started: &dyn Fn() -> io::Result<()>,
) -> io::Result<()> {
    let stop = serving.stop;
    let mine = match caller {
        Caller::Serves => listeners.pop(),
        Caller::Kept => None,
    };
    thread::scope(|scope| {
        // Also stop listeners started before a spawn or READY failure.
        let _stop = StopOnExit(stop);
        let run = move |index, (listener, export, access): (_, Option<Arc<Export>>, _)| {
            let _stop = StopOnExit(stop);
            let result = listen(listener, export.as_deref(), &access, serving, index);
            stop.store(true, Ordering::Release);
            let drained = export.map_or(Ok(()), |export| export.drain());
            result.and(drained)
        };
        // Starts State's clock, so grace runs from here.
        let tick = |export: &Option<Arc<Export>>| {
            if let Some(export) = export {
                export.core.tick();
            }
        };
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

// Retain neither a second descriptor nor a live socket after disconnect.
// Dropping the registry wakes all readers before the thread scope joins.
struct Readers<'a> {
    sockets: Vec<Weak<Socket>>,
    stop: &'a AtomicBool,
}
impl Drop for Readers<'_> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for socket in self.sockets.iter().filter_map(Weak::upgrade) {
            socket.stop_reading();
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
    unauthenticated: &'a admission::PreAuth,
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
    preauth: Option<PreAuthSlot>,
    source: admission::Slot<IpAddr>,
    permit: crate::pool::Permit,
}

impl Gate<'_> {
    fn admit(&self, stream: &TcpStream, peer: SocketAddr, readers: &mut Readers<'_>) -> Entry {
        let principal = match self.access.admit(stream, peer) {
            Admitted::Refused => return Entry::Close,
            Admitted::Pending => None,
            Admitted::As(who) => Some(who),
        };
        // AUTH_SYS calls are taken only from a source port below
        // 1024, which only a privileged process on the peer can bind, unless
        // the export switches it off. Asked after the grant: a stranger is
        // told nothing. A listener speaks one flavor, so once per connection
        // is once per call.
        if let Some(owned) = identity::owned()
            && !port_admission(owned.ports, self.access.flavor(), peer.port())
        {
            self.refused.unprivileged.bump(
                "unprivileged_source_ports_refused",
                &format_args!("port {}", peer.port()),
            );
            return self
                .denials
                .acquire(peer.ip())
                .map_or(Entry::Close, Entry::Deny);
        }
        self.take(peer, principal, readers)
            .map_or(Entry::Close, Entry::Serve)
    }

    /// The connection's places, if the listener has them.
    fn take(
        &self,
        peer: SocketAddr,
        principal: Option<Arc<Principal>>,
        readers: &mut Readers<'_>,
    ) -> Option<Admission> {
        if readers.sockets.len() == admission::PER_EXPORT {
            readers.sockets.retain(|s| s.strong_count() != 0);
            if readers.sockets.len() == admission::PER_EXPORT {
                self.refused.sockets.bump(
                    "export_sockets_refused",
                    &format_args!("{} live", admission::PER_EXPORT),
                );
                return None;
            }
        }
        // A Kerberos listener cannot know a peer before its first signed
        // RPC. Such connections draw on a small pool of their own, and
        // one address holds only a part of it, taken first.
        let preauth = if matches!(self.access, Access::Principals) {
            Some(self.unauthenticated.acquire(peer.ip())?)
        } else {
            None
        };
        // One address cannot take the whole listener (Linux nconnect
        // stays legal), whether it is a Kerberos client or an attested
        // peer: a grant names up to 1,024 of them.
        let source = self.sources.acquire(&peer.ip())?;
        let permit = self.pool.acquire(self.index)?;
        Some(Admission {
            principal,
            preauth,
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

/// Run one listener with its export's workers. The workers' scope holds the
/// connections' one: the guard ends them once every connection is gone, and
/// before the export drains.
fn listen(
    listener: TcpListener,
    export: Option<&Export>,
    access: &Access,
    serving: &Serving<'_>,
    index: usize,
) -> io::Result<()> {
    let capacity = &rpc::Capacity::new(serving.threads);
    thread::scope(|workers| {
        let staff = export.map(|export| capacity.start(workers, export, serving.stop));
        accept(listener, export, access, serving, staff.as_ref(), index)
    })
}

fn accept(
    listener: TcpListener,
    export: Option<&Export>,
    access: &Access,
    serving: &Serving<'_>,
    staff: Option<&rpc::Staff<'_, '_>>,
    index: usize,
) -> io::Result<()> {
    use rustix::event::{PollFd, PollFlags};
    let Serving {
        stop,
        pool,
        beat,
        woken,
        ..
    } = *serving;
    listener.set_nonblocking(true)?;
    let unauthenticated = admission::PreAuth::default();
    let sources = admission::sources();
    let denials = admission::PreAuth::named("port_denial_pool_full", "port_denial_source_full");
    let gate = Gate {
        access,
        unauthenticated: &unauthenticated,
        sources: &sources,
        pool,
        index,
        denials: &denials,
        refused: Refusals::default(),
    };
    thread::scope(|scope| {
        let mut readers = Readers {
            sockets: Vec::new(),
            stop,
        };
        // Kept apart: a peer being turned away holds no connection place.
        let mut denied = Readers {
            sockets: Vec::new(),
            stop,
        };
        let mut fds: Vec<_> = std::iter::once(PollFd::new(&listener, PollFlags::IN))
            .chain(woken.map(|fd| PollFd::new(fd, PollFlags::IN)))
            .collect();
        while !stop.load(Ordering::Acquire) {
            expire_leases(export);
            // After the sweep, which takes the export's state locks: a
            // deadlocked export stops beating.
            beat();
            let Some((stream, peer)) = next_connection(&listener, &mut fds)? else {
                continue;
            };
            if stop.load(Ordering::Acquire) {
                break;
            }
            // A revoked export has no staff: its connections close unread.
            let Some(staff) = staff else {
                continue;
            };
            let admitted = match gate.admit(&stream, peer, &mut readers) {
                Entry::Serve(admitted) => admitted,
                Entry::Deny(slot) => {
                    turn_away(scope, stream, slot, &mut denied)?;
                    continue;
                }
                Entry::Close => continue,
            };
            let socket = Arc::new(Socket::new(stream, admitted.preauth.is_some()));
            readers.sockets.push(Arc::downgrade(&socket));
            spawned(
                thread::Builder::new()
                    .spawn_scoped(scope, move || connection(admitted, socket, staff, stop)),
            )?;
        }
        drop(listener);
        Ok(())
    })
}

/// One connection's thread, to its end.
fn connection(
    admitted: Admission,
    socket: Arc<Socket>,
    staff: &rpc::Staff<'_, '_>,
    stop: &AtomicBool,
) {
    let Admission {
        principal,
        preauth,
        permit,
        source,
    } = admitted;
    let held = Held {
        socket,
        _source: source,
        _permit: permit,
    };
    let _panic = StopOnPanic(stop);
    if let Err(e) = handle(&held.socket, preauth, principal, staff)
        && e.kind() != io::ErrorKind::UnexpectedEof
    {
        if e.get_ref()
            .is_some_and(|why| why.is::<rpc::stream::Idle>() || why.is::<rpc::stream::Late>())
        {
            report(format_args!("{e}"));
        } else {
            report(format_args!("connection: {e}"));
        }
    }
}

/// Answer a refused connection on a thread of its own.
fn turn_away<'scope, 'env>(
    scope: &'scope thread::Scope<'scope, 'env>,
    stream: TcpStream,
    slot: PreAuthSlot,
    denied: &mut Readers<'env>,
) -> io::Result<()> {
    denied.sockets.retain(|s| s.strong_count() != 0);
    let socket = Arc::new(Socket::new(stream, true));
    denied.sockets.push(Arc::downgrade(&socket));
    let stop = denied.stop;
    spawned(thread::Builder::new().spawn_scoped(scope, move || {
        let _slot = slot;
        let _panic = StopOnPanic(stop);
        deny(&socket);
    }))
}

/// A connection's thread started, or the machine is short and it did not:
/// the failed spawn has already dropped its socket and places.
fn spawned<T>(result: io::Result<T>) -> io::Result<()> {
    match result {
        Ok(_) => Ok(()),
        Err(e) if resource_pressure(&e) => {
            report(format_args!("connection thread: {e}"));
            thread::sleep(RETRY);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Tell a refused peer why, until it closes or the deadline of a peer that
/// never authenticated passes: either is how this ends.
fn deny(socket: &Arc<Socket>) {
    if let Err(e) = socket
        .configure(rpc::stream::socket::PRE_AUTH)
        .and_then(|()| rpc::turn_away(socket))
        && !matches!(
            e.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        )
    {
        report(format_args!("refused connection: {e}"));
    }
}

/// What one connection thread holds. Fields drop in declaration order: the
/// socket goes first, so its registry entry ([`Readers`]) is dead before the
/// permit frees the slot. The other order leaves a window with a free permit
/// and a live entry, in which [`Gate::admit`] refuses a client it has room for.
struct Held {
    socket: Arc<Socket>,
    _source: admission::Slot<IpAddr>,
    _permit: crate::pool::Permit,
}

fn handle(
    socket: &Arc<Socket>,
    preauth: Option<PreAuthSlot>,
    principal: Option<Arc<Principal>>,
    staff: &rpc::Staff<'_, '_>,
) -> io::Result<()> {
    // Until the first signed RPC the connection runs on the pre-authentication
    // deadline, for writes as for reads; `rpc::tcp_connection` enforces it.
    socket.configure(rpc::IDLE)?;
    rpc::tcp_connection(socket, preauth, principal, staff)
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
    use std::cell::RefCell;
    use std::net::TcpListener;
    use std::rc::Rc;

    fn one_stream() -> io::Result<TcpStream> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        TcpStream::connect(listener.local_addr()?)
    }

    fn one_socket() -> io::Result<Arc<Socket>> {
        Ok(Arc::new(Socket::new(one_stream()?, false)))
    }

    /// The registry is a hard bound on a listener's connection records, apart
    /// from the permit pool: 256 live records refuse the next connection even
    /// where the pool has a free permit, and one dead record is forgotten to
    /// make room; and a connection's socket is gone before its permit returns.
    /// Kept as a unit test: neither state can be held open by a wire client.
    #[test]
    fn the_registry_bounds_a_listener_and_a_socket_drops_before_its_permit() -> io::Result<()> {
        let live = one_socket()?;
        let pool = crate::pool::Pool::new(admission::CONNECTIONS, 1)?;
        let (unauthenticated, sources) = (admission::PreAuth::default(), admission::sources());
        let denials = admission::PreAuth::default();
        let gate = Gate {
            access: &Access::Principals,
            unauthenticated: &unauthenticated,
            sources: &sources,
            pool: &pool,
            index: 0,
            denials: &denials,
            refused: Refusals::default(),
        };
        let stop = AtomicBool::new(false);
        let mut readers = Readers {
            sockets: (0..admission::PER_EXPORT)
                .map(|_| Arc::downgrade(&live))
                .collect(),
            stop: &stop,
        };
        let peer: SocketAddr = ([10, 9, 9, 9], 4000).into();
        assert!(gate.take(peer, None, &mut readers).is_none());
        assert_eq!(readers.sockets.len(), admission::PER_EXPORT);
        let gone = one_socket()?;
        readers.sockets.truncate(admission::PER_EXPORT - 1);
        readers.sockets.push(Arc::downgrade(&gone));
        drop(gone);
        assert!(gate.take(peer, None, &mut readers).is_some());
        assert_eq!(readers.sockets.len(), admission::PER_EXPORT - 1);
        drop(readers.sockets.drain(..));

        // A connection's socket is gone before its permit returns, so a new
        // client never meets a free permit and a live record of a finished
        // connection (the window is a few instructions wide: only a hook at
        // the permit's release can observe it).
        let socket = one_socket()?;
        let record = Arc::downgrade(&socket);
        let seen = Rc::new(RefCell::new(None));
        let seen_in = Rc::clone(&seen);
        crate::pool::RELEASED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                *seen_in.borrow_mut() = Some(record.strong_count());
            }));
        });
        let held = Held {
            socket,
            _source: sources
                .acquire(&IpAddr::from([10, 9, 9, 9]))
                .ok_or(io::ErrorKind::Other)?,
            _permit: pool.acquire(0).ok_or(io::ErrorKind::Other)?,
        };
        drop(held);
        crate::pool::RELEASED.with(|hook| *hook.borrow_mut() = None);
        assert_eq!(*seen.borrow(), Some(0));
        Ok(())
    }
}
