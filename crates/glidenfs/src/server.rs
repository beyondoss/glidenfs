//! Trusted loopback test fixture with bounded connection admission.
mod admission;
pub(crate) use admission::PreAuthSlot;
#[cfg(feature = "krb5i")]
pub(crate) use admission::{Counted, Slot};
#[cfg(feature = "krb5i")]
pub(crate) mod control;
pub(crate) mod revocation;
#[cfg(test)]
mod tests;
use crate::{rpc, session::Sessions};
use glidenfs_kernels::admission::{Decision, Evidence, Flavor, Grant, Principal, admit};
use std::{
    ffi::OsString,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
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
    #[cfg(test)]
    REPORTED.with(|said| said.borrow_mut().push(message.to_string()));
    let _ = writeln!(io::stderr().lock(), "{message}");
}

/// A named count of peer-caused events. A peer can cause one per request, so
/// the first, second, fourth, eighth... is reported, with the count: the log
/// stays small under a flood and still shows the number in a release build.
#[derive(Default)]
pub(crate) struct Counter(std::sync::atomic::AtomicU64);

impl Counter {
    pub(crate) const fn new() -> Self {
        Self(std::sync::atomic::AtomicU64::new(0))
    }

    pub(crate) fn bump(&self, name: &str, cause: &dyn std::fmt::Display) {
        let count = self.0.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            report(format_args!("{name}={count}: {cause}"));
        }
    }

    #[cfg(test)]
    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
thread_local! {
    static REPORTED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// How many diagnostics this thread has reported: a test reads what a fault
/// said, since stderr is not capturable in process.
#[cfg(test)]
pub(crate) fn reported() -> usize {
    REPORTED.with(|said| said.borrow().len())
}

/// What this thread's diagnostics from number `from` on said.
#[cfg(test)]
pub(crate) fn reports_since(from: usize) -> Vec<String> {
    REPORTED.with(|said| said.borrow().iter().skip(from).cloned().collect())
}

/// The command line or a control command does not match the grammar.
fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected [--recovery] (--krb5i SERVICE | --attested) groups of ADDRESS PORT VOLUME_ROOT GRANT",
    )
}

/// The trusted loopback fixture: one fixed address, or the two guests of the
/// disposable restart test. Test builds only.
#[cfg(feature = "fixture")]
#[derive(Clone, Copy)]
enum Peers {
    Single(Ipv4Addr),
    RestartGuests,
}

#[cfg(feature = "fixture")]
impl Peers {
    fn fixture(guest: bool, recovery: bool, peer: &str) -> io::Result<Self> {
        match (guest, recovery, peer) {
            (true, true, "10.0.2.2,10.0.2.3") => Ok(Self::RestartGuests),
            (true, _, "10.0.2.2") => Ok(Self::Single(Ipv4Addr::new(10, 0, 2, 2))),
            (false, _, "127.0.0.1") => Ok(Self::Single(Ipv4Addr::LOCALHOST)),
            _ => Err(usage()),
        }
    }

    fn contains(self, addr: Ipv4Addr) -> bool {
        match self {
            Self::Single(allowed) => allowed == addr,
            Self::RestartGuests => matches!(addr.octets(), [10, 0, 2, 2 | 3]),
        }
    }
}

/// Who may use one listener (verify/isolation-design.md section 3.1). Only
/// [`glidenfs_kernels::admission`] turns evidence into a principal.
enum Access {
    /// RPCSEC_GSS. Each context completes under a principal in the grant
    /// ([`rpc::krb5i`]); a connection alone proves nothing.
    Principals,
    /// AUTH_SYS from peers the host attests on this listener's own path.
    /// The server receives the address the connection arrived on and the
    /// transport peer address. The host guarantees that the listener
    /// address is reachable only from one tenant's network path and that
    /// source addresses on that path cannot be spoofed (reverse-path
    /// filtering on the tap or bridge). The grant is exactly as strong as
    /// that guarantee.
    Attested(Grant),
    #[cfg(feature = "fixture")]
    Fixture(Peers),
}

/// The outcome of admission at accept.
enum Admitted {
    /// No reply bytes, connection closed.
    Refused,
    /// RPCSEC_GSS: the principal arrives with the first signed RPC.
    Pending,
    /// The transport peer, attested by the grant.
    As(Arc<Principal>),
}

impl Access {
    /// Admission before any byte is read. A refused peer gets no reply.
    fn admit(&self, stream: &TcpStream, peer: SocketAddr) -> Admitted {
        let grant = match self {
            Self::Principals => return Admitted::Pending,
            Self::Attested(grant) => grant,
            #[cfg(feature = "fixture")]
            Self::Fixture(peers) => {
                return match peer.ip() {
                    IpAddr::V4(a) if peers.contains(a) => fixture_principal(a),
                    _ => Admitted::Refused,
                };
            }
        };
        let (Ok(local), IpAddr::V4(peer)) = (stream.local_addr(), peer.ip()) else {
            return Admitted::Refused;
        };
        let IpAddr::V4(local) = local.ip() else {
            return Admitted::Refused;
        };
        let evidence = Evidence::Path {
            local: local.into(),
            peer: peer.into(),
        };
        match admit(grant, evidence, Flavor::Sys) {
            Decision::Admit(who) => Admitted::As(Arc::new(who)),
            Decision::Deny => Admitted::Refused,
        }
    }
}

/// The fixture's addresses were checked by [`Peers`]. The kernel still
/// issues its principal, from a one-peer grant on a path of its own.
#[cfg(feature = "fixture")]
fn fixture_principal(peer: Ipv4Addr) -> Admitted {
    let grant = Grant::Attested {
        path: 0,
        peers: vec![peer.into()],
    };
    let evidence = Evidence::Path {
        local: 0,
        peer: peer.into(),
    };
    match admit(&grant, evidence, Flavor::Sys) {
        Decision::Admit(who) => Admitted::As(Arc::new(who)),
        Decision::Deny => Admitted::Refused,
    }
}

/// A listener address is one tenant's own path: never a wildcard or
/// broadcast, and, outside the fixture, never loopback (every local
/// process reaches loopback).
fn tenant_path(addr: &str) -> io::Result<Ipv4Addr> {
    // discard: the usage error names the grammar, not the parse failure
    let addr: Ipv4Addr = addr.parse().map_err(|_| usage())?;
    if addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast() {
        return Err(usage());
    }
    Ok(addr)
}

/// The peers the host attests on `path`, 1 to 64 addresses.
fn attested(path: Ipv4Addr, peers: &str) -> io::Result<Grant> {
    #[cfg(not(feature = "fixture"))]
    if path.is_loopback() {
        return Err(usage());
    }
    let peers = peers
        .split(',')
        .map(|p| p.parse::<Ipv4Addr>().map(u32::from))
        .collect::<Result<Vec<_>, _>>()
        // discard: the usage error names the grammar, not the parse failure
        .map_err(|_| usage())?;
    if !(1..=64).contains(&peers.len()) {
        return Err(usage());
    }
    Ok(Grant::Attested {
        path: path.into(),
        peers,
    })
}

/// Run local listeners until cancellation. Each admitted RPC gets a reply
/// attempt. A slow write or filesystem call can delay termination.
pub fn serve_until(args: &[OsString], stop: &AtomicBool) -> io::Result<()> {
    let (flags, args) = Flags::parse(args)?;
    if !args.len().is_multiple_of(4) {
        return Err(usage());
    }
    let exports = args.len() / 4;
    let pool = crate::pool::Pool::new(admission::CONNECTIONS, exports)?;
    let executors = crate::pool::Pool::new(admission::EXECUTORS, exports)?;
    let mut setup = Setup {
        flags: &flags,
        exports,
        #[cfg(feature = "fixture")]
        single: args.len() == 4,
        pools: crate::volume::Pools::new(exports)?,
        replay: crate::session::Partition::new(exports)?,
        listeners: Vec::new(),
        #[cfg(feature = "krb5i")]
        grants: Vec::new(),
        roots: Vec::new(),
        retired: Vec::new(),
        identities: std::collections::HashSet::new(),
    };
    for group in args.chunks(4) {
        let [addr, port, root, peer] = group else {
            return Err(usage());
        };
        setup.add(addr, port, root, peer)?;
    }
    // Retired volumes keep their export lock until every listener has ended.
    let Setup {
        listeners,
        #[cfg(feature = "krb5i")]
        grants,
        retired,
        ..
    } = setup;
    let result = run_listeners(
        listeners,
        #[cfg(feature = "krb5i")]
        &grants,
        #[cfg(feature = "krb5i")]
        flags.controlled,
        stop,
        &pool,
        &executors,
    );
    drop(retired);
    result
}

/// The leading flags of the command line, in their fixed order.
struct Flags<'a> {
    recovery: bool,
    service: Option<&'a str>,
    attestation: bool,
    #[cfg(feature = "krb5i")]
    services: glidenfs_kernels::admission::Services,
    #[cfg(feature = "krb5i")]
    controlled: bool,
}

impl<'a> Flags<'a> {
    /// The flags and the remaining `ADDRESS PORT VOLUME_ROOT GRANT` groups.
    fn parse(args: &'a [OsString]) -> io::Result<(Self, &'a [OsString])> {
        let (recovery, args) = match args {
            [flag, rest @ ..] if flag == "--recovery" => (true, rest),
            _ => (false, args),
        };
        #[cfg(feature = "krb5i")]
        let (service, args) = match args {
            [flag, service, rest @ ..] if flag == "--krb5i" => {
                (Some(service.to_str().ok_or_else(usage)?), rest)
            }
            _ => (None, args),
        };
        #[cfg(not(feature = "krb5i"))]
        let service: Option<&str> = None;
        let (attestation, args) = match args {
            [flag, rest @ ..] if service.is_none() && flag == "--attested" => (true, rest),
            _ => (false, args),
        };
        // Optional: which Kerberos services every export accepts. Default
        // krb5i and krb5p (RFC 2203 §5; krb5 answers WRONGSEC).
        #[cfg(feature = "krb5i")]
        let (services, args) = match args {
            [flag, list, rest @ ..] if service.is_some() && flag == "--krb5-services" => {
                (parse_services(list.to_str().ok_or_else(usage)?)?, rest)
            }
            _ => (glidenfs_kernels::admission::Services::standard(), args),
        };
        #[cfg(feature = "krb5i")]
        let (controlled, args) = match args {
            [control, rest @ ..] if service.is_some() && control == "--control-stdin" => {
                (true, rest)
            }
            _ => (false, args),
        };
        let flags = Self {
            recovery,
            service,
            attestation,
            #[cfg(feature = "krb5i")]
            services,
            #[cfg(feature = "krb5i")]
            controlled,
        };
        Ok((flags, args))
    }
}

/// The listeners built so far, and the cross-export state each new group is
/// checked against.
struct Setup<'a> {
    flags: &'a Flags<'a>,
    exports: usize,
    /// The command line names exactly one export.
    #[cfg(feature = "fixture")]
    single: bool,
    pools: crate::volume::Pools,
    replay: crate::session::Partition,
    listeners: Vec<(TcpListener, Option<Arc<Export>>, Access)>,
    #[cfg(feature = "krb5i")]
    grants: Vec<control::Target>,
    roots: Vec<std::path::PathBuf>,
    retired: Vec<crate::volume::LockedRoot>,
    identities: std::collections::HashSet<[u8; 18]>,
}

impl Setup<'_> {
    /// Validate one group and bind its listener.
    fn add(
        &mut self,
        addr: &OsString,
        port: &OsString,
        root: &OsString,
        peer: &OsString,
    ) -> io::Result<()> {
        let address = addr.to_str().ok_or_else(usage)?;
        let grant = peer.to_str().ok_or_else(usage)?;
        let (bind, access, scope) = self.access(address, grant)?;
        if !Path::new(root).join("v000").is_dir() {
            return Err(usage());
        }
        let port: u16 = port
            .to_str()
            .and_then(|p| p.parse().ok())
            .filter(|&p| p >= 1024)
            .ok_or_else(usage)?;
        self.claim_root(root)?;
        let path = Path::new(root).join("v000");
        let locked = crate::volume::LockedRoot::open(&path)?;
        let state = revocation::Directory::open(Path::new(root))?;
        // Check under the export lock, including unsigned restarts. Retired
        // volumes never consume catalog space, keys, GSS contexts or sessions.
        let export = if state.revoked()? {
            self.retired.push(locked);
            None
        } else {
            Some(self.attach(locked, &path, &scope, grant)?)
        };
        #[cfg(feature = "krb5i")]
        if self.flags.controlled {
            // A controller gets the same durable cutoff regardless of
            // whether the server also supports reclaiming open files.
            state.require_local_volume()?;
            self.grants.push(control::Target {
                port,
                export: export.clone(),
                directory: state,
            });
        }
        self.listeners
            .push((TcpListener::bind((bind, port))?, export, access));
        Ok(())
    }

    /// The bind address, admission mode and recovery scope of one group.
    fn access(&self, address: &str, grant: &str) -> io::Result<(Ipv4Addr, Access, Vec<u8>)> {
        Ok(match self.flags.service {
            Some(name) => (
                tenant_path(address)?,
                Access::Principals,
                [b"krb5i\0", name.as_bytes(), b"\0", grant.as_bytes()].concat(),
            ),
            None if self.flags.attestation => {
                let bind = tenant_path(address)?;
                let access = Access::Attested(attested(bind, grant)?);
                (bind, access, [b"attested\0", grant.as_bytes()].concat())
            }
            #[cfg(feature = "fixture")]
            None => {
                // Only the disposable, restricted QEMU fixture binds the guest interface.
                let guest = self.single && Path::new("/run/glidenfs-fixture").is_file();
                let local = if guest {
                    Ipv4Addr::new(10, 0, 2, 15)
                } else {
                    Ipv4Addr::LOCALHOST
                };
                if tenant_path(address)? != local {
                    return Err(usage());
                }
                let peers = Peers::fixture(guest, self.flags.recovery, grant)?;
                (local, Access::Fixture(peers), b"trusted fixture".to_vec())
            }
            #[cfg(not(feature = "fixture"))]
            None => return Err(usage()),
        })
    }

    /// Refuse a root that nests with, or equals, one already served.
    fn claim_root(&mut self, root: &OsString) -> io::Result<()> {
        let path = Path::new(root).join("v000").canonicalize()?;
        if self
            .roots
            .iter()
            .any(|other| path.starts_with(other) || other.starts_with(&path))
        {
            return Err(usage());
        }
        self.roots.push(path);
        Ok(())
    }

    /// Attach the volume and its sessions for the next listener.
    fn attach(
        &mut self,
        locked: crate::volume::LockedRoot,
        path: &Path,
        scope: &[u8],
        grant: &str,
    ) -> io::Result<Arc<Export>> {
        let mut sessions = self.replay.sessions()?;
        let shares = self.pools.share(self.listeners.len())?;
        let mut volume =
            crate::volume::Volume::attach(locked, path, self.exports, self.flags.recovery, shares)?;
        if self.flags.recovery {
            let owner = volume.configure_recovery(path, scope)?;
            if !self.identities.insert(owner) {
                return Err(io::Error::other("duplicate export identity"));
            }
            sessions.set_owner(owner);
        }
        #[cfg(feature = "krb5i")]
        if let Some(name) = self.flags.service {
            sessions.integrity =
                Some(rpc::krb5i::Acceptor::new(name, grant)?.accept(self.flags.services)?);
        }
        #[cfg(not(feature = "krb5i"))]
        let _ = grant;
        Ok(Arc::new(Export { sessions, volume }))
    }
}

/// Run every listener on its own thread until `stop`, then drain each export.
fn run_listeners(
    listeners: Vec<(TcpListener, Option<Arc<Export>>, Access)>,
    #[cfg(feature = "krb5i")] grants: &[control::Target],
    #[cfg(feature = "krb5i")] controlled: bool,
    stop: &AtomicBool,
    pool: &Arc<crate::pool::Pool>,
    executors: &Arc<crate::pool::Pool>,
) -> io::Result<()> {
    thread::scope(|scope| {
        // Also stop listeners started before a spawn or READY failure.
        let _stop = StopOnExit(stop);
        let mut workers = Vec::new();
        for (index, (listener, export, access)) in listeners.into_iter().enumerate() {
            if let Some(export) = &export {
                export.volume.start_grace();
            }
            workers.push(thread::Builder::new().spawn_scoped(scope, move || {
                let _stop = StopOnExit(stop);
                let share = executors.share(index);
                let result = accept(
                    listener,
                    export.as_deref(),
                    &access,
                    stop,
                    (pool, share.as_ref()),
                    index,
                );
                stop.store(true, Ordering::Release);
                let drained = export.map_or(Ok(()), |export| export.volume.drain());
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
            control::run(grants, stop)?;
        }
        for worker in workers {
            joined("listener", worker.join())??;
        }
        Ok(())
    })
}

/// A worker thread's result, or its panic reported and mapped to an error.
pub(crate) fn joined<T>(what: &str, result: thread::Result<T>) -> io::Result<T> {
    result.map_err(|panic| {
        let detail = panic
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("non-string panic");
        report(format_args!("{what} thread panicked: {detail}"));
        io::Error::other(format!("{what} stopped"))
    })
}

/// `krb5`, `krb5i` and `krb5p`, comma separated, each at most once.
#[cfg(feature = "krb5i")]
fn parse_services(list: &str) -> io::Result<glidenfs_kernels::admission::Services> {
    let mut services = glidenfs_kernels::admission::Services {
        none: false,
        integrity: false,
        privacy: false,
    };
    for name in list.split(',') {
        let slot = match name {
            "krb5" => &mut services.none,
            "krb5i" => &mut services.integrity,
            "krb5p" => &mut services.privacy,
            _ => return Err(usage()),
        };
        if std::mem::replace(slot, true) {
            return Err(usage());
        }
    }
    Ok(services)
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

/// The admission state of one listener. The checks run in a fixed order;
/// each refusal closes the connection without a reply.
struct Gate<'a> {
    access: &'a Access,
    unauthenticated: &'a admission::PreAuth,
    sources: &'a admission::Sources,
    pool: &'a Arc<crate::pool::Pool>,
    index: usize,
    /// Connections refused because the export's socket table was full.
    refused: Counter,
}

/// What an admitted connection holds until its handler ends.
struct Admission {
    principal: Option<Arc<Principal>>,
    preauth: Option<PreAuthSlot>,
    source: admission::Slot<IpAddr>,
    permit: crate::pool::Permit,
}

impl Gate<'_> {
    fn admit(
        &self,
        stream: &TcpStream,
        peer: SocketAddr,
        readers: &mut Readers<'_>,
    ) -> Option<Admission> {
        let principal = match self.access.admit(stream, peer) {
            Admitted::Refused => return None,
            Admitted::Pending => None,
            Admitted::As(who) => Some(who),
        };
        if readers.sockets.len() == admission::PER_EXPORT {
            readers.sockets.retain(|s| s.strong_count() != 0);
            if readers.sockets.len() == admission::PER_EXPORT {
                self.refused.bump(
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
        // peer: a grant names up to 64 of them.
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

/// Once a second, drop expired leases. `last` is when the sweep last ran and
/// `now` the clock the sweep reads.
pub(crate) fn expire_leases(
    export: Option<&Export>,
    last: &mut std::time::Instant,
    now: std::time::Instant,
) {
    if now.saturating_duration_since(*last) < Duration::from_secs(1) {
        return;
    }
    *last = now;
    if let Some(export) = export
        && let Err(e) = export.sessions.expire(&export.volume, now)
    {
        report(format_args!("lease cleanup failed with status {}", e.0));
    }
}

/// Wait up to a second for one connection. `None` means nothing to serve yet:
/// a timeout, a signal, a transient error or resource pressure (retried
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
    if !polled(poll(fds, Some(&timeout)))? {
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

fn accept(
    listener: TcpListener,
    export: Option<&Export>,
    access: &Access,
    stop: &AtomicBool,
    (pool, executors): (&Arc<crate::pool::Pool>, Option<&crate::pool::Share>),
    index: usize,
) -> io::Result<()> {
    use rustix::event::{PollFd, PollFlags};
    listener.set_nonblocking(true)?;
    let unauthenticated = admission::PreAuth::default();
    let sources = admission::Sources::new(glidenfs_kernels::admission::may_connect);
    let gate = Gate {
        access,
        unauthenticated: &unauthenticated,
        sources: &sources,
        pool,
        index,
        refused: Counter::new(),
    };
    thread::scope(|scope| {
        let mut readers = Readers {
            sockets: Vec::new(),
            stop,
        };
        let mut fds = [PollFd::new(&listener, PollFlags::IN)];
        let mut last = std::time::Instant::now();
        while !stop.load(Ordering::Acquire) {
            expire_leases(export, &mut last, std::time::Instant::now());
            let Some((stream, peer)) = next_connection(&listener, &mut fds)? else {
                continue;
            };
            if stop.load(Ordering::Acquire) {
                break;
            }
            let Some(export) = export else {
                continue;
            };
            let Some(admitted) = gate.admit(&stream, peer, &mut readers) else {
                continue;
            };
            let stream = Arc::new(stream);
            readers.sockets.push(Arc::downgrade(&stream));
            let result = thread::Builder::new().spawn_scoped(scope, move || {
                let Admission {
                    principal,
                    preauth,
                    permit,
                    source,
                } = admitted;
                let held = Held {
                    stream,
                    _source: source,
                    _permit: permit,
                };
                let _panic = StopOnPanic(stop);
                if let Err(e) = handle(&held.stream, export, stop, preauth, principal, executors)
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

/// What one connection thread holds. Fields drop in declaration order: the
/// socket goes first, so its registry entry ([`Readers`]) is dead before the
/// permit frees the slot. The other order leaves a window with a free permit
/// and a live entry, in which [`Gate::admit`] refuses a client it has room for.
struct Held {
    stream: Arc<TcpStream>,
    _source: admission::Slot<IpAddr>,
    _permit: crate::pool::Permit,
}

pub(crate) struct StopOnPanic<'a>(pub(crate) &'a AtomicBool);
impl Drop for StopOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.store(true, Ordering::Release);
        }
    }
}

fn handle(
    stream: &TcpStream,
    export: &Export,
    stop: &AtomicBool,
    preauth: Option<PreAuthSlot>,
    principal: Option<Arc<Principal>>,
    executors: Option<&crate::pool::Share>,
) -> io::Result<()> {
    // Until the first signed RPC the connection runs on the pre-authentication
    // deadline, for writes as for reads; `rpc::tcp_connection` enforces it.
    let timeout = Some(rpc::IDLE);
    stream.set_nodelay(true)?;
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    rpc::tcp_connection(stream, export, stop, preauth, principal, executors)
}

#[cfg(feature = "fixture")]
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

/// A production build (no `fixture` feature) cannot construct the trusted
/// loopback fixture or ephemeral storage (D6).
#[cfg(all(test, not(feature = "fixture")))]
mod production {
    use super::*;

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
    fn attested_grants_are_one_to_sixty_four_peers_on_a_path() {
        let path = Ipv4Addr::new(10, 1, 0, 1);
        assert!(attested(path, "10.1.0.2").is_ok());
        assert!(attested(path, "").is_err());
        assert!(attested(path, "10.1.0.2,nope").is_err());
        let list = |n: u32| {
            (0..n)
                .map(|i| format!("10.1.1.{i}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        assert!(attested(path, &list(64)).is_ok());
        assert!(attested(path, &list(65)).is_err());
        assert!(tenant_path("0.0.0.0").is_err());
        assert!(tenant_path("255.255.255.255").is_err());
        assert!(tenant_path("::1").is_err());
    }

    // Kept: startup-argument decoding and the non-fixture build refusal; the integration tests build with the fixture feature, so no wire test reaches this.
    #[test]
    fn ephemeral_storage_is_not_constructible() -> io::Result<()> {
        let dir = root("prod-ephemeral")?;
        let locked = crate::volume::LockedRoot::open(&dir.join("v000"))?;
        let attached = crate::volume::Volume::attach(
            locked,
            &dir.join("v000"),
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

    fn one_stream() -> io::Result<Arc<TcpStream>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let stream = TcpStream::connect(listener.local_addr()?)?;
        Ok(Arc::new(stream))
    }

    /// The registry is a hard bound on a listener's connection records, apart
    /// from the permit pool: 256 live records refuse the next connection even
    /// where the pool has a free permit, and one dead record is forgotten to
    /// make room; and a connection's socket is gone before its permit returns.
    /// Kept as a unit test: neither state can be held open by a wire client.
    #[test]
    fn the_registry_bounds_a_listener_and_a_socket_drops_before_its_permit() -> io::Result<()> {
        let live = one_stream()?;
        let pool = crate::pool::Pool::new(admission::CONNECTIONS, 1)?;
        let (unauthenticated, sources) = (
            admission::PreAuth::default(),
            admission::Sources::new(glidenfs_kernels::admission::may_connect),
        );
        let gate = Gate {
            access: &Access::Principals,
            unauthenticated: &unauthenticated,
            sources: &sources,
            pool: &pool,
            index: 0,
            refused: Counter::new(),
        };
        let stop = AtomicBool::new(false);
        let mut readers = Readers {
            sockets: (0..admission::PER_EXPORT)
                .map(|_| Arc::downgrade(&live))
                .collect(),
            stop: &stop,
        };
        let peer: SocketAddr = ([10, 9, 9, 9], 4000).into();
        assert!(gate.admit(&live, peer, &mut readers).is_none());
        assert_eq!(readers.sockets.len(), admission::PER_EXPORT);
        let gone = one_stream()?;
        readers.sockets.truncate(admission::PER_EXPORT - 1);
        readers.sockets.push(Arc::downgrade(&gone));
        drop(gone);
        assert!(gate.admit(&live, peer, &mut readers).is_some());
        assert_eq!(readers.sockets.len(), admission::PER_EXPORT - 1);
        drop(readers.sockets.drain(..));

        // A connection's socket is gone before its permit returns, so a new
        // client never meets a free permit and a live record of a finished
        // connection (the window is a few instructions wide: only a hook at
        // the permit's release can observe it).
        let stream = one_stream()?;
        let record = Arc::downgrade(&stream);
        let seen = Rc::new(RefCell::new(None));
        let seen_in = Rc::clone(&seen);
        crate::pool::RELEASED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                *seen_in.borrow_mut() = Some(record.strong_count());
            }));
        });
        let held = Held {
            stream,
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
