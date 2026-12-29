//! Fixture servers the shared wire harness cannot be: one that stops and
//! starts again on the same backing store, one with a short lease, and one
//! with several exports. Every server here is the public
//! `glidenfs::serve_until` on loopback ports of its own.

use crate::wire::{Boot, Client, Res, fail, free_ports};
use std::{
    ffi::OsString,
    io::{Read, Write},
    net::TcpStream,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

/// Every test of this binary changes the process-wide lease, so they take
/// turns, and each sets the lease it needs before it starts a server.
static TURN: Mutex<()> = Mutex::new(());

/// The lease of the tests that wait for it to run out (RFC 8881 §8.3).
pub(crate) const SHORT_LEASE: Duration = Duration::from_secs(3);

/// One test's claim on the process: the lease in force until it is dropped.
pub(crate) struct Turn(MutexGuard<'static, ()>);

impl Turn {
    /// A turn under the real 90 s lease, for tests that never wait for it.
    pub(crate) fn real_lease() -> Self {
        Self::with_lease(0)
    }

    /// A turn under a lease of [`SHORT_LEASE`].
    pub(crate) fn short_lease() -> Self {
        Self::with_lease(u32::try_from(SHORT_LEASE.as_secs()).unwrap_or(u32::MAX))
    }

    fn with_lease(seconds: u32) -> Self {
        let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        glidenfs::set_fixture_lease_seconds(seconds);
        Self(turn)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        glidenfs::set_fixture_lease_seconds(0);
    }
}

/// Filesystem types that keep nothing across a power cut (statfs `f_type`):
/// tmpfs and ramfs. The server refuses to export one with recovery on.
const MEMORY_BACKED: [u64; 2] = [0x0102_1994, 0x8584_58f6];

/// Where export roots go: the target directory's scratch space, unless that
/// is memory-backed (a recorder builds in a `/dev/shm` scratch tree), then
/// `/var/tmp`. The server's durability check is not loosened.
fn durable_base() -> Res<PathBuf> {
    let on_disk = |dir: &PathBuf| {
        std::fs::create_dir_all(dir).is_ok()
            && rustix::fs::statfs(dir)
                .is_ok_and(|fs| !MEMORY_BACKED.contains(&fs.f_type.cast_unsigned()))
    };
    [
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")),
        PathBuf::from("/var/tmp"),
    ]
    .into_iter()
    .find(on_disk)
    .ok_or_else(|| "no durable directory for the export roots".to_string())
}

/// An empty export root with its `v000` directory, wiped first. A recovery
/// root also has the identity key and epoch file a new volume starts from.
pub(crate) fn fresh_root(name: &str, recovery: bool) -> Res<PathBuf> {
    use std::os::unix::fs::OpenOptionsExt;
    let root = durable_base()?.join(name);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("v000")).map_err(|e| e.to_string())?;
    if recovery {
        let mut key = [0_u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut key))
            .map_err(|e| e.to_string())?;
        for (file, contents) in [
            (".glidenfs-key", &key[..]),
            (".glidenfs-epoch", b"GNFSNEW1"),
        ] {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join(file))
                .and_then(|mut f| f.write_all(contents).and_then(|()| f.sync_all()))
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(root)
}

/// A client incarnation: what EXCHANGE_ID names it by (RFC 8881 §18.35).
#[derive(Clone, Copy)]
pub(crate) struct Who {
    pub(crate) owner: &'static [u8],
    pub(crate) verifier: u64,
}

/// Whether a NULL call to `port` gets a reply (RFC 5531 §9), within 100 ms.
fn answers(port: u16) -> bool {
    // The record mark, then xid, CALL, RPC 2, NFS 4, NULL, and no credential
    // or verifier.
    let call: [u32; 11] = [0x8000_0028, 1, 0, 2, 100_003, 4, 0, 0, 0, 0, 0];
    let ask = || -> std::io::Result<()> {
        let mut stream = TcpStream::connect(("127.0.0.1", port))?;
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        stream.write_all(&call.map(u32::to_be_bytes).concat())?;
        stream.read_exact(&mut [0; 4])
    };
    ask().is_ok()
}

/// One running `serve_until` over `roots`, one listener each.
pub(crate) struct Server {
    roots: Vec<PathBuf>,
    recovery: bool,
    /// The peers every export admits, attested by the server itself; `None`
    /// is the fixture's one address.
    peers: Option<String>,
    ports: Vec<u16>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<std::io::Result<()>>>,
}

impl Server {
    /// Start one listener per root. `recovery` keeps the grace-period
    /// records (RFC 8881 §8.4.2.1) in the roots, so a later [`Self::restart`]
    /// is a server restart a client can reclaim across.
    pub(crate) fn start(roots: &[PathBuf], recovery: bool) -> Res<Self> {
        Self::serve(roots, recovery, None)
    }

    /// One export over `root`, with recovery, whose grant attests `peers`.
    pub(crate) fn attesting(root: PathBuf, peers: &str) -> Res<Self> {
        Self::serve(&[root], true, Some(peers.to_string()))
    }

    fn serve(roots: &[PathBuf], recovery: bool, peers: Option<String>) -> Res<Self> {
        let mut args: Vec<OsString> = Vec::new();
        if recovery {
            args.push("--recovery".into());
        }
        if peers.is_some() {
            args.push("--attested".into());
        }
        let grant = peers.as_deref().unwrap_or("127.0.0.1");
        let ports = free_ports(roots.len()).map_err(|e| e.to_string())?;
        for (root, port) in roots.iter().zip(&ports) {
            args.extend([
                "127.0.0.1".into(),
                port.to_string().into(),
                root.clone().into_os_string(),
                grant.into(),
            ]);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || glidenfs::serve_until(&args, &flag));
        let mut server = Self {
            roots: roots.to_vec(),
            recovery,
            peers,
            ports,
            stop,
            thread: Some(thread),
        };
        server.wait_until_serving()?;
        Ok(server)
    }

    /// A single export of its own.
    pub(crate) fn single(name: &str, recovery: bool) -> Res<Self> {
        Self::start(&[fresh_root(name, recovery)?], recovery)
    }

    /// Until every export answers, or the server ends. A connect alone proves
    /// nothing: a listener is bound before its volume is opened, or refused.
    /// Only a volume that serves replies.
    fn wait_until_serving(&mut self) -> Res<()> {
        for port in self.ports.clone() {
            let mut up = false;
            for _ in 0..400 {
                if self.thread.as_ref().is_some_and(JoinHandle::is_finished) {
                    // The server ended before it served: say why.
                    self.shut()?;
                    return fail("serve_until returned before it served");
                }
                if answers(port) {
                    up = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            if !up {
                return fail(format!("the export on {port} never answered"));
            }
        }
        Ok(())
    }

    /// Where a client of export `export` joins.
    pub(crate) fn boot(&self, export: usize) -> Res<Boot> {
        let (Some(port), Some(root)) = (self.ports.get(export), self.roots.get(export)) else {
            return fail(format!("no export {export}"));
        };
        Ok(Boot {
            at: Some((*port, root.clone())),
            // A restart finds what the last instance left. `fresh_root`
            // clears it before the next test.
            abandon: true,
            ..Boot::default()
        })
    }

    /// The listener of export `export`.
    pub(crate) fn port(&self, export: usize) -> Res<u16> {
        self.ports
            .get(export)
            .copied()
            .ok_or_else(|| format!("no export {export}"))
    }

    /// A client of `owner` on export `export`, with RECLAIM_COMPLETE done.
    pub(crate) fn client(&self, export: usize, owner: &[u8]) -> Res<Client> {
        Client::join(2, owner, &self.boot(export)?)
    }

    /// The client incarnation `(owner, verifier)` on the only export, as it
    /// comes back after a restart: it has sent no RECLAIM_COMPLETE yet
    /// (RFC 8881 §8.4.2.1).
    pub(crate) fn returning(&self, who: Who) -> Res<Client> {
        let boot = Boot {
            verifier: Some(who.verifier),
            reclaiming: true,
            ..self.boot(0)?
        };
        Client::join(2, who.owner, &boot)
    }

    /// The same incarnation, joining a server that has not restarted: its
    /// RECLAIM_COMPLETE is done and it has a directory.
    pub(crate) fn known(&self, who: Who) -> Res<Client> {
        let boot = Boot {
            verifier: Some(who.verifier),
            ..self.boot(0)?
        };
        Client::join(2, who.owner, &boot)
    }

    /// Stop the server and wait until every export has drained and released
    /// its root; a server that ended with an error fails the test.
    pub(crate) fn stop(mut self) -> Res<Vec<PathBuf>> {
        self.shut()?;
        Ok(std::mem::take(&mut self.roots))
    }

    fn shut(&mut self) -> Res<()> {
        self.stop.store(true, Ordering::Release);
        match self.thread.take() {
            None => Ok(()),
            Some(thread) => thread
                .join()
                .map_err(|_| "the server thread panicked".to_string())?
                .map_err(|e| format!("serve_until ended with {e}")),
        }
    }

    /// Stop and start again on the same roots, on new ports: the old
    /// instance's sessions and client IDs are gone, what it stored is not.
    pub(crate) fn restart(self) -> Res<Self> {
        let (recovery, peers) = (self.recovery, self.peers.clone());
        let roots = self.stop()?;
        Self::serve(&roots, recovery, peers)
    }

    /// [`Self::restart`] under a grant that attests `peers`.
    pub(crate) fn restart_attesting(self, peers: &str) -> Res<Self> {
        let recovery = self.recovery;
        let roots = self.stop()?;
        Self::serve(&roots, recovery, Some(peers.to_string()))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.shut();
    }
}
