//! The real server binary as its own process, and a TCP relay that drops
//! replies, so that a request has run and its answer is lost.
use crate::port::free_port;
use glidenfs_client::nfs::{Client, Config, Cred, Error, Memory, Request, Route, Store, Unique};
use std::{
    io::{Read, Result, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub(crate) struct Server {
    root: PathBuf,
    port: u16,
    child: Child,
}

fn start(root: &std::path::Path, port: u16) -> Result<Child> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_glidenfs"))
        .args(["--recovery", "127.0.0.1", &port.to_string()])
        .arg(root)
        .arg("127.0.0.1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        if child.try_wait()?.is_some() || Instant::now() > deadline {
            return Err(std::io::Error::other("the server did not start"));
        }
        thread::sleep(Duration::from_millis(25));
    }
    Ok(child)
}

/// An empty export root with its `v000` volume.
fn fresh_root(name: &str) -> Result<PathBuf> {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("client-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("v000"))?;
    Ok(root)
}

/// The server in this process with a lease of `seconds`, which the binary
/// cannot be given.
pub(crate) struct ShortLease {
    root: PathBuf,
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}

impl ShortLease {
    pub(crate) fn new(name: &str, seconds: u32) -> Result<Self> {
        glidenfs::set_fixture_lease_seconds(seconds);
        let root = fresh_root(name)?;
        let port = free_port()?;
        let args = [
            "127.0.0.1".into(),
            port.to_string().into(),
            root.clone().into_os_string(),
            "127.0.0.1".into(),
        ];
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = thread::spawn(move || glidenfs::serve_until(&args, &flag));
        let server = Self {
            root,
            port,
            stop,
            thread: Some(thread),
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while TcpStream::connect(server.address()).is_err() {
            if Instant::now() > deadline {
                return Err(std::io::Error::other("the server did not start"));
            }
            thread::sleep(Duration::from_millis(25));
        }
        Ok(server)
    }

    pub(crate) fn address(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }
}

impl Drop for ShortLease {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        glidenfs::set_fixture_lease_seconds(0);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Server {
    pub(crate) fn new(name: &str) -> Result<Self> {
        let root = fresh_root(name)?;
        // The identity key and epoch a new volume starts from.
        let mut key = [0_u8; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
        for (file, contents) in [
            (".glidenfs-key", &key[..]),
            (".glidenfs-epoch", b"GNFSNEW1"),
        ] {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join(file))?
                .write_all(contents)?;
        }
        let port = free_port()?;
        let child = start(&root, port)?;
        Ok(Self { root, port, child })
    }

    pub(crate) fn address(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    /// SIGKILL: nothing is flushed or said.
    pub(crate) fn kill(&mut self) -> Result<()> {
        self.child.kill()?;
        self.child.wait()?;
        Ok(())
    }

    /// Serve the same volume on the same port again.
    pub(crate) fn restart(&mut self) -> Result<()> {
        self.child = start(&self.root, self.port)?;
        Ok(())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.kill();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A client of the server at `address`, as the user running the test.
pub(crate) fn client(address: SocketAddr, name: &str) -> Result<Arc<Client>> {
    let patience = Duration::from_secs(120);
    client_on(address, name, Arc::new(Memory::default()), &[], patience)
}

/// A process of the sandbox `name`, with what an earlier one left in `store`
/// and the requests it did not answer.
pub(crate) fn client_on(
    address: SocketAddr,
    name: &str,
    store: Arc<dyn Store>,
    unanswered: &[Unique],
    patience: Duration,
) -> Result<Arc<Client>> {
    let config = Config {
        route: Route {
            server: address,
            privileged_port: false,
            stall: Duration::from_secs(20),
        },
        owner: format!("{name}-{}", std::process::id()).into_bytes(),
        verifier: 1,
        slots: 8,
        patience,
        unanswered: unanswered.to_vec(),
    };
    let client = Client::connect(config, store).map_err(std::io::Error::other)?;
    Ok(Arc::new(client))
}

/// What the program's side does with a call the server puts off: ask again.
pub(crate) fn settled<T>(
    mut call: impl FnMut() -> std::result::Result<T, Error>,
) -> std::result::Result<T, Error> {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match call() {
            Err(Error::Later) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(100));
            }
            done => return done,
        }
    }
}

/// A new request of the program.
pub(crate) trait Ask {
    fn ask(&self) -> Request<'_>;
}

impl Ask for Client {
    fn ask(&self) -> Request<'_> {
        static LAST: AtomicU64 = AtomicU64::new(1000);
        self.request(Unique(LAST.fetch_add(1, Ordering::Relaxed)))
    }
}

pub(crate) fn me() -> Cred {
    Cred {
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
        groups: Vec::new(),
    }
}

/// The export's volume: PUTROOTFH gives the read-only pseudo root above it.
pub(crate) fn volume(client: &Client) -> Result<Vec<u8>> {
    let cred = me();
    let root = client.root(&cred).map_err(std::io::Error::other)?;
    let volume = client.lookup(&cred, &root.handle, b"v000");
    Ok(volume.map_err(std::io::Error::other)?.handle)
}

/// What the relay does next.
#[derive(Default)]
pub(crate) struct Faults {
    /// Replies still to drop, each with its connection.
    pub(crate) drop_replies: AtomicU32,
    /// Connections taken so far.
    pub(crate) accepted: AtomicU32,
    /// Refuse new connections.
    pub(crate) down: AtomicBool,
    /// Keep the next request back. It goes to the server, and is answered,
    /// just before the second request of another connection.
    pub(crate) hold_next: AtomicBool,
    held: Mutex<Option<Held>>,
    live: Mutex<Vec<TcpStream>>,
}

impl Faults {
    /// Cut every connection.
    pub(crate) fn cut(&self) {
        let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        for stream in live.drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

/// A request kept back, with the way to the server it was on.
struct Held {
    request: Vec<u8>,
    to: TcpStream,
    /// Set when the server says something on that way.
    answered: Arc<AtomicBool>,
}

/// Requests, from the client to the server.
fn requests(mut from: TcpStream, mut to: TcpStream, faults: &Faults, answered: Arc<AtomicBool>) {
    let mut bytes = vec![0; 1 << 16];
    let mut passed = 0_u32;
    while let Ok(n @ 1..) = from.read(&mut bytes) {
        let chunk = bytes.get(..n).unwrap_or_default();
        if faults.hold_next.swap(false, Ordering::SeqCst) {
            let held = to.try_clone().map(|to| Held {
                request: chunk.to_vec(),
                to,
                answered,
            });
            *faults.held.lock().unwrap_or_else(PoisonError::into_inner) = held.ok();
            // The way to the server stays open for the request kept back.
            return;
        }
        if passed == 1 {
            faults.deliver_held();
        }
        passed += 1;
        if to.write_all(chunk).is_err() {
            break;
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

/// Replies, from the server to the client.
fn replies(mut from: TcpStream, mut to: TcpStream, faults: &Faults, answered: &AtomicBool) {
    let mut bytes = vec![0; 1 << 16];
    while let Ok(n @ 1..) = from.read(&mut bytes) {
        answered.store(true, Ordering::SeqCst);
        let dropped = faults
            .drop_replies
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if dropped || to.write_all(bytes.get(..n).unwrap_or_default()).is_err() {
            break;
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

impl Faults {
    /// Send the request kept back and wait for the server's answer to it.
    fn deliver_held(&self) {
        let held = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(mut held) = held else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        held.answered.store(false, Ordering::SeqCst);
        if held.to.write_all(&held.request).is_ok() {
            while !held.answered.load(Ordering::SeqCst) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

/// A relay to `server` that lasts as long as the process.
pub(crate) fn relay(server: SocketAddr) -> Result<(SocketAddr, Arc<Faults>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let faults = Arc::new(Faults::default());
    let shared = Arc::clone(&faults);
    thread::spawn(move || {
        for near in listener.incoming().map_while(Result::ok) {
            if shared.down.load(Ordering::SeqCst) {
                continue;
            }
            let Ok(far) = TcpStream::connect(server) else {
                continue;
            };
            let (Ok(near2), Ok(far2), Ok(kept)) =
                (near.try_clone(), far.try_clone(), near.try_clone())
            else {
                continue;
            };
            shared.accepted.fetch_add(1, Ordering::SeqCst);
            shared
                .live
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(kept);
            let (faults, back) = (Arc::clone(&shared), Arc::clone(&shared));
            let answered = Arc::new(AtomicBool::new(false));
            let heard = Arc::clone(&answered);
            thread::spawn(move || requests(near, far, &faults, answered));
            thread::spawn(move || replies(far2, near2, &back, &heard));
        }
    });
    Ok((address, faults))
}
