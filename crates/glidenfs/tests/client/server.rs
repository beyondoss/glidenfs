//! The real server binary as its own process, on an export of its own.
use crate::port::free_port;
use std::{
    io::{Read, Result, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// The ids a lending server's volume has, as a confined one has its window.
pub(crate) const IDS: u32 = 1 << 16;

pub(crate) struct Server {
    root: PathBuf,
    port: u16,
    child: Child,
    lends: bool,
    /// Fewer deleted files kept for an owner, when a test says so.
    keeps: Option<usize>,
    /// What the server is started through.
    launcher: &'static [&'static str],
}

/// Start the server as one of group 1000 with no `CAP_FSETID`, as a confined
/// server is: its file system then takes set-id bits on a write.
const NO_FSETID: &[&str] = &[
    "setpriv",
    "--groups=1000",
    "--inh-caps=-fsetid",
    "--bounding-set=-fsetid",
];

/// The most bytes a file of [`Server::file_limited`] holds.
#[allow(dead_code, reason = "not every test fills a file")]
pub(crate) const FILE_LIMIT: u64 = 1 << 20;
const FILE_LIMITED: &[&str] = &["prlimit", "--fsize=1048576", "--"];

fn start(
    root: &std::path::Path,
    port: u16,
    lends: bool,
    keeps: Option<usize>,
    launcher: &[&str],
) -> Result<Child> {
    let flags: &[&str] = if lends {
        &["--recovery", "--attested", "--owners"]
    } else {
        &["--recovery"]
    };
    let server = env!("CARGO_BIN_EXE_glidenfs");
    let mut command = match launcher {
        [first, rest @ ..] => {
            let mut command = Command::new(first);
            command.args(rest).arg(server);
            command
        }
        [] => Command::new(server),
    };
    // A folder is lent only where ids are taken as claimed.
    if lends {
        command.env("GLIDENFS_FIXTURE_AS_CLAIMED", "1");
        command.env("GLIDENFS_FIXTURE_IDS", IDS.to_string());
    }
    if let Some(keeps) = keeps {
        command.env("GLIDENFS_FIXTURE_KEPT", keeps.to_string());
    }
    let mut child = command
        .args(flags)
        .args(["127.0.0.1", &port.to_string()])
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
pub(crate) fn fresh_root(name: &str) -> Result<PathBuf> {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("client-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("v000"))?;
    Ok(root)
}

/// The identity key and epoch a new volume starts from.
pub(crate) fn provision(root: &std::path::Path) -> Result<()> {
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
    Ok(())
}

impl Server {
    /// Stop the process where it is, or let it go on: its connections stay
    /// open and nothing answers on them.
    #[allow(dead_code, reason = "only `mounts.rs` freezes a server")]
    pub(crate) fn freeze(&self, frozen: bool) -> Result<()> {
        let signal = if frozen { "-STOP" } else { "-CONT" };
        let done = Command::new("kill")
            .args([signal, &self.child.id().to_string()])
            .status()?;
        done.success()
            .then_some(())
            .ok_or_else(|| std::io::Error::other("kill failed"))
    }

    #[allow(dead_code, reason = "the mount test lends")]
    pub(crate) fn new(name: &str) -> Result<Self> {
        Self::serving(name, false, None)
    }

    /// [`Server::new`] without `CAP_FSETID`. Needs root.
    #[allow(dead_code, reason = "only the mount test needs it")]
    pub(crate) fn without_fsetid(name: &str) -> Result<Self> {
        Self::launched(fresh_root(name)?, false, None, NO_FSETID)
    }

    /// A server that can grow no file past [`FILE_LIMIT`]: a write that
    /// crosses it is taken in part and then refused, as on a full disk.
    #[allow(dead_code, reason = "not every test fills a file")]
    pub(crate) fn file_limited(name: &str) -> Result<Self> {
        Self::launched(fresh_root(name)?, false, None, FILE_LIMITED)
    }

    /// A server that lends folders.
    #[allow(dead_code, reason = "the tests of the plain protocol lend none")]
    pub(crate) fn lending(name: &str) -> Result<Self> {
        Self::serving(name, true, None)
    }

    /// A lending server that keeps at most `keeps` deleted files for an owner.
    #[allow(dead_code, reason = "only the lent test fills it")]
    pub(crate) fn lending_keeping(name: &str, keeps: usize) -> Result<Self> {
        Self::serving(name, true, Some(keeps))
    }

    fn serving(name: &str, lends: bool, keeps: Option<usize>) -> Result<Self> {
        Self::at_keeping(fresh_root(name)?, lends, keeps)
    }

    /// A server on `root`, which holds only an empty `v000`.
    #[allow(dead_code, reason = "the lent test serves a small volume")]
    pub(crate) fn at(root: PathBuf, lends: bool) -> Result<Self> {
        Self::at_keeping(root, lends, None)
    }

    fn at_keeping(root: PathBuf, lends: bool, keeps: Option<usize>) -> Result<Self> {
        Self::launched(root, lends, keeps, &[])
    }

    fn launched(
        root: PathBuf,
        lends: bool,
        keeps: Option<usize>,
        launcher: &'static [&'static str],
    ) -> Result<Self> {
        provision(&root)?;
        let port = free_port()?;
        let child = start(&root, port, lends, keeps, launcher)?;
        Ok(Self {
            root,
            port,
            child,
            lends,
            keeps,
            launcher,
        })
    }

    /// The export's directory on the server's disk.
    #[allow(dead_code, reason = "the mount test asks the disk")]
    pub(crate) fn root(&self) -> &std::path::Path {
        &self.root
    }

    pub(crate) fn address(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    #[allow(dead_code, reason = "the lent test stops it")]
    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }

    /// The server and every process under it: it is to be alone.
    pub(crate) fn processes(&self) -> Result<Vec<u32>> {
        let mut all = vec![self.child.id()];
        let mut at = 0;
        while let Some(parent) = all.get(at) {
            let tasks = match std::fs::read_dir(format!("/proc/{parent}/task")) {
                Err(e) if ended(&e) => None,
                tasks => Some(tasks?),
            };
            for task in tasks.into_iter().flatten() {
                // A server's threads come and go while they are listed.
                let children = match std::fs::read_to_string(task?.path().join("children")) {
                    Err(e) if ended(&e) => continue,
                    children => children?,
                };
                all.extend(
                    children
                        .split_whitespace()
                        .filter_map(|c| c.parse::<u32>().ok()),
                );
            }
            at += 1;
        }
        Ok(all)
    }

    /// SIGKILL: nothing is flushed or said. No process of it is left to
    /// serve.
    pub(crate) fn kill(&mut self) -> Result<()> {
        // Listed while the tree still stands, and judged only after the kill:
        // no failure here may leave the server running.
        let all = self.processes();
        self.child.kill()?;
        self.child.wait()?;
        let all = all?;
        let gone = |pid: &u32| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .map_or(true, |stat| stat.contains(") Z "))
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !all.iter().all(gone) {
            if Instant::now() > deadline {
                return Err(std::io::Error::other(
                    "a server process outlived its launcher",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    /// Serve the same volume on the same port again.
    pub(crate) fn restart(&mut self) -> Result<()> {
        self.child = start(&self.root, self.port, self.lends, self.keeps, self.launcher)?;
        Ok(())
    }
}

/// The thread or process asked about is gone.
fn ended(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
        || error.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error())
}

// Runs when a test panics too: no server outlives its test.
impl Drop for Server {
    fn drop(&mut self) {
        let killed = self.kill();
        let _ = std::fs::remove_dir_all(&self.root);
        // A second panic would abort the binary and drop no other server.
        assert!(
            thread::panicking() || killed.is_ok(),
            "a server was left running: {killed:?}"
        );
    }
}

/// One [`ShortLease`] at a time: the lease is the whole process's, and the
/// first to end would give the other its 90 s back.
static SHORTENED: Mutex<()> = Mutex::new(());

/// The server in this process with a lease of `seconds`, which the binary
/// cannot be given.
#[allow(dead_code, reason = "not every test shortens a lease")]
pub(crate) struct ShortLease {
    root: PathBuf,
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<Result<()>>>,
    /// Let go last, once the lease is the real one again.
    _alone: MutexGuard<'static, ()>,
}

#[allow(dead_code, reason = "not every test shortens a lease")]
impl ShortLease {
    pub(crate) fn new(name: &str, seconds: u32) -> Result<Self> {
        let alone = SHORTENED.lock().unwrap_or_else(PoisonError::into_inner);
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
            _alone: alone,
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

    /// The export's directory on the server's disk.
    pub(crate) fn root(&self) -> &std::path::Path {
        &self.root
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
