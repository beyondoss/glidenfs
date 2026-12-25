//! The real server binary as its own process, on an export of its own.
use crate::port::free_port;
use std::{
    io::{Read, Result, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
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
}

fn start(root: &std::path::Path, port: u16, lends: bool, keeps: Option<usize>) -> Result<Child> {
    let flags: &[&str] = if lends {
        &["--recovery", "--attested", "--owners"]
    } else {
        &["--recovery"]
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_glidenfs"));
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

impl Server {
    #[allow(dead_code, reason = "the mount test lends")]
    pub(crate) fn new(name: &str) -> Result<Self> {
        Self::serving(name, false, None)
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
        let child = start(&root, port, lends, keeps)?;
        Ok(Self {
            root,
            port,
            child,
            lends,
            keeps,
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

    /// The launcher and every process under it, which is where an export is
    /// served.
    pub(crate) fn processes(&self) -> Result<Vec<u32>> {
        let mut all = vec![self.child.id()];
        let mut at = 0;
        while let Some(parent) = all.get(at) {
            for task in std::fs::read_dir(format!("/proc/{parent}/task"))? {
                let children = std::fs::read_to_string(task?.path().join("children"))?;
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
        let all = self.processes()?;
        self.child.kill()?;
        self.child.wait()?;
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
        self.child = start(&self.root, self.port, self.lends, self.keeps)?;
        Ok(())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.kill();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
