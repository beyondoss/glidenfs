//! The wait for every write of the mount, before a lock is let go or a lent
//! folder given back.
//!
//! A page the kernel is writing back looks written to whoever waits for the
//! page: FUSE ends its writeback as soon as it has copied it for the request.
//! `fsync` waits for the requests, but takes the file's inode lock, which a
//! call parked for a give-back may hold. So it is done in two halves that take
//! none:
//!
//! - `syncfs` of the mount starts the writeback of every dirty page. It waits
//!   for no request. The supervisor makes it, for a worker that asks over a
//!   socket: opening the mount's folder is a request, and a worker waiting on
//!   one of its own cannot be killed, so it would never be reaped.
//! - `WritebackTmp` in `/proc/meminfo` counts the pages of every FUSE write
//!   that is not answered, queued ones too. Read as 0, after the per-CPU
//!   counts are folded, none that was begun before is out. Another FUSE file
//!   system's writes are counted with ours, which only makes the wait longer.
//!
//! The requests the supervisor's open makes (OPENDIR, RELEASEDIR) are answered
//! by the worker itself ([`Asking`], [`HANDLE`]) and go nowhere.
use crate::log;
use rustix::{
    fs::{Mode, OFlags},
    io::Errno,
};
use std::{
    io::{self, Read, Write},
    os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixListener, UnixStream},
    },
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Where a supervisor says it listens.
pub(crate) const ADDRESS: &str = "GLIDENFS_SYNCER";
/// The file handle of the folder opened to be synced: no open of a program has
/// it, so its release is known even by a successor.
pub(crate) const HANDLE: u64 = u64::MAX;
/// How often a wait that goes on is said.
const SAID: Duration = Duration::from_secs(10);

/// The mount the supervisor holds.
#[derive(Clone, Debug)]
pub(crate) struct Mounted {
    /// Where it is, an absolute path.
    pub(crate) target: PathBuf,
    /// Its `major:minor`: what is mounted over it is another.
    pub(crate) device: String,
}

/// The supervisor's end: a thread for each connection of a worker.
pub(crate) struct Syncer {
    listener: Arc<UnixListener>,
    name: String,
}

impl Syncer {
    pub(crate) fn start(mounted: Mounted) -> io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "glidenfs-syncer-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let address = SocketAddr::from_abstract_name(name.as_bytes())?;
        let listener = Arc::new(UnixListener::bind_addr(&address)?);
        let (accepting, mounted) = (Arc::clone(&listener), Arc::new(mounted));
        thread::Builder::new().spawn(move || {
            // Ends when the supervisor shuts the listener down.
            while let Ok((stream, _)) = accepting.accept() {
                let mounted = Arc::clone(&mounted);
                let served = thread::Builder::new().spawn(move || {
                    if let Err(e) = serve(&stream, &mounted) {
                        log(format_args!("a sync line ended: {e}"));
                    }
                });
                if let Err(e) = served {
                    log(format_args!("no thread syncs for a worker: {e}"));
                }
            }
        })?;
        Ok(Self { listener, name })
    }

    /// What a worker's [`ADDRESS`] is set to.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for Syncer {
    fn drop(&mut self) {
        let down = rustix::net::shutdown(&self.listener, rustix::net::Shutdown::Both);
        if let Err(e) = down {
            log(format_args!("the sync listener stays: {e}"));
        }
    }
}

/// The thread's id, then an errno for each byte asked with, 0 for none.
fn serve(mut stream: &UnixStream, mounted: &Mounted) -> io::Result<()> {
    let peer = rustix::net::sockopt::socket_peercred(stream)?;
    if peer.uid != rustix::process::getuid() {
        return Err(Errno::PERM.into());
    }
    let tid = rustix::thread::gettid().as_raw_nonzero().get();
    stream.write_all(&tid.to_ne_bytes())?;
    let mut asked = [0];
    loop {
        match stream.read_exact(&mut asked) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let errno = match start_writeback(mounted) {
            Ok(()) => 0,
            Err(e) => e.raw_os_error().unwrap_or(Errno::IO.raw_os_error()),
        };
        stream.write_all(&errno.to_ne_bytes())?;
    }
}

fn start_writeback(mounted: &Mounted) -> io::Result<()> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let root = rustix::fs::open(&mounted.target, flags, Mode::empty())?;
    let on = rustix::fs::fstat(&root)?.st_dev;
    let on = format!("{}:{}", rustix::fs::major(on), rustix::fs::minor(on));
    if on != mounted.device {
        // Another's, over ours.
        return Err(Errno::XDEV.into());
    }
    Ok(rustix::fs::syncfs(&root)?)
}

/// A worker's connection to its supervisor, made when first used.
#[derive(Default)]
pub(crate) struct Line(Option<UnixStream>);

/// The supervisor's threads that sync for this worker.
#[derive(Default)]
pub(crate) struct Asking(Mutex<Vec<u32>>);

impl Asking {
    /// Whether the caller `pid` is one of them.
    pub(crate) fn is_asking(&self, pid: u32) -> bool {
        crate::sync::lock(&self.0).contains(&pid)
    }
}

impl Line {
    /// Have the writeback of every dirty page of the mount begun. [`written`]
    /// then says when it is answered.
    pub(crate) fn write_back(&mut self, asking: &Asking) -> io::Result<()> {
        let mut stream = match self.0.take() {
            Some(stream) => stream,
            None => connect(asking)?,
        };
        stream.write_all(&[0])?;
        let mut errno = [0; 4];
        stream.read_exact(&mut errno)?;
        self.0 = Some(stream);
        match i32::from_ne_bytes(errno) {
            0 => Ok(()),
            errno => Err(io::Error::from_raw_os_error(errno)),
        }
    }
}

/// Wait until every write begun before is answered, calling `long` each time
/// another [`SAID`] has gone by. A write that failed is answered: the program
/// is told by its own `fsync` or `close`.
pub(crate) fn written(mut long: impl FnMut()) -> io::Result<()> {
    let mut pause = Duration::from_micros(100);
    let mut said = Instant::now();
    loop {
        // A count still in a CPU's own bucket would read as not there.
        std::fs::read("/proc/sys/vm/stat_refresh")?;
        let info = std::fs::read_to_string("/proc/meminfo")?;
        let out = writeback_tmp(&info).ok_or_else(|| io::Error::other("no WritebackTmp"))?;
        if out == 0 {
            return Ok(());
        }
        if said.elapsed() >= SAID {
            said = Instant::now();
            long();
        }
        thread::sleep(pause);
        pause = pause.saturating_mul(2).min(Duration::from_millis(10));
    }
}

/// The KiB of FUSE writes not answered, in the text of `/proc/meminfo`.
fn writeback_tmp(info: &str) -> Option<u64> {
    let line = info.lines().find_map(|l| l.strip_prefix("WritebackTmp:"))?;
    line.split_whitespace().next()?.parse().ok()
}

fn connect(asking: &Asking) -> io::Result<UnixStream> {
    let name = std::env::var(ADDRESS).map_err(|_| io::Error::other("no supervisor syncs"))?;
    let address = SocketAddr::from_abstract_name(name.as_bytes())?;
    let mut stream = UnixStream::connect_addr(&address)?;
    let mut tid = [0; 4];
    stream.read_exact(&mut tid)?;
    crate::sync::lock(&asking.0).push(u32::from_ne_bytes(tid));
    Ok(stream)
}
