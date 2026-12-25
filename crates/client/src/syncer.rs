//! The wait for every write of a file, before a lock of it is let go.
//!
//! A page the kernel is writing back looks written to `invalidate_inode_pages2`:
//! FUSE ends a page's writeback as soon as it has copied it for the request.
//! Only a system call on the file waits for the requests themselves, and the
//! one that does nothing else is `fdatasync`. A server must not make it: a
//! thread waiting on its own mount cannot be killed, so a worker that died
//! would never be reaped and its successor never started. So the supervisor
//! makes it, for a worker that asks over a socket. It is never waited for by
//! whoever starts workers.
//!
//! The requests that come of it (the mount's folder and the file opened by
//! handle, FSYNC, FLUSH, RELEASE) are answered by the worker itself
//! ([`Line::is_asking`], [`HANDLE`]) and go nowhere.
use crate::log;
use rustix::{
    fs::{Mode, OFlags},
    io::Errno,
};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::AsFd,
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixListener, UnixStream},
    },
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    thread,
    time::Duration,
};

/// Where a supervisor says it listens.
pub(crate) const ADDRESS: &str = "GLIDENFS_SYNCER";
/// The file handle of everything opened to be synced: no open of a program has
/// it, so its later requests are known even by a successor.
pub(crate) const HANDLE: u64 = u64::MAX;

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

/// The thread's id, then for each node asked about two errnos, 0 for none:
/// why it could not be synced at all, and what the sync said.
fn serve(mut stream: &UnixStream, mounted: &Mounted) -> io::Result<()> {
    let peer = rustix::net::sockopt::socket_peercred(stream)?;
    if peer.uid != rustix::process::getuid() {
        return Err(Errno::PERM.into());
    }
    let tid = rustix::thread::gettid().as_raw_nonzero().get();
    stream.write_all(&tid.to_ne_bytes())?;
    let mut node = [0; 8];
    loop {
        match stream.read_exact(&mut node) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let (opened, synced) = match open(mounted, u64::from_ne_bytes(node)) {
            Ok(file) => (0, errno(&file.sync_data())),
            Err(e) => (errno(&Err(e)), 0),
        };
        let mut reply = [0; 8];
        let both = opened.to_ne_bytes().into_iter().chain(synced.to_ne_bytes());
        reply.iter_mut().zip(both).for_each(|(to, from)| *to = from);
        stream.write_all(&reply)?;
    }
}

fn errno(result: &io::Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(e) => e.raw_os_error().unwrap_or(Errno::IO.raw_os_error()),
    }
}

/// Open `node` of the mount, whether it still has a name or not.
fn open(mounted: &Mounted, node: u64) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let root = rustix::fs::open(&mounted.target, flags, Mode::empty())?;
    let on = rustix::fs::fstat(&root)?.st_dev;
    let on = format!("{}:{}", rustix::fs::major(on), rustix::fs::minor(on));
    if on != mounted.device {
        return Err(io::Error::other("the mount is no longer at its target"));
    }
    by_handle::open(root.as_fd(), node).map(File::from)
}

/// The one call with no safe way: `open_by_handle_at`.
mod by_handle {
    #![allow(unsafe_code)]
    use std::{
        io,
        os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
    };

    /// `FILEID_INO64_GEN`, how FUSE writes a handle (`fs/fuse/inode.c`).
    const NODE_AND_GENERATION: i32 = 0x81;

    /// `struct file_handle` with FUSE's three words.
    #[repr(C)]
    struct Handle {
        bytes: u32,
        kind: i32,
        /// The node's high and low half, and its generation, always 0 here.
        words: [u32; 3],
    }

    pub(super) fn open(mount: BorrowedFd<'_>, node: u64) -> io::Result<OwnedFd> {
        let half = |of: u64| u32::try_from(of & u64::from(u32::MAX)).unwrap_or_default();
        let mut handle = Handle {
            bytes: 12,
            kind: NODE_AND_GENERATION,
            words: [half(node >> 32), half(node), 0],
        };
        let flags = libc::O_RDONLY | libc::O_CLOEXEC;
        // SAFETY: `handle` is a `struct file_handle` whose `handle_bytes` is
        // the length of the bytes after its header, alive for the call.
        let fd =
            unsafe { libc::open_by_handle_at(mount.as_raw_fd(), (&raw mut handle).cast(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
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
    /// Return once every write of `node` made or begun before is answered, or
    /// after `limit`. `Err`: that is not known. A write that failed is answered: the program
    /// is told by its own `fsync` or `close`.
    pub(crate) fn sync(
        &mut self,
        asking: &Asking,
        node: u64,
        limit: Option<Duration>,
    ) -> io::Result<()> {
        let mut stream = match self.0.take() {
            Some(stream) => stream,
            None => connect(asking)?,
        };
        stream.set_read_timeout(limit)?;
        stream.write_all(&node.to_ne_bytes())?;
        let mut reply = [0; 8];
        stream.read_exact(&mut reply)?;
        self.0 = Some(stream);
        let word = |half: Option<&[u8; 4]>| half.map_or(0, |h| i32::from_ne_bytes(*h));
        let opened = word(reply.first_chunk());
        if opened != 0 {
            return Err(io::Error::from_raw_os_error(opened));
        }
        let synced = word(reply.last_chunk());
        if synced != 0 {
            let e = io::Error::from_raw_os_error(synced);
            log(format_args!("a write of {node} under a lock failed: {e}"));
        }
        Ok(())
    }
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
