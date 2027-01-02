//! The kernel's side of a FUSE mount, for programs of the world: a message socket stands for `/dev/fuse`, whose reads and writes are whole
//! messages too. Nothing is cached, so every call of a program is a request (`fuse.h`, 7.31).

use glidenfs_client::fuse::Call;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType};
use std::cell::Cell;
use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const LOOKUP: u32 = 1;
const GETATTR: u32 = 3;
const SETATTR: u32 = 4;
const READLINK: u32 = 5;
const SYMLINK: u32 = 6;
const MKNOD: u32 = 8;
const MKDIR: u32 = 9;
const UNLINK: u32 = 10;
const RMDIR: u32 = 11;
const RENAME: u32 = 12;
const LINK: u32 = 13;
const OPEN: u32 = 14;
const READ: u32 = 15;
const WRITE: u32 = 16;
const STATFS: u32 = 17;
const RELEASE: u32 = 18;
const FSYNC: u32 = 20;
const FLUSH: u32 = 25;
const OPENDIR: u32 = 27;
const READDIR: u32 = 28;
const RELEASEDIR: u32 = 29;
const FSYNCDIR: u32 = 30;
const GETLK: u32 = 31;
const SETLK: u32 = 32;
const SETLKW: u32 = 33;
const CREATE: u32 = 35;
const INTERRUPT: u32 = 36;
pub(crate) const ROOT: u64 = 1;

/// Longer than any fault and what follows it takes. A program would wait for ever; the world does not.
const PATIENCE: Duration = Duration::from_secs(600);
/// No answer came: no error number.
pub(crate) const NEVER: i32 = i32::MIN;
/// The machine went down, and who asked with it: no error number either.
pub(crate) const DIED: i32 = i32::MIN + 1;

thread_local! {
    /// The `unique` of each request this thread has sent since [`sent`].
    static SENT: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The requests this thread has sent since the last time.
pub(crate) fn sent() -> Vec<u64> {
    SENT.take()
}

/// Who makes a call: what the kernel puts in a request's header.
#[derive(Clone, Copy, Default)]
pub(crate) struct Who {
    pub(crate) uid: u32,
    /// 0: a process that cannot be looked at.
    pub(crate) pid: u32,
}

thread_local! {
    /// Who the calls of this thread are made by; its group has the number of its user.
    static WHO: Cell<Who> = const { Cell::new(Who { uid: 0, pid: 0 }) };
}

/// From now on this thread's calls are made by `who`.
pub(crate) fn act_as(who: Who) {
    WHO.set(who);
}

/// `FUSE_LK_FLOCK`, `FUSE_RELEASE_FLOCK_UNLOCK`.
const LOCK_FLOCK: u32 = 1;
const FLOCK_UNLOCK: u32 = 2;
/// `FATTR_MODE`, `FATTR_UID`, `FATTR_GID`, `FATTR_SIZE`, `FATTR_MTIME`, `FATTR_FH`.
pub(crate) const SET_MODE: u32 = 1;
pub(crate) const SET_UID: u32 = 1 << 1;
pub(crate) const SET_GID: u32 = 1 << 2;
const SET_SIZE: u32 = 1 << 3;
pub(crate) const SET_MTIME: u32 = 1 << 5;
const SET_HANDLE: u32 = 1 << 6;

/// What a SETATTR changes.
#[derive(Default)]
pub(crate) struct Setattr {
    pub(crate) valid: u32,
    pub(crate) handle: u64,
    pub(crate) size: u64,
    pub(crate) mtime: u64,
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// What a LOOKUP names.
#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub(crate) node: u64,
    pub(crate) generation: u64,
    pub(crate) mode: u32,
}

/// What `stat` says.
pub(crate) struct Attr {
    pub(crate) size: u64,
    pub(crate) sectors: u64,
    pub(crate) mode: u32,
    pub(crate) links: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// The act that sends each request the client serves, or why no act does. A new request does not compile until it is here.
fn sent_by(call: &Call<'_>) -> Result<&'static str, &'static str> {
    match call {
        Call::Lookup { .. } => Ok("every act on a name; ByHandle"),
        Call::Getattr { .. } => Ok("Stat, Size"),
        Call::Setattr { .. } => Ok("Resize, Set"),
        Call::Readlink => Ok("Readlink"),
        Call::Symlink { .. } => Ok("Symlink, Refused"),
        Call::Mknod { .. } => Ok("Mknod, Refused"),
        Call::Mkdir { .. } => Ok("Fold, Burst, Refused"),
        Call::Unlink { .. } => Ok("Unlink, Burst"),
        Call::Rmdir { .. } => Ok("Fold, Burst"),
        Call::Rename { .. } => Ok("Rename, Fold, Refused"),
        Call::Link { .. } => Ok("Link, Refused"),
        Call::Open { .. } => Ok("Open, List, FsyncFolder"),
        Call::Create { .. } => Ok("Open, Burst, Refused"),
        Call::Read { .. } => Ok("Read"),
        Call::Write { .. } => Ok("Write, WriteFar, WriteLong"),
        Call::Readdir { .. } => Ok("List"),
        Call::Release { .. } => Ok("Close"),
        Call::Flush { .. } => Ok("Close"),
        Call::Fsync { .. } => Ok("Fsync, FsyncFolder"),
        Call::Statfs => Ok("Statfs"),
        Call::Getlk { .. } => Ok("TestLock"),
        Call::Setlk { .. } => Ok("Lock, Unlock"),
        Call::Interrupt { .. } => Ok("Signal"),
        Call::Forget { .. } | Call::BatchForget { .. } => Err("the stand-in forgets nothing until it has a memory"),
        Call::Setxattr { .. } | Call::Getxattr { .. } | Call::Listxattr { .. } | Call::Removexattr { .. } => {
            Err("the volume keeps no extended attributes of programs")
        }
        Call::Fallocate { .. } | Call::Lseek { .. } => Err("not offered, or one run of data that no state is behind"),
        Call::CopyFileRange { .. } => Err("not offered"),
        Call::Destroy => Err("no story unmounts"),
    }
}

/// The bytes of an answer, or its error number.
pub(crate) type Answer = Result<Vec<u8>, i32>;

pub(crate) struct Kernel {
    device: OwnedFd,
    next: AtomicU64,
    /// None: the machine is down.
    waiting: Mutex<Option<HashMap<u64, Sender<Answer>>>>,
    /// The last request of each process, which a signal to it is of.
    last: Mutex<HashMap<u32, u64>>,
}

/// An open file.
#[derive(Clone, Copy)]
pub(crate) struct Handle {
    pub(crate) node: u64,
    /// The node's, if a CREATE made this.
    pub(crate) generation: u64,
    handle: u64,
    flags: i32,
}

impl Handle {
    pub(crate) fn appends(self) -> bool {
        self.flags & libc::O_APPEND != 0
    }
}

fn long(bytes: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

impl Kernel {
    /// The kernel's side, and the device as the client reads it.
    pub(crate) fn new(at: &str) -> std::io::Result<(Arc<Self>, OwnedFd)> {
        let socket = || rustix::net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None);
        let (listener, client, address) = (socket()?, socket()?, SocketAddrUnix::new(at)?);
        rustix::net::bind(&listener, &address)?;
        rustix::net::listen(&listener, 1)?;
        rustix::net::connect(&client, &address)?;
        let device = rustix::net::accept_with(&listener, SocketFlags::CLOEXEC)?;
        let kernel = Arc::new(Self { device, next: AtomicU64::new(2), waiting: Mutex::new(Some(HashMap::new())), last: Mutex::default() });
        let hearing = Arc::clone(&kernel);
        std::thread::spawn(move || hearing.hear());
        Ok((kernel, client))
    }

    fn hear(&self) {
        let mut message = vec![0; (1 << 20) + 4096];
        loop {
            let n = match rustix::net::recv(&self.device, message.as_mut_slice(), RecvFlags::empty()) {
                Ok((n, _)) => n,
                Err(_) if self.is_down() => return,
                Err(e) => panic!("the device: {e}"),
            };
            if n == 0 {
                return;
            }
            assert!(n >= 16 && u32::from_ne_bytes(message[..4].try_into().expect("four")) as usize == n, "a reply of {n} bytes says another length");
            let error = i32::from_ne_bytes(message[4..8].try_into().expect("four"));
            let unique = long(&message, 8);
            // Unique 0 is a notice: there is no cache here to forget anything of.
            if unique == 0 {
                continue;
            }
            // An interrupt that overtook its request: sent again while that one waits (`fuse_dev_do_write`).
            if unique & 1 != 0 {
                let target = unique & !1;
                let waits = self.waiting.lock().expect("no panic").as_ref().is_some_and(|w| w.contains_key(&target));
                if error == -libc::EAGAIN && waits {
                    self.interrupt(target);
                }
                continue;
            }
            // One that was answered before its process died may be answered again.
            if let Some(waiting) = self.waiting.lock().expect("no panic").as_mut().and_then(|w| w.remove(&unique)) {
                drop(waiting.send(if error == 0 { Ok(message[16..n].to_vec()) } else { Err(-error) }));
            }
        }
    }

    /// How many requests the client has not answered.
    pub(crate) fn unanswered(&self) -> usize {
        self.waiting.lock().expect("no panic").as_ref().map_or(0, HashMap::len)
    }

    /// The machine goes down: nobody hears an answer any more.
    pub(crate) fn go_down(&self) {
        self.waiting.lock().expect("no panic").take();
    }

    pub(crate) fn is_down(&self) -> bool {
        self.waiting.lock().expect("no panic").is_none()
    }

    /// Send a request. Its answer comes whenever it does.
    pub(crate) fn send(&self, opcode: u32, node: u64, body: &[&[u8]]) -> Receiver<Answer> {
        let unique = self.next.fetch_add(2, Ordering::Relaxed);
        SENT.with_borrow_mut(|s| s.push(unique));
        let (tell, told) = channel();
        match self.waiting.lock().expect("no panic").as_mut() {
            Some(waiting) => drop(waiting.insert(unique, tell)),
            None => return told,
        }
        let body = body.concat();
        let sent = Call::read(opcode, &body).map(|call| sent_by(&call));
        assert!(matches!(sent, Some(Ok(_))), "request {opcode} as the client reads it: {sent:?}");
        let who = WHO.get();
        if who.pid != 0 {
            self.last.lock().expect("no panic").insert(who.pid, unique);
        }
        self.frame(opcode, unique, node, who, &body);
        told
    }

    fn frame(&self, opcode: u32, unique: u64, node: u64, who: Who, body: &[u8]) {
        let len = 40 + body.len();
        let mut message = Vec::with_capacity(len);
        message.extend((len as u32).to_ne_bytes());
        message.extend(opcode.to_ne_bytes());
        message.extend(unique.to_ne_bytes());
        message.extend(node.to_ne_bytes());
        message.extend(words(&[who.uid, who.uid, who.pid, 0]));
        message.extend(body);
        let sent = rustix::net::send(&self.device, &message, SendFlags::NOSIGNAL);
        assert!(sent.is_ok() || self.is_down(), "the device: {sent:?}");
    }

    fn interrupt(&self, target: u64) {
        self.frame(INTERRUPT, target | 1, 0, Who::default(), &target.to_ne_bytes());
    }

    /// A signal to the process `pid`: the kernel says so of the request it waits in, if it has one out.
    pub(crate) fn signal(&self, pid: u32) {
        let last = self.last.lock().expect("no panic").get(&pid).copied();
        let waits = |at: &u64| self.waiting.lock().expect("no panic").as_ref().is_some_and(|w| w.contains_key(at));
        if let Some(target) = last.filter(waits) {
            self.interrupt(target);
        }
    }

    fn ask(&self, opcode: u32, node: u64, body: &[&[u8]]) -> Answer {
        self.send(opcode, node, body).recv_timeout(PATIENCE).unwrap_or_else(|e| match e {
            RecvTimeoutError::Timeout => Err(NEVER),
            RecvTimeoutError::Disconnected => Err(DIED),
        })
    }

    /// `struct fuse_entry_out`.
    pub(crate) fn entry(&self, folder: u64, name: &str) -> Result<Entry, i32> {
        let a = self.ask(LOOKUP, folder, &[name.as_bytes(), &[0]])?;
        // Node 0 is a name that is not there, which the kernel may remember.
        match long(&a, 0) {
            0 => Err(libc::ENOENT),
            node => Ok(Entry { node, generation: long(&a, 8), mode: word(&a, 100) }),
        }
    }

    pub(crate) fn lookup(&self, folder: u64, name: &str) -> Result<u64, i32> {
        self.entry(folder, name).map(|e| e.node)
    }

    pub(crate) fn symlink(&self, folder: u64, name: &str, target: &str) -> Result<(), i32> {
        self.ask(SYMLINK, folder, &[name.as_bytes(), &[0], target.as_bytes(), &[0]]).map(drop)
    }

    pub(crate) fn readlink(&self, node: u64) -> Answer {
        self.ask(READLINK, node, &[])
    }

    pub(crate) fn mknod(&self, folder: u64, name: &str, mode: u32, device: u32) -> Result<(), i32> {
        self.ask(MKNOD, folder, &[&words(&[mode, device, 0, 0]), name.as_bytes(), &[0]]).map(drop)
    }

    pub(crate) fn statfs(&self) -> Result<(), i32> {
        self.ask(STATFS, ROOT, &[]).map(drop)
    }

    /// `opendir`, `fsync` and `closedir`.
    pub(crate) fn fsync_folder(&self, folder: u64) -> Result<(), i32> {
        let handle = long(&self.ask(OPENDIR, folder, &[&words(&[0, 0])])?, 0);
        let synced = self.ask(FSYNCDIR, folder, &[&longs(&[handle, 0])]).map(drop);
        self.ask(RELEASEDIR, folder, &[&longs(&[handle]), &words(&[0, 0]), &longs(&[0])])?;
        synced
    }

    pub(crate) fn mkdir(&self, folder: u64, name: &str) -> Result<u64, i32> {
        self.ask(MKDIR, folder, &[&words(&[0o755, 0]), name.as_bytes(), &[0]]).map(|a| long(&a, 0))
    }

    /// `flags`: `O_APPEND`, `O_EXCL`.
    pub(crate) fn create(&self, folder: u64, name: &str, flags: i32) -> Result<Handle, i32> {
        let flags = flags | libc::O_RDWR | libc::O_CREAT;
        self.ask(CREATE, folder, &[&words(&[flags as u32, 0o100_600, 0, 0]), name.as_bytes(), &[0]]).map(|a| Handle {
            node: long(&a, 0),
            generation: long(&a, 8),
            handle: long(&a, 128),
            flags: flags & libc::O_APPEND | libc::O_RDWR,
        })
    }

    pub(crate) fn open(&self, node: u64, flags: i32) -> Result<Handle, i32> {
        let flags = flags | libc::O_RDWR;
        self.ask(OPEN, node, &[&words(&[flags as u32, 0])]).map(|a| Handle { node, generation: 0, handle: long(&a, 0), flags })
    }

    /// `fuse_read_in` and `fuse_write_in`.
    fn io(&self, opcode: u32, h: Handle, at: u64, len: u32, data: &[u8]) -> Answer {
        // Then flags and the lock's owner, the open's flags, padding.
        self.ask(opcode, h.node, &[&longs(&[h.handle, at]), &words(&[len, 0, 0, 0, h.flags as u32, 0]), data])
    }

    pub(crate) fn read(&self, h: Handle, at: u64, len: u32) -> Answer {
        self.io(READ, h, at, len, &[])
    }

    pub(crate) fn write(&self, h: Handle, at: u64, data: &[u8]) -> Result<u32, i32> {
        self.io(WRITE, h, at, data.len() as u32, data).map(|a| u32::from_ne_bytes(a[..4].try_into().expect("four")))
    }

    pub(crate) fn fsync(&self, h: Handle) -> Result<(), i32> {
        self.ask(FSYNC, h.node, &[&longs(&[h.handle, 0])]).map(drop)
    }

    /// Asked by the open if there is one (`struct fuse_attr_out`).
    pub(crate) fn stat(&self, node: u64, h: Option<Handle>) -> Result<Attr, i32> {
        let a = self.ask(GETATTR, node, &[&words(&[u32::from(h.is_some()), 0]), &longs(&[h.map_or(0, |h| h.handle)])])?;
        Ok(Attr {
            size: long(&a, 24),
            sectors: long(&a, 32),
            mode: word(&a, 76),
            links: word(&a, 80),
            uid: word(&a, 84),
            gid: word(&a, 88),
        })
    }

    pub(crate) fn resize(&self, h: Handle, len: u64) -> Result<(), i32> {
        self.setattr(h.node, &Setattr { valid: SET_SIZE | SET_HANDLE, handle: h.handle, size: len, ..Setattr::default() })
    }

    /// `struct fuse_setattr_in`.
    pub(crate) fn setattr(&self, node: u64, set: &Setattr) -> Result<(), i32> {
        // The handle, the size, no lock owner, no access time, the times of the change.
        let first = longs(&[set.handle, set.size, 0, 0, set.mtime, 0]);
        let rest = words(&[0, 0, 0, set.mode, 0, set.uid, set.gid, 0]);
        self.ask(SETATTR, node, &[&words(&[set.valid, 0]), &first, &rest]).map(drop)
    }

    /// A lock of the bytes `from..=to` (`F_RDLCK` 0, `F_WRLCK` 1, `F_UNLCK` 2) for `owner`, by `flock` or by `fcntl`.
    pub(crate) fn lock(&self, h: Handle, owner: u64, (from, to): (u64, u64), kind: u32, wait: bool, flock: bool) -> Result<(), i32> {
        let opcode = if wait { SETLKW } else { SETLK };
        let flags = if flock { LOCK_FLOCK } else { 0 };
        self.ask(opcode, h.node, &[&longs(&[h.handle, owner, from, to]), &words(&[kind, WHO.get().pid, flags, 0])]).map(drop)
    }

    /// `F_GETLK`: the lock in the way, as its first and last byte, whether it is exclusive and its process.
    pub(crate) fn getlk(&self, h: Handle, owner: u64, (from, to): (u64, u64), kind: u32) -> Result<Option<(u64, u64, bool, u32)>, i32> {
        let a = self.ask(GETLK, h.node, &[&longs(&[h.handle, owner, from, to]), &words(&[kind, WHO.get().pid, 0, 0])])?;
        let found = word(&a, 16);
        Ok((found != 2).then(|| (long(&a, 0), long(&a, 8), found == 1, word(&a, 20))))
    }

    pub(crate) fn unlink(&self, folder: u64, name: &str) -> Result<(), i32> {
        self.ask(UNLINK, folder, &[name.as_bytes(), &[0]]).map(drop)
    }

    pub(crate) fn rmdir(&self, folder: u64, name: &str) -> Result<(), i32> {
        self.ask(RMDIR, folder, &[name.as_bytes(), &[0]]).map(drop)
    }

    pub(crate) fn rename(&self, folder: u64, name: &str, to: u64, new: &str) -> Result<(), i32> {
        self.ask(RENAME, folder, &[&longs(&[to]), name.as_bytes(), &[0], new.as_bytes(), &[0]]).map(drop)
    }

    pub(crate) fn link(&self, node: u64, folder: u64, name: &str) -> Result<(), i32> {
        self.ask(LINK, folder, &[&longs(&[node]), name.as_bytes(), &[0]]).map(drop)
    }

    pub(crate) fn list(&self, folder: u64) -> Result<Vec<String>, i32> {
        let handle = long(&self.ask(OPENDIR, folder, &[&words(&[0, 0])])?, 0);
        let (mut names, mut at) = (Vec::new(), 0);
        loop {
            let some = self.ask(READDIR, folder, &[&longs(&[handle, at]), &words(&[4096, 0, 0, 0, 0, 0])])?;
            let mut rest = &some[..];
            if rest.is_empty() {
                break;
            }
            while !rest.is_empty() {
                at = long(rest, 8);
                let len = u32::from_ne_bytes(rest[16..20].try_into().expect("four")) as usize;
                names.push(String::from_utf8_lossy(&rest[24..24 + len]).into_owned());
                rest = &rest[(24 + len).next_multiple_of(8)..];
            }
        }
        self.ask(RELEASEDIR, folder, &[&longs(&[handle]), &words(&[0, 0]), &longs(&[0])])?;
        Ok(names)
    }

    pub(crate) fn flush(&self, h: Handle, owner: u64) -> Result<(), i32> {
        self.ask(FLUSH, h.node, &[&longs(&[h.handle, 0, owner])]).map(drop)
    }

    /// `flocked`: the owner of the `flock` that ends with this open.
    pub(crate) fn release(&self, h: Handle, flocked: Option<u64>) -> Result<(), i32> {
        let flags = if flocked.is_some() { FLOCK_UNLOCK } else { 0 };
        self.ask(RELEASE, h.node, &[&longs(&[h.handle]), &words(&[h.flags as u32, flags]), &longs(&[flocked.unwrap_or(0)])]).map(drop)
    }
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn words(all: &[u32]) -> Vec<u8> {
    all.iter().flat_map(|w| w.to_ne_bytes()).collect()
}

fn longs(all: &[u64]) -> Vec<u8> {
    all.iter().flat_map(|w| w.to_ne_bytes()).collect()
}
