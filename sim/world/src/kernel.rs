//! The kernel's side of a FUSE mount, for programs of the world: a message socket stands for `/dev/fuse`, whose reads and writes are whole
//! messages too. Nothing is cached, so every call of a program is a request (`fuse.h`, 7.31).

use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType};
use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const LOOKUP: u32 = 1;
const GETATTR: u32 = 3;
const SETATTR: u32 = 4;
const MKDIR: u32 = 9;
const UNLINK: u32 = 10;
const RMDIR: u32 = 11;
const RENAME: u32 = 12;
const LINK: u32 = 13;
const OPEN: u32 = 14;
const READ: u32 = 15;
const WRITE: u32 = 16;
const RELEASE: u32 = 18;
const FSYNC: u32 = 20;
const FLUSH: u32 = 25;
const OPENDIR: u32 = 27;
const READDIR: u32 = 28;
const RELEASEDIR: u32 = 29;
const SETLK: u32 = 32;
const SETLKW: u32 = 33;
const CREATE: u32 = 35;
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

/// The bytes of an answer, or its error number.
pub(crate) type Answer = Result<Vec<u8>, i32>;

pub(crate) struct Kernel {
    device: OwnedFd,
    next: AtomicU64,
    /// None: the machine is down.
    waiting: Mutex<Option<HashMap<u64, Sender<Answer>>>>,
}

/// An open file.
#[derive(Clone, Copy)]
pub(crate) struct Handle {
    pub(crate) node: u64,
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
        let kernel = Arc::new(Self { device, next: AtomicU64::new(2), waiting: Mutex::new(Some(HashMap::new())) });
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
        let len = 40 + body.iter().map(|b| b.len()).sum::<usize>();
        let mut message = Vec::with_capacity(len);
        message.extend((len as u32).to_ne_bytes());
        message.extend(opcode.to_ne_bytes());
        message.extend(unique.to_ne_bytes());
        message.extend(node.to_ne_bytes());
        // Root, whose process cannot be looked at.
        message.extend([0; 16]);
        body.iter().for_each(|b| message.extend(*b));
        let sent = rustix::net::send(&self.device, &message, SendFlags::NOSIGNAL);
        assert!(sent.is_ok() || self.is_down(), "the device: {sent:?}");
        told
    }

    fn ask(&self, opcode: u32, node: u64, body: &[&[u8]]) -> Answer {
        self.send(opcode, node, body).recv_timeout(PATIENCE).unwrap_or_else(|e| match e {
            RecvTimeoutError::Timeout => Err(NEVER),
            RecvTimeoutError::Disconnected => Err(DIED),
        })
    }

    pub(crate) fn lookup(&self, folder: u64, name: &str) -> Result<u64, i32> {
        // Node 0 is a name that is not there, which the kernel may remember.
        match self.ask(LOOKUP, folder, &[name.as_bytes(), &[0]]).map(|a| long(&a, 0)) {
            Ok(0) => Err(libc::ENOENT),
            found => found,
        }
    }

    pub(crate) fn mkdir(&self, folder: u64, name: &str) -> Result<u64, i32> {
        self.ask(MKDIR, folder, &[&words(&[0o755, 0]), name.as_bytes(), &[0]]).map(|a| long(&a, 0))
    }

    /// `flags`: `O_APPEND`, `O_EXCL`.
    pub(crate) fn create(&self, folder: u64, name: &str, flags: i32) -> Result<Handle, i32> {
        let flags = flags | libc::O_RDWR | libc::O_CREAT;
        self.ask(CREATE, folder, &[&words(&[flags as u32, 0o100_600, 0, 0]), name.as_bytes(), &[0]]).map(|a| Handle {
            node: long(&a, 0),
            handle: long(&a, 128),
            flags: flags & libc::O_APPEND | libc::O_RDWR,
        })
    }

    pub(crate) fn open(&self, node: u64, flags: i32) -> Result<Handle, i32> {
        let flags = flags | libc::O_RDWR;
        self.ask(OPEN, node, &[&words(&[flags as u32, 0])]).map(|a| Handle { node, handle: long(&a, 0), flags })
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

    /// Length and number of names, asked by the open if there is one.
    pub(crate) fn stat(&self, node: u64, h: Option<Handle>) -> Result<(u64, u32), i32> {
        let a = self.ask(GETATTR, node, &[&words(&[u32::from(h.is_some()), 0]), &longs(&[h.map_or(0, |h| h.handle)])])?;
        Ok((long(&a, 24), u32::from_ne_bytes(a[80..84].try_into().expect("four"))))
    }

    pub(crate) fn resize(&self, h: Handle, len: u64) -> Result<(), i32> {
        // `FATTR_SIZE` and `FATTR_FH`; then no owner, no times, no mode.
        self.ask(SETATTR, h.node, &[&words(&[1 << 3 | 1 << 6, 0]), &longs(&[h.handle, len, 0, 0, 0, 0]), &words(&[0; 8])]).map(drop)
    }

    /// A record lock of the bytes `from..=to` (`F_RDLCK` 0, `F_WRLCK` 1, `F_UNLCK` 2) for `owner`.
    pub(crate) fn lock(&self, h: Handle, owner: u64, (from, to): (u64, u64), kind: u32, wait: bool) -> Result<(), i32> {
        let opcode = if wait { SETLKW } else { SETLK };
        self.ask(opcode, h.node, &[&longs(&[h.handle, owner, from, to]), &words(&[kind, owner as u32, 0, 0])]).map(drop)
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

    pub(crate) fn release(&self, h: Handle) -> Result<(), i32> {
        self.ask(RELEASE, h.node, &[&longs(&[h.handle]), &words(&[h.flags as u32, 0]), &longs(&[0])]).map(drop)
    }
}

fn words(all: &[u32]) -> Vec<u8> {
    all.iter().flat_map(|w| w.to_ne_bytes()).collect()
}

fn longs(all: &[u64]) -> Vec<u8> {
    all.iter().flat_map(|w| w.to_ne_bytes()).collect()
}
