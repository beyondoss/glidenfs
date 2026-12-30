//! The kernel's side of a FUSE mount, for programs of the world: a message socket stands for `/dev/fuse`, whose reads and writes are whole
//! messages too. Nothing is cached, so every call of a program is a request (`fuse.h`, 7.31).

use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType};
use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const LOOKUP: u32 = 1;
const OPEN: u32 = 14;
const READ: u32 = 15;
const WRITE: u32 = 16;
const RELEASE: u32 = 18;
const FSYNC: u32 = 20;
const FLUSH: u32 = 25;
const CREATE: u32 = 35;
pub(crate) const ROOT: u64 = 1;

/// The bytes of an answer, or its error number.
pub(crate) type Answer = Result<Vec<u8>, i32>;

pub(crate) struct Kernel {
    device: OwnedFd,
    next: AtomicU64,
    waiting: Mutex<HashMap<u64, Sender<Answer>>>,
}

/// An open file.
#[derive(Clone, Copy)]
pub(crate) struct Handle {
    pub(crate) node: u64,
    handle: u64,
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
        let kernel = Arc::new(Self { device, next: AtomicU64::new(2), waiting: Mutex::default() });
        let hearing = Arc::clone(&kernel);
        std::thread::spawn(move || hearing.hear());
        Ok((kernel, client))
    }

    fn hear(&self) {
        let mut message = vec![0; (1 << 20) + 4096];
        loop {
            let (n, _) = rustix::net::recv(&self.device, message.as_mut_slice(), RecvFlags::empty()).expect("the device");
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
            if let Some(waiting) = self.waiting.lock().expect("no panic").remove(&unique) {
                drop(waiting.send(if error == 0 { Ok(message[16..n].to_vec()) } else { Err(-error) }));
            }
        }
    }

    /// How many requests the client has not answered.
    pub(crate) fn unanswered(&self) -> usize {
        self.waiting.lock().expect("no panic").len()
    }

    /// Send a request. Its answer comes whenever it does.
    pub(crate) fn send(&self, opcode: u32, node: u64, body: &[&[u8]]) -> Receiver<Answer> {
        let unique = self.next.fetch_add(2, Ordering::Relaxed);
        let (tell, told) = channel();
        self.waiting.lock().expect("no panic").insert(unique, tell);
        let len = 40 + body.iter().map(|b| b.len()).sum::<usize>();
        let mut message = Vec::with_capacity(len);
        message.extend((len as u32).to_ne_bytes());
        message.extend(opcode.to_ne_bytes());
        message.extend(unique.to_ne_bytes());
        message.extend(node.to_ne_bytes());
        // Root, whose process cannot be looked at.
        message.extend([0; 16]);
        body.iter().for_each(|b| message.extend(*b));
        rustix::net::send(&self.device, &message, SendFlags::NOSIGNAL).expect("the device");
        told
    }

    fn ask(&self, opcode: u32, node: u64, body: &[&[u8]]) -> Answer {
        // A program waits for ever; the world does not.
        self.send(opcode, node, body)
            .recv_timeout(Duration::from_secs(600))
            .unwrap_or_else(|_| panic!("HANG: request {opcode} of node {node} is never answered"))
    }

    pub(crate) fn lookup(&self, folder: u64, name: &str) -> Result<u64, i32> {
        self.ask(LOOKUP, folder, &[name.as_bytes(), &[0]]).map(|a| long(&a, 0))
    }

    pub(crate) fn create(&self, folder: u64, name: &str) -> Result<Handle, i32> {
        let flags = (libc::O_RDWR | libc::O_CREAT) as u32;
        let words = [flags, 0o100_600, 0, 0].map(u32::to_ne_bytes).concat();
        self.ask(CREATE, folder, &[&words, name.as_bytes(), &[0]]).map(|a| Handle { node: long(&a, 0), handle: long(&a, 128) })
    }

    pub(crate) fn open(&self, node: u64) -> Result<Handle, i32> {
        self.ask(OPEN, node, &[&(libc::O_RDWR as u32).to_ne_bytes(), &[0; 4]]).map(|a| Handle { node, handle: long(&a, 0) })
    }

    /// `fuse_read_in` and `fuse_write_in`.
    fn io(&self, opcode: u32, h: Handle, at: u64, len: u32, data: &[u8]) -> Answer {
        let mut head = [h.handle.to_ne_bytes(), at.to_ne_bytes()].concat();
        head.extend(len.to_ne_bytes());
        // Flags and the lock's owner; the open's flags; padding.
        head.extend([0; 12]);
        head.extend((libc::O_RDWR as u32).to_ne_bytes());
        head.extend([0; 4]);
        self.ask(opcode, h.node, &[&head, data])
    }

    pub(crate) fn read(&self, h: Handle, at: u64, len: u32) -> Answer {
        self.io(READ, h, at, len, &[])
    }

    pub(crate) fn write(&self, h: Handle, at: u64, data: &[u8]) -> Result<u32, i32> {
        self.io(WRITE, h, at, data.len() as u32, data).map(|a| u32::from_ne_bytes(a[..4].try_into().expect("four")))
    }

    pub(crate) fn fsync(&self, h: Handle) -> Result<(), i32> {
        self.ask(FSYNC, h.node, &[&h.handle.to_ne_bytes(), &[0; 8]]).map(drop)
    }

    pub(crate) fn close(&self, h: Handle) -> Result<(), i32> {
        let flushed = self.ask(FLUSH, h.node, &[&h.handle.to_ne_bytes(), &[0; 8], &1_u64.to_ne_bytes()]);
        self.ask(RELEASE, h.node, &[&h.handle.to_ne_bytes(), &(libc::O_RDWR as u32).to_ne_bytes(), &[0; 4], &1_u64.to_ne_bytes()])?;
        flushed.map(drop)
    }
}
