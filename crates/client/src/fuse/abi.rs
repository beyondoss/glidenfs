//! The parts of the kernel's `fuse.h` the transport reads and writes itself.
//! Fields are in the machine's byte order.
use super::Config;
use rustix::io::{IoSlice, Result};
use std::os::fd::BorrowedFd;

/// Request numbers (`enum fuse_opcode`).
#[allow(missing_docs, reason = "the names are fuse.h's own")]
pub mod opcode {
    pub const LOOKUP: u32 = 1;
    pub const FORGET: u32 = 2;
    pub const GETATTR: u32 = 3;
    pub const OPEN: u32 = 14;
    pub const READ: u32 = 15;
    pub const WRITE: u32 = 16;
    pub const RELEASE: u32 = 18;
    pub const FLUSH: u32 = 25;
    pub const INIT: u32 = 26;
    pub const INTERRUPT: u32 = 36;
    pub const BATCH_FORGET: u32 = 42;
}

/// What can be asked of the kernel at INIT.
#[allow(missing_docs, reason = "the names are fuse.h's own")]
pub mod flag {
    pub const ASYNC_READ: u32 = 1;
    pub const POSIX_LOCKS: u32 = 1 << 1;
    pub const BIG_WRITES: u32 = 1 << 5;
    pub const FLOCK_LOCKS: u32 = 1 << 10;
    pub const WRITEBACK_CACHE: u32 = 1 << 16;
    pub const PARALLEL_DIROPS: u32 = 1 << 18;
    pub const MAX_PAGES: u32 = 1 << 22;
}

/// The protocol spoken: the newest whose replies are laid out as here.
const MAJOR: u32 = 7;
const MINOR: u32 = 31;
/// `FUSE_MIN_READ_BUFFER` less the header: room for a header and arguments
/// besides a WRITE's data.
pub(super) const HEADROOM: usize = 4096;
/// Size of `struct fuse_in_header`.
pub(super) const IN_HEADER: usize = 40;
/// Size of `struct fuse_init_out`.
pub(super) const INIT_OUT: usize = 64;
/// Requests the kernel may have in the background (reads ahead, writeback).
const MAX_BACKGROUND: u16 = 64;

/// `struct fuse_in_header`.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    /// The whole request's length.
    pub len: u32,
    /// An [`opcode`].
    pub opcode: u32,
    /// The request's name.
    pub unique: u64,
    /// The object asked about.
    pub nodeid: u64,
    /// The caller.
    pub uid: u32,
    /// The caller's group.
    pub gid: u32,
    /// The calling process.
    pub pid: u32,
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_ne_bytes(bytes.get(at..end)?.try_into().ok()?))
}

fn long(bytes: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    Some(u64::from_ne_bytes(bytes.get(at..end)?.try_into().ok()?))
}

impl Header {
    pub(super) fn read(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            len: word(bytes, 0)?,
            opcode: word(bytes, 4)?,
            unique: long(bytes, 8)?,
            nodeid: long(bytes, 16)?,
            uid: word(bytes, 24)?,
            gid: word(bytes, 28)?,
            pid: word(bytes, 32)?,
        })
    }
}

/// `struct fuse_init_in`, as far as it matters.
#[derive(Clone, Copy)]
pub(super) struct InitIn {
    minor: u32,
    max_readahead: u32,
    flags: u32,
}

impl InitIn {
    pub(super) fn read(body: &[u8]) -> Option<Self> {
        (word(body, 0)? == MAJOR).then_some(Self {
            minor: word(body, 4)?,
            max_readahead: word(body, 8)?,
            flags: word(body, 12)?,
        })
    }
}

/// `struct fuse_init_out`.
pub(super) struct InitOut {
    minor: u32,
    max_readahead: u32,
    flags: u32,
    max_write: u32,
}

impl InitOut {
    pub(super) fn answer(offer: InitIn, config: Config) -> Self {
        Self {
            minor: offer.minor.min(MINOR),
            max_readahead: offer.max_readahead,
            flags: offer.flags & (config.flags | flag::BIG_WRITES | flag::MAX_PAGES),
            max_write: config.max_write,
        }
    }

    pub(super) fn bytes(&self) -> [u8; INIT_OUT] {
        let pages = u16::try_from(self.max_write.div_ceil(4096)).unwrap_or(u16::MAX);
        let congestion = MAX_BACKGROUND / 4 * 3;
        let fields: [&[u8]; 9] = [
            &MAJOR.to_ne_bytes(),
            &self.minor.to_ne_bytes(),
            &self.max_readahead.to_ne_bytes(),
            &self.flags.to_ne_bytes(),
            &MAX_BACKGROUND.to_ne_bytes(),
            &congestion.to_ne_bytes(),
            &self.max_write.to_ne_bytes(),
            // time_gran: nanoseconds.
            &1u32.to_ne_bytes(),
            &pages.to_ne_bytes(),
        ];
        let mut out = [0; INIT_OUT];
        for (to, from) in out.iter_mut().zip(fields.into_iter().flatten()) {
            *to = *from;
        }
        out
    }
}

/// Write one reply. ENOENT, the request is no longer waiting, is not an error:
/// its caller gave up, or a dead server had answered it.
pub(super) fn answer(device: BorrowedFd<'_>, unique: u64, error: i32, data: &[u8]) -> Result<()> {
    let len =
        u32::try_from(data.len().saturating_add(16)).map_err(|_| rustix::io::Errno::MSGSIZE)?;
    let mut header = [0; 16];
    let fields: [&[u8]; 3] = [
        &len.to_ne_bytes(),
        &error.to_ne_bytes(),
        &unique.to_ne_bytes(),
    ];
    for (to, from) in header.iter_mut().zip(fields.into_iter().flatten()) {
        *to = *from;
    }
    match rustix::io::writev(device, &[IoSlice::new(&header), IoSlice::new(data)]) {
        Ok(_) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(e),
    }
}
