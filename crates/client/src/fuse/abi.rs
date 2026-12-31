//! The parts of the kernel's `fuse.h` the transport reads and writes itself.
//! Fields are in the machine's byte order.
use super::Config;
use rustix::io::{Errno, Result};
use std::os::fd::BorrowedFd;

/// Request numbers (`enum fuse_opcode`).
#[allow(missing_docs, reason = "the names are fuse.h's own")]
pub mod opcode {
    pub const LOOKUP: u32 = 1;
    pub const FORGET: u32 = 2;
    pub const GETATTR: u32 = 3;
    pub const SETATTR: u32 = 4;
    pub const READLINK: u32 = 5;
    pub const SYMLINK: u32 = 6;
    pub const MKNOD: u32 = 8;
    pub const MKDIR: u32 = 9;
    pub const UNLINK: u32 = 10;
    pub const RMDIR: u32 = 11;
    pub const RENAME: u32 = 12;
    pub const LINK: u32 = 13;
    pub const OPEN: u32 = 14;
    pub const READ: u32 = 15;
    pub const WRITE: u32 = 16;
    pub const STATFS: u32 = 17;
    pub const RELEASE: u32 = 18;
    pub const FSYNC: u32 = 20;
    pub const SETXATTR: u32 = 21;
    pub const GETXATTR: u32 = 22;
    pub const LISTXATTR: u32 = 23;
    pub const REMOVEXATTR: u32 = 24;
    pub const FLUSH: u32 = 25;
    pub const INIT: u32 = 26;
    pub const OPENDIR: u32 = 27;
    pub const READDIR: u32 = 28;
    pub const RELEASEDIR: u32 = 29;
    pub const FSYNCDIR: u32 = 30;
    pub const GETLK: u32 = 31;
    pub const SETLK: u32 = 32;
    pub const SETLKW: u32 = 33;
    pub const CREATE: u32 = 35;
    pub const INTERRUPT: u32 = 36;
    pub const DESTROY: u32 = 38;
    pub const BATCH_FORGET: u32 = 42;
    pub const FALLOCATE: u32 = 43;
    pub const READDIRPLUS: u32 = 44;
    pub const RENAME2: u32 = 45;
    pub const LSEEK: u32 = 46;
    pub const COPY_FILE_RANGE: u32 = 47;
}

/// What can be asked of the kernel at INIT.
#[allow(missing_docs, reason = "the names are fuse.h's own")]
pub mod flag {
    pub const ASYNC_READ: u64 = 1;
    pub const POSIX_LOCKS: u64 = 1 << 1;
    pub const EXPORT_SUPPORT: u64 = 1 << 4;
    pub const BIG_WRITES: u64 = 1 << 5;
    pub const AUTO_INVAL_DATA: u64 = 1 << 12;
    pub const FLOCK_LOCKS: u64 = 1 << 10;
    pub const WRITEBACK_CACHE: u64 = 1 << 16;
    pub const PARALLEL_DIROPS: u64 = 1 << 18;
    pub const MAX_PAGES: u64 = 1 << 22;
    pub const HANDLE_KILLPRIV_V2: u64 = 1 << 28;
    /// The flags go on in a second word.
    pub const INIT_EXT: u64 = 1 << 30;
    pub const DIRECT_IO_ALLOW_MMAP: u64 = 1 << 36;
}

/// What an OPEN's reply asks for.
#[allow(missing_docs, reason = "the names are fuse.h's own")]
pub mod fopen {
    pub const DIRECT_IO: u32 = 1;
    pub const KEEP_CACHE: u32 = 1 << 1;
    /// Keep the listing the kernel reads through this handle.
    pub const CACHE_DIR: u32 = 1 << 3;
}

/// What the server tells the kernel unasked (`enum fuse_notify_code`).
pub(super) const NOTIFY_INVAL_INODE: i32 = 2;
pub(super) const NOTIFY_INVAL_ENTRY: i32 = 3;
pub(super) const NOTIFY_STORE: i32 = 4;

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
    flags: u64,
}

impl InitIn {
    pub(super) fn read(body: &[u8]) -> Option<Self> {
        (word(body, 0)? == MAJOR).then_some(Self {
            minor: word(body, 4)?,
            max_readahead: word(body, 8)?,
            flags: {
                let low = u64::from(word(body, 12)?);
                // A kernel before 7.36 sends no second word.
                let high = match low & flag::INIT_EXT {
                    0 => 0,
                    _ => u64::from(word(body, 16)?),
                };
                high << 32 | low
            },
        })
    }
}

/// `struct fuse_init_out`.
pub(super) struct InitOut {
    minor: u32,
    max_readahead: u32,
    flags: u64,
    max_write: u32,
}

impl InitOut {
    pub(super) fn answer(offer: InitIn, config: Config) -> Self {
        Self {
            minor: offer.minor.min(MINOR),
            max_readahead: offer.max_readahead,
            flags: offer.flags
                & (config.flags | flag::BIG_WRITES | flag::MAX_PAGES | flag::INIT_EXT),
            max_write: config.max_write,
        }
    }

    pub(super) fn bytes(&self) -> [u8; INIT_OUT] {
        let pages = u16::try_from(self.max_write.div_ceil(4096)).unwrap_or(u16::MAX);
        let congestion = MAX_BACKGROUND / 4 * 3;
        // The two words the flags are carried in.
        let [low, high] = [self.flags, self.flags >> 32]
            .map(|word| u32::try_from(word & u64::from(u32::MAX)).unwrap_or_default());
        let fields: [&[u8]; 12] = [
            &MAJOR.to_ne_bytes(),
            &self.minor.to_ne_bytes(),
            &self.max_readahead.to_ne_bytes(),
            &low.to_ne_bytes(),
            &MAX_BACKGROUND.to_ne_bytes(),
            &congestion.to_ne_bytes(),
            &self.max_write.to_ne_bytes(),
            // time_gran: nanoseconds.
            &1u32.to_ne_bytes(),
            &pages.to_ne_bytes(),
            // map_alignment.
            &[0; 2],
            &high.to_ne_bytes(),
            // The unused words.
            &[0; 28],
        ];
        packed(&fields)
    }
}

/// `fields` one after another: all of a layout of `N` bytes, padding too.
#[allow(clippy::disallowed_macros, reason = "debug builds only")]
pub(super) fn packed<const N: usize>(fields: &[&[u8]]) -> [u8; N] {
    debug_assert_eq!(fields.iter().map(|f| f.len()).sum::<usize>(), N);
    let mut out = [0; N];
    for (to, from) in out.iter_mut().zip(fields.iter().copied().flatten()) {
        *to = *from;
    }
    out
}

/// Size of `struct fuse_out_header`.
pub(super) const OUT_HEADER: usize = 16;

/// An error number as a reply carries it: negated.
pub(super) fn error_of(errno: Errno) -> i32 {
    errno.raw_os_error().wrapping_neg()
}

/// Reply to request `unique`, laid out in `out`.
pub(super) fn reply(
    device: BorrowedFd<'_>,
    out: &mut [u8],
    unique: u64,
    error: i32,
    data: &[u8],
) -> Result<()> {
    write(device, out, unique, error, data)
}

/// Tell the kernel the notification `code`, laid out in `out`.
pub(super) fn notify(device: BorrowedFd<'_>, out: &mut [u8], code: i32, data: &[u8]) -> Result<()> {
    // A message that answers no request has `unique` 0 and the code where a
    // reply has its error.
    write(device, out, 0, code, data)
}

/// ENOENT, the request is no longer waiting, is not an error: its caller gave
/// up, or a dead server had answered it.
#[allow(
    clippy::disallowed_methods,
    reason = "the lengths are those `out` was cut to"
)]
fn write(
    device: BorrowedFd<'_>,
    out: &mut [u8],
    unique: u64,
    error: i32,
    data: &[u8],
) -> Result<()> {
    let len = OUT_HEADER.saturating_add(data.len());
    let out = out.get_mut(..len).ok_or(Errno::MSGSIZE)?;
    let word = u32::try_from(len).map_err(|_| Errno::MSGSIZE)?;
    let header: [u8; OUT_HEADER] = packed(&[
        &word.to_ne_bytes(),
        &error.to_ne_bytes(),
        &unique.to_ne_bytes(),
    ]);
    let (to_header, to_data) = out.split_at_mut_checked(OUT_HEADER).ok_or(Errno::MSGSIZE)?;
    to_header.copy_from_slice(&header);
    to_data.copy_from_slice(data);
    match rustix::io::write(device, out) {
        Ok(_) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e),
    }
}
