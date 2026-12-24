//! What the kernel reads back, laid out as `fuse.h` has it.
use super::{Lock, abi::packed};
use glidenfs_wire::attr::Time;
use std::time::Duration;

/// `struct fuse_attr`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stat {
    /// The number `stat` shows.
    pub ino: u64,
    /// Length in bytes.
    pub size: u64,
    /// 512-byte blocks used.
    pub blocks: u64,
    /// Last read, change of data and change of attributes: seconds and
    /// nanoseconds.
    pub times: [Time; 3],
    /// Type and permission bits.
    pub mode: u32,
    /// Names.
    pub nlink: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// Device number.
    pub rdev: u32,
}

/// The block size `stat` shows.
const BLOCK: u32 = 4096;

fn attr(a: &Stat) -> [u8; 88] {
    let [atime, mtime, ctime] = a.times;
    packed(&[
        &a.ino.to_ne_bytes(),
        &a.size.to_ne_bytes(),
        &a.blocks.to_ne_bytes(),
        &atime.seconds.to_ne_bytes(),
        &mtime.seconds.to_ne_bytes(),
        &ctime.seconds.to_ne_bytes(),
        &atime.nanos.to_ne_bytes(),
        &mtime.nanos.to_ne_bytes(),
        &ctime.nanos.to_ne_bytes(),
        &a.mode.to_ne_bytes(),
        &a.nlink.to_ne_bytes(),
        &a.uid.to_ne_bytes(),
        &a.gid.to_ne_bytes(),
        &a.rdev.to_ne_bytes(),
        &BLOCK.to_ne_bytes(),
        // flags.
        &[0; 4],
    ])
}

/// A name's answer: the node, and for how long the kernel may trust the name
/// and the attributes.
pub fn entry(node: u64, generation: u64, valid: Duration, a: &Stat) -> [u8; 128] {
    let (seconds, nanos) = (valid.as_secs(), valid.subsec_nanos());
    packed(&[
        &node.to_ne_bytes(),
        &generation.to_ne_bytes(),
        &seconds.to_ne_bytes(),
        &seconds.to_ne_bytes(),
        &nanos.to_ne_bytes(),
        &nanos.to_ne_bytes(),
        &attr(a),
    ])
}

/// GETATTR's and SETATTR's answer.
pub fn attributes(valid: Duration, a: &Stat) -> [u8; 104] {
    packed(&[
        &valid.as_secs().to_ne_bytes(),
        &valid.subsec_nanos().to_ne_bytes(),
        &[0; 4],
        &attr(a),
    ])
}

/// OPEN's answer; CREATE's is [`entry`] and then this. `flags` are
/// [`fopen`](super::fopen)'s.
pub fn opened(handle: u64, flags: u32) -> [u8; 16] {
    packed(&[&handle.to_ne_bytes(), &flags.to_ne_bytes(), &[0; 4]])
}

/// How much a WRITE or copy took; also how long an extended attribute is.
pub fn size(size: u32) -> [u8; 8] {
    packed(&[&size.to_ne_bytes(), &[0; 4]])
}

/// Where an LSEEK lands.
pub fn offset(offset: u64) -> [u8; 8] {
    offset.to_ne_bytes()
}

/// GETLK's answer: the lock in the way, or one of kind `F_UNLCK`.
pub fn lock(l: Lock) -> [u8; 24] {
    packed(&[
        &l.start.to_ne_bytes(),
        &l.end.to_ne_bytes(),
        &(l.kind as u32).to_ne_bytes(),
        &l.pid.to_ne_bytes(),
    ])
}

/// `statvfs`'s numbers.
#[derive(Clone, Copy, Debug, Default)]
pub struct Space {
    /// Blocks of `block` bytes: all, free, and free to the caller.
    pub blocks: [u64; 3],
    /// Files: all and free.
    pub files: [u64; 2],
    /// Bytes per block.
    pub block: u32,
}

/// STATFS's answer.
pub fn statfs(s: Space) -> [u8; 80] {
    let [all, free, available] = s.blocks;
    let [files, files_free] = s.files;
    let longest_name = 255u32;
    packed(&[
        &all.to_ne_bytes(),
        &free.to_ne_bytes(),
        &available.to_ne_bytes(),
        &files.to_ne_bytes(),
        &files_free.to_ne_bytes(),
        &s.block.to_ne_bytes(),
        &longest_name.to_ne_bytes(),
        &s.block.to_ne_bytes(),
        // padding and spare.
        &[0; 28],
    ])
}

/// A directory listing being filled, no longer than the kernel asked for.
pub struct Dirents {
    bytes: Vec<u8>,
    limit: usize,
}

/// `struct fuse_dirent` without its name.
const DIRENT: usize = 24;

impl Dirents {
    /// An empty listing of at most `size` bytes.
    pub fn new(size: u32) -> Self {
        Self {
            bytes: Vec::new(),
            limit: usize::try_from(size).unwrap_or(0),
        }
    }

    /// Add `name`; `next` is the offset that continues after it, `kind` a
    /// `DT_*`. For READDIRPLUS, `entry` is its [`entry`]. False: it does not
    /// fit and was not added.
    pub fn push(
        &mut self,
        ino: u64,
        next: u64,
        kind: u32,
        name: &[u8],
        entry: Option<&[u8; 128]>,
    ) -> bool {
        let plus = entry.map_or(0, |e| e.len());
        let record = (DIRENT + name.len()).next_multiple_of(8);
        let Ok(len) = u32::try_from(name.len()) else {
            return false;
        };
        if self.bytes.len() + plus + record > self.limit {
            return false;
        }
        if let Some(entry) = entry {
            self.bytes.extend_from_slice(entry);
        }
        let start = self.bytes.len();
        self.bytes.extend_from_slice(&ino.to_ne_bytes());
        self.bytes.extend_from_slice(&next.to_ne_bytes());
        self.bytes.extend_from_slice(&len.to_ne_bytes());
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        self.bytes.extend_from_slice(name);
        self.bytes.resize(start + record, 0);
        true
    }

    /// The reply.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
