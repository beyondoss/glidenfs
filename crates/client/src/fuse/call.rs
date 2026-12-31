//! The kernel's requests as values: one layout of `fuse.h` per variant.
//! `tests/calls.rs` sends each through a real mount.
use super::opcode as op;
use glidenfs_wire::{
    attr::Time,
    owner::{SetAttr, SetTime},
};

/// A byte-range or whole-file lock (`struct fuse_file_lock`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lock {
    /// The first byte.
    pub start: u64,
    /// The last byte.
    pub end: u64,
    /// What is asked or held.
    pub kind: LockKind,
    /// The process that holds it.
    pub pid: u32,
}

/// `l_type`: `F_RDLCK`, `F_WRLCK` or `F_UNLCK`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockKind {
    /// Shared.
    Read = 0,
    /// Exclusive.
    Write = 1,
    /// Given up.
    Unlock = 2,
}

impl LockKind {
    fn read(word: u32) -> Option<Self> {
        match word {
            0 => Some(Self::Read),
            1 => Some(Self::Write),
            2 => Some(Self::Unlock),
            _ => None,
        }
    }
}

/// What a SETATTR changes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Changes {
    /// The attributes; the mode still carries the type bits.
    pub set: SetAttr,
    /// The kernel asks for the set-id bits to go with this.
    pub kill: bool,
}

/// One request. Names have no terminating zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(missing_docs, reason = "each variant is the fuse.h request it names")]
pub enum Call<'a> {
    Lookup {
        name: &'a [u8],
    },
    Forget {
        lookups: u64,
    },
    /// Pairs of node id and lookups, 16 bytes each.
    BatchForget {
        pairs: &'a [u8],
    },
    Getattr {
        handle: Option<u64>,
    },
    Setattr {
        handle: Option<u64>,
        changes: Changes,
    },
    Readlink,
    Symlink {
        name: &'a [u8],
        target: &'a [u8],
    },
    Mknod {
        name: &'a [u8],
        mode: u32,
        rdev: u32,
    },
    Mkdir {
        name: &'a [u8],
        mode: u32,
    },
    Unlink {
        name: &'a [u8],
    },
    Rmdir {
        name: &'a [u8],
    },
    Rename {
        name: &'a [u8],
        to: u64,
        new_name: &'a [u8],
        flags: u32,
    },
    Link {
        node: u64,
        name: &'a [u8],
    },
    Open {
        directory: bool,
        flags: u32,
    },
    Create {
        name: &'a [u8],
        flags: u32,
        mode: u32,
    },
    Read {
        handle: u64,
        offset: u64,
        size: u32,
    },
    /// `append`: the file was opened `O_APPEND`, so `offset` is only what
    /// the kernel believes the end to be. `writeback`: the kernel writes back
    /// pages of its own cache, and `offset` is where they are. `kill`: the
    /// set-id bits go with this write. `direct`: it is from the program's
    /// memory, past the page cache, and no page is locked for it (only such a
    /// write names a lock owner).
    Write {
        handle: u64,
        offset: u64,
        data: &'a [u8],
        append: bool,
        writeback: bool,
        kill: bool,
        direct: bool,
    },
    Readdir {
        handle: u64,
        offset: u64,
        size: u32,
        plus: bool,
    },
    /// `flock`: the owner whose whole-file lock ends with this handle.
    Release {
        directory: bool,
        handle: u64,
        flock: Option<u64>,
    },
    Flush {
        handle: u64,
        owner: u64,
    },
    Fsync {
        directory: bool,
        handle: u64,
        data_only: bool,
    },
    Statfs,
    Setxattr {
        name: &'a [u8],
        value: &'a [u8],
        flags: u32,
    },
    /// `size` 0 asks how long the value is.
    Getxattr {
        name: &'a [u8],
        size: u32,
    },
    Listxattr {
        size: u32,
    },
    Removexattr {
        name: &'a [u8],
    },
    Getlk {
        handle: u64,
        owner: u64,
        lock: Lock,
    },
    Setlk {
        handle: u64,
        owner: u64,
        lock: Lock,
        flock: bool,
        wait: bool,
    },
    Fallocate {
        handle: u64,
        offset: u64,
        length: u64,
        mode: u32,
    },
    Lseek {
        handle: u64,
        offset: u64,
        whence: u32,
    },
    CopyFileRange {
        handle: u64,
        offset: u64,
        to: u64,
        to_handle: u64,
        to_offset: u64,
        length: u64,
    },
    Interrupt {
        unique: u64,
    },
    Destroy,
}

/// What is left of a request's arguments.
struct Args<'a>(&'a [u8]);

impl<'a> Args<'a> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (first, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*first)
    }
    fn word(&mut self) -> Option<u32> {
        self.take().map(u32::from_ne_bytes)
    }
    fn long(&mut self) -> Option<u64> {
        self.take().map(u64::from_ne_bytes)
    }
    /// A zero-terminated name.
    fn name(&mut self) -> Option<&'a [u8]> {
        let end = self.0.iter().position(|b| *b == 0)?;
        let (name, rest) = self.0.split_at_checked(end)?;
        self.0 = rest.get(1..)?;
        Some(name)
    }
    fn bytes(&mut self, len: u32) -> Option<&'a [u8]> {
        let (first, rest) = self.0.split_at_checked(usize::try_from(len).ok()?)?;
        self.0 = rest;
        Some(first)
    }
}

/// `FUSE_GETATTR_FH`, `FUSE_LK_FLOCK`, `FUSE_FSYNC_FDATASYNC`.
const GETATTR_HANDLE: u32 = 1;
const LOCK_FLOCK: u32 = 1;
const DATA_ONLY: u32 = 1;
const WRITE_LOCKOWNER: u32 = 1 << 1;
/// `FUSE_WRITE_CACHE`, `FUSE_RELEASE_FLOCK_UNLOCK`.
const WRITE_CACHE: u32 = 1;
/// `FUSE_WRITE_KILL_SUIDGID`, `FATTR_KILL_SUIDGID`.
const WRITE_KILL: u32 = 1 << 2;
const ATTR_KILL: u32 = 1 << 11;
const FLOCK_UNLOCK: u32 = 2;
/// `O_APPEND`, in an open file's flags.
pub const APPEND: u32 = 0o2000;

/// `struct fuse_setattr_in`.
fn setattr<'a>(a: &mut Args<'a>) -> Option<Call<'a>> {
    let valid = a.word()?;
    let _padding = a.word()?;
    let (handle, size, _owner) = (a.long()?, a.long()?, a.long()?);
    let (atime, mtime, _ctime) = (a.long()?, a.long()?, a.long()?);
    let (atime_ns, mtime_ns, _ctime_ns) = (a.word()?, a.word()?, a.word()?);
    let (mode, _unused, uid, gid) = (a.word()?, a.word()?, a.word()?, a.word()?);
    // `FATTR_*`: mode, uid, gid, size, atime, mtime, fh, atime now, mtime now.
    let has = |bit: u32| valid & (1 << bit) != 0;
    let time = |set, now, seconds, nanos| match (has(set), has(now)) {
        (false, _) => None,
        (true, true) => Some(SetTime::Server {}),
        (true, false) => Some(SetTime::Client {
            time: Time { seconds, nanos },
        }),
    };
    let changes = Changes {
        set: SetAttr {
            mode: has(0).then_some(mode),
            uid: has(1).then_some(uid),
            gid: has(2).then_some(gid),
            size: has(3).then_some(size),
            accessed: time(4, 7, atime, atime_ns),
            modified: time(5, 8, mtime, mtime_ns),
        },
        kill: valid & ATTR_KILL != 0,
    };
    Some(Call::Setattr {
        handle: has(6).then_some(handle),
        changes,
    })
}

/// `struct fuse_lk_in`.
fn lock<'a>(a: &mut Args<'a>, opcode: u32) -> Option<Call<'a>> {
    let (handle, owner) = (a.long()?, a.long()?);
    let lock = Lock {
        start: a.long()?,
        end: a.long()?,
        kind: LockKind::read(a.word()?)?,
        pid: a.word()?,
    };
    let flock = a.word()? & LOCK_FLOCK != 0;
    Some(match opcode {
        op::GETLK => Call::Getlk {
            handle,
            owner,
            lock,
        },
        _ => Call::Setlk {
            handle,
            owner,
            lock,
            flock,
            wait: opcode == op::SETLKW,
        },
    })
}

impl<'a> Call<'a> {
    /// Read the arguments of request number `opcode`.
    pub fn read(opcode: u32, body: &'a [u8]) -> Option<Self> {
        let a = &mut Args(body);
        Some(match opcode {
            op::LOOKUP => Self::Lookup { name: a.name()? },
            op::FORGET => Self::Forget { lookups: a.long()? },
            op::BATCH_FORGET => {
                let count = a.word()?;
                let _padding = a.word()?;
                Self::BatchForget {
                    pairs: a.bytes(count.checked_mul(16)?)?,
                }
            }
            op::GETATTR => {
                let flags = a.word()?;
                let _padding = a.word()?;
                let handle = a.long()?;
                Self::Getattr {
                    handle: (flags & GETATTR_HANDLE != 0).then_some(handle),
                }
            }
            op::SETATTR => return setattr(a),
            op::READLINK => Self::Readlink,
            op::SYMLINK => Self::Symlink {
                name: a.name()?,
                target: a.name()?,
            },
            op::MKNOD => {
                let (mode, rdev, _umask, _padding) = (a.word()?, a.word()?, a.word()?, a.word()?);
                Self::Mknod {
                    name: a.name()?,
                    mode,
                    rdev,
                }
            }
            op::MKDIR => {
                let (mode, _umask) = (a.word()?, a.word()?);
                Self::Mkdir {
                    name: a.name()?,
                    mode,
                }
            }
            op::UNLINK => Self::Unlink { name: a.name()? },
            op::RMDIR => Self::Rmdir { name: a.name()? },
            op::RENAME => {
                let to = a.long()?;
                Self::Rename {
                    to,
                    name: a.name()?,
                    new_name: a.name()?,
                    flags: 0,
                }
            }
            op::RENAME2 => {
                let (to, flags, _padding) = (a.long()?, a.word()?, a.word()?);
                Self::Rename {
                    to,
                    name: a.name()?,
                    new_name: a.name()?,
                    flags,
                }
            }
            op::LINK => Self::Link {
                node: a.long()?,
                name: a.name()?,
            },
            op::OPEN | op::OPENDIR => Self::Open {
                directory: opcode == op::OPENDIR,
                flags: a.word()?,
            },
            op::CREATE => {
                let (flags, mode, _umask, _open) = (a.word()?, a.word()?, a.word()?, a.word()?);
                Self::Create {
                    name: a.name()?,
                    flags,
                    mode,
                }
            }
            // `struct fuse_read_in` and `fuse_write_in`, 40 bytes each.
            op::READ | op::READDIR | op::READDIRPLUS | op::WRITE => {
                let (handle, offset, size) = (a.long()?, a.long()?, a.word()?);
                // For a WRITE: `write_flags`, `lock_owner`, `flags`, padding.
                let (kind, _owner, flags, _padding) = (a.word()?, a.long()?, a.word()?, a.word()?);
                match opcode {
                    op::READ => Self::Read {
                        handle,
                        offset,
                        size,
                    },
                    op::WRITE => Self::Write {
                        handle,
                        offset,
                        data: a.bytes(size)?,
                        append: flags & APPEND != 0,
                        writeback: kind & WRITE_CACHE != 0,
                        kill: kind & WRITE_KILL != 0,
                        direct: kind & (WRITE_CACHE | WRITE_LOCKOWNER) == WRITE_LOCKOWNER,
                    },
                    _ => Self::Readdir {
                        handle,
                        offset,
                        size,
                        plus: opcode == op::READDIRPLUS,
                    },
                }
            }
            op::RELEASE | op::RELEASEDIR => {
                let (handle, _open, release) = (a.long()?, a.word()?, a.word()?);
                let owner = a.long()?;
                Self::Release {
                    directory: opcode == op::RELEASEDIR,
                    handle,
                    flock: (release & FLOCK_UNLOCK != 0).then_some(owner),
                }
            }
            op::FLUSH => {
                let (handle, _unused, _padding) = (a.long()?, a.word()?, a.word()?);
                Self::Flush {
                    handle,
                    owner: a.long()?,
                }
            }
            op::FSYNC | op::FSYNCDIR => Self::Fsync {
                directory: opcode == op::FSYNCDIR,
                handle: a.long()?,
                data_only: a.word()? & DATA_ONLY != 0,
            },
            op::STATFS => Self::Statfs,
            op::SETXATTR => {
                let (size, flags) = (a.word()?, a.word()?);
                Self::Setxattr {
                    name: a.name()?,
                    value: a.bytes(size)?,
                    flags,
                }
            }
            op::GETXATTR => {
                let (size, _padding) = (a.word()?, a.word()?);
                Self::Getxattr {
                    name: a.name()?,
                    size,
                }
            }
            op::LISTXATTR => Self::Listxattr { size: a.word()? },
            op::REMOVEXATTR => Self::Removexattr { name: a.name()? },
            op::GETLK | op::SETLK | op::SETLKW => return lock(a, opcode),
            op::FALLOCATE => {
                let (handle, offset, length) = (a.long()?, a.long()?, a.long()?);
                Self::Fallocate {
                    handle,
                    offset,
                    length,
                    mode: a.word()?,
                }
            }
            op::LSEEK => {
                let (handle, offset) = (a.long()?, a.long()?);
                Self::Lseek {
                    handle,
                    offset,
                    whence: a.word()?,
                }
            }
            op::COPY_FILE_RANGE => Self::CopyFileRange {
                handle: a.long()?,
                offset: a.long()?,
                to: a.long()?,
                to_handle: a.long()?,
                to_offset: a.long()?,
                length: a.long()?,
            },
            op::INTERRUPT => Self::Interrupt { unique: a.long()? },
            op::DESTROY => Self::Destroy,
            _ => return None,
        })
    }
}
