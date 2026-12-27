//! What the guest kernel may answer without us.
//!
//! The kernel caches names, attributes and pages. These are all the choices
//! the client makes about them; `tests/cache` holds each against a real kernel
//! while a second sandbox changes the same files.
//!
//! The rules that are not a value here, each one a call to
//! [`Notifier`](crate::fuse::Notifier):
//! - taking a file back: nothing is dropped, as dropping a name needs a lock a
//!   waiting program holds; no new name or attribute is lent, and it is given
//!   up once all that was lent has run out, at once if nothing was lent for
//!   [`LEND`](glidenfs_kernels::ownership::LEND);
//! - a lock held at the server: forget the file before the program is told it
//!   has the lock, and again before the server is told it is gone or weaker;
//! - a lock that is let go or made weaker: every write is answered first, one
//!   in flight and one still only in a mapped page. Forgetting does not wait
//!   for a page the kernel is already writing back, so `syncer.rs` does. A
//!   lock of a lent file needs it only if it was a write lock;
//! - a lock on a file not owned that has grown: then also store its last byte
//!   ([`grown`]), so that an `O_APPEND` under the lock starts from the true end;
//! - a new VMClock generation: forget every file when the link first sees it
//!   and again once the holder is told what it was
//!   ([`Platform`](crate::platform::Platform)), because reads of resident mapped
//!   pages send no request.
use crate::fuse::{flag, fopen};
use glidenfs_wire::attr::Time;
use std::time::Duration;

/// What is asked of the kernel at INIT. Never the writeback cache: with it the
/// kernel keeps its own size and mtime for a file it knows, so a change made
/// elsewhere is never seen. `AUTO_INVAL_DATA` has it drop pages when the size
/// or mtime we report moved, and ask before a read once attributes expire.
/// `HANDLE_KILLPRIV_V2` saves a round trip before every write and leaves
/// [`privileges`](crate::privileges) to us. `EXPORT_SUPPORT` has it look a
/// node up by id (the name `.`) for a file handle whose file it has forgotten.
pub const INIT_FLAGS: u32 = flag::ASYNC_READ
    | flag::AUTO_INVAL_DATA
    | flag::EXPORT_SUPPORT
    | flag::POSIX_LOCKS
    | flag::FLOCK_LOCKS
    | flag::HANDLE_KILLPRIV_V2;

/// What every OPEN answers: pages outlive the open. What changed elsewhere is
/// dropped by the lookup or the read that sees the new size or mtime.
pub const OPEN_FLAGS: u32 = fopen::KEEP_CACHE;

/// The longest the kernel is trusted with a name or an attribute: half the time
/// after the last one lent in which a grant may not go
/// ([`LEND`](glidenfs_kernels::ownership::LEND)), because the kernel counts
/// from when the program's task takes the reply.
pub const LONGEST: Duration = Duration::from_millis(250);

/// How long the kernel may trust what it is told of a file. `owned` is what is
/// left of the local lease, or `None` when the file is not owned, is being
/// taken back, or is locked at the server.
pub fn valid(owned: Option<Duration>) -> Duration {
    owned.map_or(Duration::ZERO, |left| left.min(LONGEST))
}

/// What the kernel was last told of a file, and the server's change attribute
/// then.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Told {
    /// The server's change attribute.
    pub change: u64,
    /// The length.
    pub size: u64,
    /// The mtime shown.
    pub mtime: Time,
}

/// What to tell the kernel now that the server says `now`.
///
/// The kernel notices a change only by size or mtime, and a server's clock is
/// coarse: two writes can leave both as they were. Then the mtime shown moves
/// by a nanosecond. A notification cannot do this job: sent before the reply
/// it makes the kernel drop the reply's attributes, sent after it the program
/// has already read the old pages.
pub fn shown(before: Option<Told>, now: Told) -> Told {
    let Some(before) = before else {
        return now;
    };
    if before.change == now.change && before.size == now.size {
        // Unchanged: keep showing what was shown.
        return before;
    }
    if before.size != now.size || before.mtime != now.mtime {
        return now;
    }
    let Time { seconds, nanos } = before.mtime;
    let mtime = match nanos.checked_add(1) {
        Some(nanos) if nanos < 1_000_000_000 => Time { seconds, nanos },
        _ => Time {
            seconds: seconds.saturating_add(1),
            nanos: 0,
        },
    };
    Told { mtime, ..now }
}

/// Where to store the last byte of a file that is `size` bytes long when the
/// kernel was last told `told`, or `None` if it has not grown. Only the last
/// byte: it moves the length as far as a whole page would, and lies past every
/// byte this sandbox's programs can have written to their mappings.
///
/// A file that shrank cannot be told this way. The next request for its
/// attributes is, and until then `lseek(SEEK_CUR)` after an `O_APPEND` write
/// answers from the old length.
pub fn grown(told: u64, size: u64) -> Option<u64> {
    if size > told {
        size.checked_sub(1)
    } else {
        None
    }
}

/// Where a WRITE lands in a file that is `end` bytes long. The kernel picks an
/// `O_APPEND` offset from its own idea of the length, which may be old; pages
/// it writes back are where it says.
pub fn write_at(offset: u64, append: bool, writeback: bool, end: u64) -> u64 {
    if append && !writeback { end } else { offset }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel is trusted for what is left of the local lease, at most
    /// [`LONGEST`], and not at all with a file that is not owned.
    #[test]
    fn trust_ends_with_the_lease() {
        let ms = Duration::from_millis;
        for (owned, expected) in [(None, 0), (Some(0), 0), (Some(200), 200), (Some(9000), 250)] {
            assert_eq!(valid(owned.map(ms)), ms(expected), "{owned:?}");
        }
    }
}
