//! Programs that take `flock` and record locks of the same files from any
//! mount. A lock held is witnessed by a lock of the machine's own disk, which
//! two holders cannot both have, and what a holder writes the next one reads.
use crate::common::{Class, MOUNTS, Program, at, check, close, fail, now_ms, sleep_ms};
use nix::fcntl::{FcntlArg, fcntl};
use rustix::fs::{FlockOperation, flock};
use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::FileExt,
};

pub(crate) const KINDS: &[&str] = &[
    "flock_exclusive",
    "flock_shared",
    "record_exclusive",
    "record_shared",
    "~lock_try_busy",
    "locked_write",
    "locked_read",
    "held_across_idle",
];

/// Files locked whole with `flock`, and by ranges with `fcntl`.
pub(crate) const WHOLE: u32 = 3;
pub(crate) const RANGED: u32 = 2;
pub(crate) const RANGES: u32 = 4;
/// Files one program each holds across an idle stretch.
pub(crate) const HELD: u32 = 3;
const RANGE: u64 = 16;

/// Every locked counter: its file and which range of it.
pub(crate) fn counters() -> Vec<(String, u32)> {
    let whole = (0..WHOLE).map(|f| (format!("f{f}"), 0));
    let ranged = (0..RANGED).flat_map(|f| (0..RANGES).map(move |r| (format!("r{f}"), r)));
    let held = (0..HELD).map(|h| (format!("h{h}"), 0));
    whole.chain(ranged).chain(held).collect()
}

fn record_lock(file: &File, kind: i32, range: u32, wait: bool) -> io::Result<()> {
    let lock = libc::flock {
        l_type: i16::try_from(kind).map_err(io::Error::other)?,
        l_whence: 0,
        l_start: i64::try_from(u64::from(range) * RANGE).map_err(io::Error::other)?,
        l_len: i64::try_from(RANGE).map_err(io::Error::other)?,
        l_pid: 0,
    };
    let how = if wait {
        FcntlArg::F_SETLKW(&lock)
    } else {
        FcntlArg::F_SETLK(&lock)
    };
    fcntl(file, how).map(drop).map_err(io::Error::from)
}

struct Locks {
    program: Program,
    index: u32,
}

/// One lock of one file, as taken.
#[derive(Clone, Copy)]
struct Which {
    ranged: bool,
    range: u32,
    exclusive: bool,
}

impl Locks {
    fn open(&mut self, m: usize, name: &str) -> io::Result<Option<File>> {
        let path = self.program.run.mount(m).join("shared/locks").join(name);
        let open = || OpenOptions::new().read(true).write(true).open(&path);
        self.program
            .call(Class::Once, m, &format!("open {name}"), open)
    }

    /// Take it; `false`: somebody else has it and `wait` was not asked, or a
    /// fault let the call fail.
    fn take(&mut self, m: usize, file: &File, which: Which, wait: bool) -> io::Result<bool> {
        let take = || {
            let done = if which.ranged {
                let kind = if which.exclusive {
                    libc::F_WRLCK
                } else {
                    libc::F_RDLCK
                };
                record_lock(file, kind, which.range, wait)
            } else {
                let how = match (which.exclusive, wait) {
                    (true, true) => FlockOperation::LockExclusive,
                    (true, false) => FlockOperation::NonBlockingLockExclusive,
                    (false, true) => FlockOperation::LockShared,
                    (false, false) => FlockOperation::NonBlockingLockShared,
                };
                flock(file, how).map_err(io::Error::from)
            };
            match done {
                Ok(()) => Ok(true),
                Err(e) if !wait && e.kind() == io::ErrorKind::WouldBlock => Ok(false),
                Err(e) => Err(e),
            }
        };
        let taken = self.program.call(Class::Once, m, "lock", take)?;
        if taken == Some(false) {
            self.program.count("~lock_try_busy")?;
        }
        Ok(taken == Some(true))
    }

    fn release(&mut self, m: usize, file: File, which: Which) -> io::Result<()> {
        self.program.call(Class::Once, m, "unlock", || {
            if which.ranged {
                record_lock(&file, libc::F_UNLCK, which.range, false)
            } else {
                flock(&file, FlockOperation::Unlock).map_err(io::Error::from)
            }
        })?;
        self.program
            .call(Class::Once, m, "close a lock file", || close(file))?;
        Ok(())
    }

    /// Prove that nobody else holds what I hold, and that I read what the last
    /// holder wrote; with an exclusive lock, write the next number.
    fn under(&mut self, m: usize, file: &File, name: &str, which: Which) -> io::Result<()> {
        let path = self.program.run.ctl(&format!("w.{name}.{}", which.range));
        let witness = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(at(&path))?;
        let how = if which.exclusive {
            FlockOperation::NonBlockingLockExclusive
        } else {
            FlockOperation::NonBlockingLockShared
        };
        flock(&witness, how).map_err(|e| {
            fail(format!(
                "TWO HOLDERS of the lock of {name} range {}: program {} has it, and so does another: {e}",
                which.range, self.program.id
            ))
        })?;
        let mut held = [0; 8];
        witness.read_exact_at(&mut held, 0)?;
        let want = u64::from_le_bytes(held);
        let offset = u64::from(which.range) * RANGE;
        let mut seen = [0; 8];
        let what = format!("read under the lock of {name}");
        if self
            .program
            .call(Class::Repeats, m, &what, || {
                file.read_exact_at(&mut seen, offset)
            })?
            .is_some()
        {
            let seen = u64::from_le_bytes(seen);
            check(seen == want, || {
                format!(
                    "STALE under the lock of {name} range {}: read {seen}, the last holder wrote {want}",
                    which.range
                )
            })?;
            self.program.count("locked_read")?;
        }
        if !which.exclusive {
            sleep_ms(self.program.rng.below(30));
            return Ok(());
        }
        let next = (want + 1).to_le_bytes();
        let wrote = self
            .program
            .call(Class::Repeats, m, "write under a lock", || {
                file.write_all_at(&next, offset)
            })?;
        if wrote.is_none() {
            // No room: it is there or it is not.
            let mut now = [0; 8];
            self.program
                .step("read back", || file.read_exact_at(&mut now, offset))?;
            if now != next {
                return Ok(());
            }
        }
        if self.program.rng.one_in(8) {
            self.program
                .call(Class::Repeats, m, "fsync under a lock", || file.sync_data())?;
        }
        witness.write_all_at(&next, 0)?;
        self.program.count("locked_write")?;
        sleep_ms(self.program.rng.below(30));
        Ok(())
    }

    fn once(&mut self) -> io::Result<()> {
        let ranged = self.program.rng.one_in(2);
        let (name, range) = if ranged {
            (
                format!("r{}", self.program.rng.below(u64::from(RANGED))),
                u32::try_from(self.program.rng.below(u64::from(RANGES))).unwrap_or(0),
            )
        } else {
            (format!("f{}", self.program.rng.below(u64::from(WHOLE))), 0)
        };
        let which = Which {
            ranged,
            range,
            exclusive: !self.program.rng.one_in(3),
        };
        let m = self.program.rng.index(MOUNTS);
        let Some(file) = self.open(m, &name)? else {
            return Ok(());
        };
        let wait = !self.program.rng.one_in(4);
        if !self.take(m, &file, which, wait)? {
            return Ok(());
        }
        // Let go of the witness before the lock: the next holder takes them in
        // the other order.
        self.under(m, &file, &name, which)?;
        self.release(m, file, which)?;
        self.program.count(match (which.ranged, which.exclusive) {
            (false, true) => "flock_exclusive",
            (false, false) => "flock_shared",
            (true, true) => "record_exclusive",
            (true, false) => "record_shared",
        })
    }

    /// Hold a lock of my own through an idle stretch longer than the lease: it
    /// is still mine, as another mount is told.
    fn idle(&mut self) -> io::Result<()> {
        let name = format!("h{}", self.index);
        let which = Which {
            ranged: false,
            range: 0,
            exclusive: true,
        };
        let m = self.program.rng.index(MOUNTS);
        let other = (m + 1) % MOUNTS;
        let Some(file) = self.open(m, &name)? else {
            return self.program.held("idle", "idling");
        };
        if !self.take(m, &file, which, true)? {
            return self.program.held("idle", "idling");
        }
        self.under(m, &file, &name, which)?;
        let began = now_ms();
        self.program.held("idle", "idling")?;
        let Some(second) = self.open(other, &name)? else {
            return self.release(m, file, which);
        };
        let taken = self.take(other, &second, which, false)?;
        check(!taken, || {
            format!(
                "TWO HOLDERS: {name} was held over {} ms idle through mount {m}, and mount {other} was given it",
                now_ms() - began
            )
        })?;
        self.under(m, &file, &name, which)?;
        self.release(m, file, which)?;
        if self.take(other, &second, which, true)? {
            self.under(other, &second, &name, which)?;
            self.release(other, second, which)?;
        }
        self.program.count("held_across_idle")
    }
}

pub(crate) fn run(program: Program, index: u32) -> io::Result<()> {
    let mut locks = Locks { program, index };
    loop {
        if locks.program.flag("pause").is_some() {
            if locks.program.flag("stop").is_some() {
                return locks.program.finish();
            }
            locks.program.held("pause", "paused")?;
        }
        if locks.program.flag("idle").is_some() {
            locks.idle()?;
        }
        locks.once()?;
        locks.program.pace(1);
    }
}
