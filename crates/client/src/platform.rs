//! What the platform knows and a mount cannot: that the machine was stopped,
//! restored or copied. It is told two ways. The VMClock page's counter moves at
//! every restore before any program runs, and costs one load to read. And the
//! platform says what it did, through [`Platform`], which the process holding
//! the mount keeps and every worker of it hears.
//!
//! This module is `unsafe` for its shared mappings.
#![allow(
    unsafe_code,
    reason = "shared mappings of memory another process writes or keeps"
)]
use crate::{
    pool::{End, Lane},
    sync::lock,
};
use rustix::{
    io::Errno,
    mm::{MapFlags, ProtFlags, mmap, munmap},
    thread::futex::{self, Flags, Timespec},
    time::ClockId,
};
use std::{
    ffi::c_void,
    fs::File,
    io,
    os::{fd::AsFd, unix::fs::FileExt},
    path::{Path, PathBuf},
    ptr::NonNull,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU32, AtomicU64, Ordering, fence},
    },
    thread,
    time::{Duration, Instant},
};

/// Where Linux has the VMClock page.
pub const VMCLOCK: &str = "/dev/vmclock0";
/// Each mapping's length.
pub(crate) const PAGE: usize = 4096;

/// What the one who mounts knows of this machine.
#[derive(Clone, Debug)]
pub enum Snapshots {
    /// It is never snapshotted, restored or copied: the caller states it.
    Never,
    /// It may be, and the VMClock page at this path ([`VMCLOCK`]) says when. A
    /// mount that cannot read it borrows no folder.
    Told(PathBuf),
}

/// Part of a file, mapped.
struct Map {
    base: NonNull<c_void>,
    len: usize,
}

// SAFETY: the mapping is only ever read and written through atomics, and lives
// until the value is dropped.
unsafe impl Send for Map {}
// SAFETY: as above.
unsafe impl Sync for Map {}

impl Map {
    fn new(file: &File, at: u64, len: usize, access: ProtFlags) -> io::Result<Self> {
        // SAFETY: a new mapping at an address the kernel picks; nothing else
        // in this process refers to it.
        let base = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                access,
                MapFlags::SHARED,
                file.as_fd(),
                at,
            )
        }?;
        NonNull::new(base)
            .map(|base| Self { base, len })
            .ok_or_else(|| io::Error::other("a mapping at no address"))
    }

    /// The word `at` bytes in: a multiple of four below [`PAGE`].
    fn word(&self, at: usize) -> &AtomicU32 {
        // SAFETY: inside the mapping and aligned, by the callers' constants.
        unsafe { &*self.base.as_ptr().cast::<u8>().add(at).cast::<AtomicU32>() }
    }

    /// The 8-byte word `at` bytes in, if it is aligned and inside.
    fn quad(&self, at: usize) -> Option<&AtomicU64> {
        let inside = at.checked_add(8).is_some_and(|end| end <= self.len);
        // SAFETY: inside the mapping and aligned, as just looked at; the
        // mapping starts on a page and lives as long as `self`.
        (inside && at.is_multiple_of(8))
            .then(|| unsafe { &*self.base.as_ptr().cast::<u8>().add(at).cast::<AtomicU64>() })
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        // SAFETY: mapped by `new` with this length, and borrowed by nobody.
        if let Err(e) = unsafe { munmap(self.base.as_ptr(), self.len) } {
            crate::log(format_args!("memory could not be unmapped: {e}"));
        }
    }
}

/// Words of a memory file, mapped: a store is whole, costs no system call, and
/// is in the file for whoever maps it after this process has died.
pub(crate) struct Words {
    map: Map,
    /// Where in the file the mapping starts.
    from: u64,
}

impl Words {
    /// Those of the `len` bytes at `at` of `file`.
    pub(crate) fn map(file: &File, at: u64, len: u64) -> io::Result<Self> {
        // A multiple of the largest page of any machine.
        let from = at & !0xffff;
        let len = usize::try_from(at - from + len).map_err(io::Error::other)?;
        let map = Map::new(file, from, len, ProtFlags::READ | ProtFlags::WRITE)?;
        Ok(Self { map, from })
    }

    /// The word at `at` of the file.
    pub(crate) fn at(&self, at: u64) -> io::Result<&AtomicU64> {
        at.checked_sub(self.from)
            .and_then(|at| self.map.quad(usize::try_from(at).ok()?))
            .ok_or_else(|| io::Error::other("a word that is not mapped"))
    }
}

// `struct vmclock_abi` of Linux's `uapi/linux/vmclock-abi.h`.
const MAGIC: u32 = 0x4b4c_4356;
const VERSION: u16 = 1;
const VM_GEN_COUNTER_PRESENT: u64 = 1 << 8;
const GEN_COUNTER: usize = 104;

/// The VMClock page, read-only.
pub(crate) struct VmClock(Map);

impl VmClock {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let mut head = [0; GEN_COUNTER + 8];
        file.read_exact_at(&mut head, 0)?;
        let field = |at: usize, len: usize| {
            let bytes = head.get(at..at + len).unwrap_or_default();
            bytes.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b))
        };
        if field(0, 4) != u64::from(MAGIC)
            || field(8, 2) != u64::from(VERSION)
            || field(24, 8) & VM_GEN_COUNTER_PRESENT == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a VMClock page with a generation counter",
            ));
        }
        Map::new(&file, 0, PAGE, ProtFlags::READ).map(Self)
    }

    fn generation(&self) -> u64 {
        // Inside the page by its constants. It is read-only, where a relaxed
        // load of a word is allowed.
        let Some(counter) = self.0.quad(GEN_COUNTER) else {
            return 0;
        };
        let value = u64::from_le(counter.load(Ordering::Relaxed));
        fence(Ordering::Acquire);
        value
    }
}

/// Where a mount reads the generation from.
pub(crate) enum Counter {
    /// [`Snapshots::Never`].
    Still,
    Page(VmClock),
    /// The page could not be read: it matches no generation a holder was told,
    /// so nothing held under an earlier one is answered alone.
    Unreadable,
}

impl Counter {
    pub(crate) fn generation(&self) -> u64 {
        match self {
            Self::Still => 0,
            Self::Page(page) => page.generation(),
            Self::Unreadable => u64::MAX,
        }
    }

    /// The generation as it is now, where `seen` was read a moment ago. With
    /// no counter to look at, what was seen stands.
    pub(crate) fn again(&self, seen: u64) -> u64 {
        match self {
            Self::Still => seen,
            Self::Page(_) | Self::Unreadable => self.generation(),
        }
    }
}

// The words of the platform's page in the memory file.
/// Rises with each thing said.
const SAID: usize = 0;
/// The latest thing said.
const WORD: usize = 4;
/// `SAID` as of the last thing a worker finished.
const DONE: usize = 8;
/// Whether that one was done.
const OK: usize = 12;
/// How long a sleep may take, in milliseconds.
const PATIENCE: usize = 16;
/// `SAID` of the latest thing said with the counter's value beside it, and
/// that value's two halves. A process which writes no such value leaves an
/// earlier number here, and zero before any.
const STAMPED: usize = 20;
const AT: usize = 24;

const SLEEP: u32 = 1;
const WOKE_SAME: u32 = 2;
const WOKE_COPY: u32 = 3;

/// How much longer than a worker may take its answer is waited for: the time a
/// successor of a dead one may need to start.
const SLACK: Duration = Duration::from_secs(15);

/// What a worker is told.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Word {
    Sleep(Duration),
    /// `about`: the counter's value it was said at, if its sayer reads it.
    Woke {
        copy: bool,
        about: Option<u64>,
    },
}

/// The platform's word to a mount, said by the process that holds it. A worker
/// that dies before it answers leaves it for its successor, and a sleep stands
/// until the mount is told it woke.
#[derive(Clone)]
pub struct Platform {
    page: Arc<Map>,
    one: Arc<Mutex<()>>,
    /// Read at each thing said, by the one who says.
    counter: Option<Arc<Counter>>,
}

fn sleep_on(word: &AtomicU32, seen: u32, most: Option<Duration>) {
    let most = most.map(|d| Timespec {
        tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: d.subsec_nanos().into(),
    });
    // Woken, changed already, interrupted or out of time: the caller looks.
    let _ = futex::wait(word, Flags::empty(), seen, most.as_ref());
}

fn wake(word: &AtomicU32) {
    if let Err(e) = futex::wake(word, Flags::empty(), i32::MAX.unsigned_abs()) {
        crate::log(format_args!("nobody could be woken: {e}"));
    }
}

impl Platform {
    /// The page at `at` of the memory file.
    pub(crate) fn open(memory: &File, at: u64) -> io::Result<Self> {
        let page = Map::new(memory, at, PAGE, ProtFlags::READ | ProtFlags::WRITE)?;
        Ok(Self {
            page: Arc::new(page),
            one: Arc::default(),
            counter: None,
        })
    }

    /// Say with each word the value `counter` had.
    pub(crate) fn counting(mut self, counter: Counter) -> Self {
        self.counter = Some(Arc::new(counter));
        self
    }

    /// The machine is about to sleep or be copied: nothing more is borrowed,
    /// and this returns once nothing is unsent and nothing is lent. False: not
    /// within `patience`.
    pub fn prepare_sleep(&self, patience: Duration) -> io::Result<bool> {
        self.say(SLEEP, patience, patience.saturating_add(SLACK))
    }

    /// The machine resumed: this is the one that slept, or a copy of it.
    /// Not a copy only if the original never ran again after the snapshot and no
    /// other machine starts from it (DEPLOYMENT.md, "Snapshot or fork a client
    /// machine"). The mount takes itself for a copy all the same if the server
    /// shows another has used its id since.
    pub fn woke(&self, copy: bool) -> io::Result<()> {
        let word = if copy { WOKE_COPY } else { WOKE_SAME };
        let taken = self.say(word, Duration::ZERO, SLACK)?;
        taken
            .then_some(())
            .ok_or_else(|| io::Error::other("the mount could not take the word"))
    }

    fn say(&self, word: u32, patience: Duration, limit: Duration) -> io::Result<bool> {
        let _one = self.one.lock().unwrap_or_else(PoisonError::into_inner);
        let page = &self.page;
        let patience = u32::try_from(patience.as_millis()).unwrap_or(u32::MAX);
        page.word(PATIENCE).store(patience, Ordering::Release);
        page.word(WORD).store(word, Ordering::Release);
        if let Some(counter) = &self.counter {
            let at = counter.generation();
            let halves = [at & u64::from(u32::MAX), at >> 32];
            for (half, value) in halves.into_iter().enumerate() {
                let value = u32::try_from(value).unwrap_or_default();
                page.word(AT + 4 * half).store(value, Ordering::Release);
            }
            let next = page.word(SAID).load(Ordering::Acquire).wrapping_add(1);
            page.word(STAMPED).store(next, Ordering::Release);
        }
        let said = page
            .word(SAID)
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        wake(page.word(SAID));
        let began = Instant::now();
        loop {
            let done = page.word(DONE).load(Ordering::Acquire);
            if done == said {
                return Ok(page.word(OK).load(Ordering::Acquire) != 0);
            }
            let Some(left) = limit.checked_sub(began.elapsed()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the mount did not answer the platform",
                ));
            };
            sleep_on(page.word(DONE), done, Some(left));
        }
    }

    /// Whether the last thing said is that the machine is to sleep.
    pub(crate) fn asleep(&self) -> bool {
        self.page.word(WORD).load(Ordering::Acquire) == SLEEP
    }

    /// Do what is said with `act`, on a thread of the pool, for as long as
    /// `alive` says the mount is there.
    pub(crate) fn listen(
        &self,
        end: &Arc<End>,
        alive: impl Fn() -> bool + Send + 'static,
        act: impl Fn(Word) -> bool + Send + Sync + 'static,
    ) -> io::Result<()> {
        let page = &self.page;
        Group::join(Ear {
            said: page.word(DONE).load(Ordering::Acquire),
            page: Arc::clone(page),
            lane: Lane::new(1, end)?,
            alive: Box::new(alive),
            act: Arc::new(act),
        })
    }
}

/// Do the one thing said as number `said`, and say how it went.
fn answer(page: &Map, said: u32, act: &dyn Fn(Word) -> bool) {
    let word = match page.word(WORD).load(Ordering::Acquire) {
        SLEEP => {
            let patience = page.word(PATIENCE).load(Ordering::Acquire);
            Word::Sleep(Duration::from_millis(patience.into()))
        }
        word => {
            let half = |at: usize| u64::from(page.word(at).load(Ordering::Acquire));
            let stamped = page.word(STAMPED).load(Ordering::Acquire) == said;
            Word::Woke {
                copy: word != WOKE_SAME,
                about: stamped.then(|| half(AT) | half(AT + 4) << 32),
            }
        }
    };
    page.word(OK).store(u32::from(act(word)), Ordering::Release);
    page.word(DONE).store(said, Ordering::Release);
    wake(page.word(DONE));
}

/// One mount's page, listened to.
struct Ear {
    page: Arc<Map>,
    /// The last thing said that was handed on.
    said: u32,
    lane: Arc<Lane>,
    alive: Box<dyn Fn() -> bool + Send>,
    act: Arc<dyn Fn(Word) -> bool + Send + Sync>,
}

/// The pages one thread waits on: `futex_waitv` takes 128 words, and one of
/// them says that a page was added.
const EARS: usize = 127;

#[derive(Default)]
struct Group {
    added: AtomicU32,
    ears: Mutex<Vec<Ear>>,
}

impl Group {
    /// Have some thread listen to `ear`: a new one for every [`EARS`] mounts.
    fn join(ear: Ear) -> io::Result<()> {
        static GROUPS: Mutex<Vec<Arc<Group>>> = Mutex::new(Vec::new());
        let mut groups = lock(&GROUPS);
        let room = groups.iter().find(|group| {
            let mut ears = lock(&group.ears);
            ears.retain(|ear| (ear.alive)());
            ears.len() < EARS
        });
        let group = match room {
            Some(group) => {
                lock(&group.ears).push(ear);
                Arc::clone(group)
            }
            None => {
                let group = Arc::new(Group::default());
                lock(&group.ears).push(ear);
                let listening = Arc::clone(&group);
                thread::Builder::new().spawn(move || listening.listen())?;
                groups.push(Arc::clone(&group));
                group
            }
        };
        group.added.fetch_add(1, Ordering::Release);
        wake(&group.added);
        Ok(())
    }

    fn listen(&self) {
        loop {
            let added = self.added.load(Ordering::Acquire);
            // Held over the wait, so that no page is unmapped under it.
            let mut pages = Vec::new();
            {
                let mut ears = lock(&self.ears);
                ears.retain(|ear| (ear.alive)());
                for ear in ears.iter_mut() {
                    let said = ear.page.word(SAID).load(Ordering::Acquire);
                    if said != ear.said {
                        ear.said = said;
                        let (page, act) = (Arc::clone(&ear.page), Arc::clone(&ear.act));
                        ear.lane.run(move || answer(&page, said, &*act));
                    }
                    pages.push((Arc::clone(&ear.page), said));
                }
            }
            let words = std::iter::once((&self.added, added))
                .chain(pages.iter().map(|(page, said)| (page.word(SAID), *said)));
            let waits: Vec<futex::Wait> = words.map(|(word, seen)| waiter(word, seen)).collect();
            let woken = futex::waitv(&waits, futex::WaitvFlags::empty(), None, ClockId::Monotonic);
            match woken {
                Ok(_) | Err(Errno::AGAIN | Errno::INTR) => {}
                Err(e) => {
                    crate::log(format_args!("the platform is not heard: {e}"));
                    thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }
}

/// `word` as one of the words to wait on while it is `seen`.
fn waiter(word: &AtomicU32, seen: u32) -> futex::Wait {
    let mut wait = futex::Wait::new();
    wait.val = seen.into();
    wait.uaddr = futex::WaitPtr::new(word.as_ptr().cast());
    wait.flags = futex::WaitFlags::SIZE_U32;
    wait
}
