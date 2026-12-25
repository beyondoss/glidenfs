//! The memory file that outlives the process serving the mount: the buffers the
//! kernel copies requests into, the parked area for small requests that wait,
//! and what a successor must know about each. This module is `unsafe` because
//! there is no safe way to have the kernel copy a request into memory another
//! process still holds: the buffers must be a shared mapping.
//!
//! ```text
//! header page(s) | a slot per reader, WAITING more | spare | parked entries
//! ```
//!
//! # A request that waits is never refused
//!
//! The kernel limits only its background requests (writeback, readahead,
//! RELEASE) with `max_background`; a `write`, an `O_DIRECT` write and a lock
//! wait are one per blocked thread, with no limit. So a request that must wait
//! and does not fit a parked entry stays where the kernel put it, and the
//! [`Pool`] makes another buffer ready for the reader: nothing is copied, and
//! what is in use is what the waiting programs asked to write. The slot region
//! is sparse: an unused buffer has no memory. There are [`WAITING`] of them
//! beyond the readers', one for every thread of a guest with the default
//! `pid_max`. Past that, or with no memory to lock one, a reader stops reading
//! until a wait ends. Nothing is refused, and it cannot deadlock: what a large
//! request (WRITE, SYMLINK) waits for is ended by the server and by this
//! client's own threads, never by a request still in the kernel's queue.
//!
//! Only what the kernel copies into or out of is locked: a copy that meets a
//! missing page while SIGKILL is pending fails the program's call with EIO.
//! The parked area is only ever copied by this process.
//!
//! What makes the references sound: each buffer is a disjoint range of one
//! mapping that is never unmapped, a [`Slot`] is the only handle to its range
//! and is neither `Clone` nor shared, its [`Notes`] are atomics, and the file
//! is mapped by one holder at a time: mapping takes [`claim`], which the
//! kernel gives back only when the mapping goes, with the process.
#![allow(unsafe_code)]
use super::{
    Config,
    abi::{HEADROOM, Header, IN_HEADER},
};
use crate::{log, sync::lock};
use rustix::{
    fs::{FlockOperation, MemfdFlags, flock},
    mm::{Advice, MapFlags, ProtFlags},
};
use std::{
    fs::File,
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    ptr::NonNull,
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering},
    },
};

/// The layout of the whole file. A successor that speaks another refuses.
const VERSION: u32 = 3;
const MAGIC: [u8; 8] = *b"GNFSSLOT";
/// Magic, version, slots, max_write.
const PREFIX: usize = 20;
/// Where the count of servers that have mapped the file is.
const SERVED: u64 = 24;
/// Where the number of slots ever made ready is: no request is past them, so
/// no more are looked at.
const REACHED: usize = 32;
/// Where the notes start.
const NOTES: usize = 64;
/// Buffers for requests that wait in place, beyond one for each reader:
/// Linux's default `pid_max`, so every thread can wait in a write.
pub(super) const WAITING: usize = 1 << 15;
/// Small requests that can be parked, so that they keep no large buffer.
pub(super) const PARKED: usize = 4096;
/// The longest request that can leave its slot: header and two names.
pub(super) const PARKED_SIZE: usize = 1024;
const PAGE: usize = 4096;

/// What a successor must know about the request in a buffer.
#[derive(Default)]
pub(super) struct Notes {
    /// Successors that were handed the request and have not parked it.
    pub(super) tries: AtomicU8,
    /// The caller gave up: it may not wait.
    pub(super) interrupted: AtomicU8,
    /// What the server chose for this request and a successor must choose
    /// again, plus one; 0 for nothing.
    pub(super) noted: AtomicU64,
    /// It waits for this process to finish what it did for it: a signal that
    /// does not kill does not end the wait.
    pub(super) bound: AtomicU8,
}

/// Where each part of the file is.
#[derive(Clone, Copy)]
struct Layout {
    header: usize,
    slot: usize,
    slots: usize,
}

impl Layout {
    fn of(config: Config) -> io::Result<Self> {
        let buffers = config
            .slots
            .checked_add(WAITING)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let header =
            (NOTES + buffers.saturating_add(PARKED) * size_of::<Notes>()).next_multiple_of(PAGE);
        // Whole pages: no two slots share one.
        let slot = (config.max_write as usize).next_multiple_of(PAGE) + HEADROOM;
        let layout = Self {
            header,
            slot,
            slots: buffers,
        };
        let fits = config.slots > 0
            && (buffers + 1)
                .checked_mul(slot)
                .and_then(|n| n.checked_add(header + PARKED * PARKED_SIZE))
                .is_some();
        fits.then_some(layout)
            .ok_or_else(|| io::ErrorKind::InvalidInput.into())
    }

    /// Where slot `index` is; the one after the last is the spare.
    fn slot_at(self, index: usize) -> usize {
        self.header + index * self.slot
    }

    fn parked_at(self, index: usize) -> usize {
        self.slot_at(self.slots + 1) + index * PARKED_SIZE
    }

    fn total(self) -> usize {
        self.parked_at(PARKED)
    }

    /// Every place a request can be, with the index of its notes.
    fn places(self, reached: usize) -> impl Iterator<Item = (usize, usize)> {
        let slots = (0..reached.min(self.slots)).map(move |i| (i, self.slot_at(i)));
        let parked = (0..PARKED).map(move |i| (self.slots + i, self.parked_at(i)));
        slots.chain(parked)
    }
}

/// How many slots have ever been made ready.
fn reached(file: &OwnedFd) -> io::Result<usize> {
    let mut count = [0; 8];
    rustix::io::pread(file, &mut count, REACHED as u64)?;
    Ok(usize::try_from(u64::from_ne_bytes(count)).unwrap_or(usize::MAX))
}

/// The header of the request at `at`, if one is there. Read through the file:
/// a read through the mapping would give a free buffer a page.
fn request_at(file: &OwnedFd, at: usize) -> io::Result<Option<Header>> {
    let mut header = [0; IN_HEADER];
    rustix::io::pread(file, &mut header, at as u64)?;
    Ok(Header::read(&header).filter(|h| h.len != 0))
}

fn prefix(config: Config) -> io::Result<[u8; PREFIX]> {
    let slots = u32::try_from(config.slots).map_err(|_| io::ErrorKind::InvalidInput)?;
    Ok(super::abi::packed(&[
        &MAGIC,
        &VERSION.to_ne_bytes(),
        &slots.to_ne_bytes(),
        &config.max_write.to_ne_bytes(),
    ]))
}

/// The memory file for `config`'s slots, all free (zero).
pub(super) fn memory(config: Config) -> io::Result<OwnedFd> {
    let file = rustix::fs::memfd_create("glidenfs-slots", MemfdFlags::CLOEXEC)?;
    rustix::fs::ftruncate(&file, Layout::of(config)?.total() as u64)?;
    rustix::io::pwrite(&file, &prefix(config)?, 0)?;
    Ok(file)
}

/// Have `bytes` more follow the slots in `file`, and say where they start.
pub(super) fn reserve(file: &OwnedFd, config: Config, bytes: u64) -> io::Result<u64> {
    let start = reserved(config)?;
    rustix::fs::ftruncate(file, start.saturating_add(bytes))?;
    Ok(start)
}

/// Where the bytes that follow the slots start.
pub(super) fn reserved(config: Config) -> io::Result<u64> {
    Ok(Layout::of(config)?.total().next_multiple_of(PAGE) as u64)
}

/// Refuse a file another version, or another configuration, laid out.
fn check(file: BorrowedFd<'_>, config: Config) -> io::Result<()> {
    let mut found = [0; PREFIX];
    rustix::io::pread(file, &mut found, 0)?;
    if found == prefix(config)? {
        return Ok(());
    }
    let word = |at: usize| {
        let bytes = found.get(at..at + 4).and_then(|b| b.try_into().ok());
        bytes.map_or(0, u32::from_ne_bytes)
    };
    Err(io::Error::other(format!(
        "the slots were made by layout version {} with {} slots of {}; this is version {VERSION} with {} of {}",
        word(8),
        word(12),
        word(16),
        config.slots,
        config.max_write
    )))
}

/// How many servers have got as far as serving.
pub(super) fn served(file: &OwnedFd) -> io::Result<u64> {
    let mut count = [0; 8];
    rustix::io::pread(file, &mut count, SERVED)?;
    Ok(u64::from_ne_bytes(count))
}

/// Count this server. One runs at a time, so nothing counts beside it.
pub(super) fn serving(file: &OwnedFd) -> io::Result<()> {
    let count = served(file)?.wrapping_add(1);
    rustix::io::pwrite(file, &count.to_ne_bytes(), SERVED)?;
    Ok(())
}

/// The sole right to the buffers: an exclusive lock on an open of the file of
/// its own, so that a second claim is refused, from this process too. The lock
/// lasts as long as anything refers to that open, a mapping included.
fn claim(file: &OwnedFd) -> io::Result<OwnedFd> {
    let again = format!("/proc/self/fd/{}", file.as_raw_fd());
    let own = File::options().read(true).write(true).open(again)?;
    flock(&own, FlockOperation::NonBlockingLockExclusive).map_err(|e| {
        let why = format!("the slots are another server's: {e}");
        io::Error::new(io::ErrorKind::ResourceBusy, why)
    })?;
    Ok(own.into())
}

/// The requests servers before this one took and did not answer.
pub(super) fn held(file: &OwnedFd, config: Config) -> io::Result<Vec<u64>> {
    let layout = Layout::of(config)?;
    check(file.as_fd(), config)?;
    let mut all = Vec::new();
    for (_, at) in layout.places(reached(file)?) {
        all.extend(request_at(file, at)?.map(|h| h.unique));
    }
    Ok(all)
}

/// Hand every request a dead server held to `answer`, and forget it. Refused
/// while a server runs.
pub(super) fn abandon(
    file: &OwnedFd,
    config: Config,
    answer: &mut impl FnMut(u64) -> rustix::io::Result<()>,
) -> io::Result<()> {
    let layout = Layout::of(config)?;
    check(file.as_fd(), config)?;
    let _claimed = claim(file)?;
    for (index, at) in layout.places(reached(file)?) {
        let Some(header) = request_at(file, at)? else {
            continue;
        };
        answer(header.unique)?;
        rustix::io::pwrite(file, &0u32.to_ne_bytes(), at as u64)?;
        let notes = NOTES + index * size_of::<Notes>();
        rustix::io::pwrite(file, &[0; size_of::<Notes>()], notes as u64)?;
    }
    Ok(())
}

/// One buffer: a slot, a parked entry, or the spare.
pub(super) struct Slot {
    at: NonNull<u8>,
    len: usize,
    notes: &'static Notes,
    /// Its pages may not all be present and locked: made so before the kernel
    /// copies into it again.
    loose: bool,
    /// A slot's: the count at [`REACHED`], and what it is once this one is in
    /// use.
    reach: Option<(&'static AtomicU64, u64)>,
    /// Where it goes when it is free again.
    pool: Option<Arc<Pool>>,
}

// SAFETY: a `Slot` is the only handle to its range of a mapping that lives as
// long as the process, so it may move between threads.
unsafe impl Send for Slot {}

/// The file, mapped.
pub(super) struct Memory {
    /// Ready to be read into, one for each reader.
    pub(super) free: Vec<Slot>,
    /// Holding what a dead server did not answer.
    pub(super) held: Vec<Slot>,
    /// Without memory, the lowest last, for when requests wait in place.
    pub(super) reserve: Vec<Slot>,
    pub(super) parked: Vec<Slot>,
    /// For answering a request that left its slot.
    pub(super) spare: Slot,
}

/// The slots by what a new server does with them.
struct Sorted {
    free: Vec<Slot>,
    held: Vec<Slot>,
    reserve: Vec<Slot>,
}

impl Sorted {
    /// `slots` with where each is, in order: `readers` of the free ones are
    /// made ready, and what holds a request is made ready to be answered.
    fn of(
        file: &OwnedFd,
        readers: usize,
        slots: impl Iterator<Item = (usize, Slot)>,
    ) -> io::Result<Self> {
        let used = reached(file)?;
        let (mut free, mut held, mut reserve) = (Vec::new(), Vec::new(), Vec::new());
        for (i, (at, mut slot)) in slots.enumerate() {
            if i < used && request_at(file, at)?.is_some() {
                slot.hold()?;
                held.push(slot);
            } else if free.len() < readers {
                slot.ready()?;
                free.push(slot);
            } else {
                reserve.push(slot);
            }
        }
        reserve.reverse();
        Ok(Self {
            free,
            held,
            reserve,
        })
    }
}

/// Claim `file`, map it, and lock what the kernel copies into first, with its
/// pages present.
pub(super) fn map(file: &OwnedFd, config: Config) -> io::Result<Memory> {
    let layout = Layout::of(config)?;
    check(file.as_fd(), config)?;
    // What follows the slots is the caller's ([`reserve`]).
    if rustix::fs::fstat(file)?.st_size < i64::try_from(layout.total()).unwrap_or(i64::MAX) {
        return Err(io::Error::other("the slot file has the wrong length"));
    }
    let claimed = claim(file)?;
    // SAFETY: a new mapping at an address the kernel picks, of the whole file,
    // whose length was just checked; nothing else refers to it.
    let base = unsafe {
        rustix::mm::mmap(
            std::ptr::null_mut(),
            layout.total(),
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::SHARED,
            // Through the claim's own open: the mapping keeps the lock.
            claimed.as_fd(),
            0,
        )
    }?;
    let base = NonNull::new(base.cast::<u8>()).ok_or(io::ErrorKind::Other)?;
    let buffer = |index: usize, offset: usize, len: usize| Slot {
        // SAFETY: the callers' offsets are inside the mapping.
        at: unsafe { base.add(offset) },
        len,
        // SAFETY: inside the header, which only holds atomics there; the
        // mapping is never removed.
        notes: unsafe { base.add(NOTES).cast::<Notes>().add(index).as_ref() },
        loose: false,
        reach: None,
        pool: None,
    };
    // SAFETY: an aligned word of the header that only holds this atomic; the
    // mapping is never removed.
    let count = unsafe { base.add(REACHED).cast::<AtomicU64>().as_ref() };
    // A slot is loose until made ready; a parked entry is never locked.
    let slot = |i: usize| Slot {
        loose: true,
        reach: Some((count, i as u64 + 1)),
        ..buffer(i, layout.slot_at(i), layout.slot)
    };
    let entry = |i: usize| buffer(layout.slots + i, layout.parked_at(i), PARKED_SIZE);
    let slots = (0..layout.slots).map(|i| (layout.slot_at(i), slot(i)));
    let Sorted {
        free,
        held,
        reserve,
    } = Sorted::of(file, config.slots, slots)?;
    // Never holds a request, so its notes are nobody's.
    let mut spare = Slot {
        reach: None,
        ..slot(layout.slots)
    };
    spare.ready()?;
    Ok(Memory {
        free,
        held,
        reserve,
        parked: (0..PARKED).map(entry).collect(),
        spare,
    })
}

impl Slot {
    fn bytes(&self) -> &[u8] {
        // SAFETY: the buffer's own range; `&self` excludes the writers, which
        // take `&mut self`.
        unsafe { std::slice::from_raw_parts(self.at.as_ptr(), self.len) }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: the buffer's own range, borrowed exclusively.
        unsafe { std::slice::from_raw_parts_mut(self.at.as_ptr(), self.len) }
    }

    /// The first word, a held request's length, which says whether there is one.
    fn committed(&self) -> &AtomicU32 {
        // SAFETY: the buffer is at least a word long and page or 1 KiB aligned.
        unsafe { AtomicU32::from_ptr(self.at.as_ptr().cast()) }
    }

    pub(super) fn notes(&self) -> &'static Notes {
        self.notes
    }

    /// The request held here, if the buffer is not free.
    pub(super) fn header(&self) -> Option<Header> {
        Header::read(self.bytes()).filter(|h| h.len != 0)
    }

    /// The held request's arguments.
    pub(super) fn body(&self) -> &[u8] {
        let end = self.header().map_or(0, |h| h.len as usize);
        self.bytes().get(IN_HEADER..end).unwrap_or_default()
    }

    /// Have the first `len` bytes' pages present and locked. Page tables are
    /// per process: a successor's are empty until this.
    fn lock(&mut self, len: usize) -> io::Result<()> {
        if let Some((count, this)) = self.reach {
            count.fetch_max(this, Ordering::Release);
        }
        let at = self.at.as_ptr().cast();
        let len = len.next_multiple_of(PAGE).min(self.len);
        // SAFETY: a range of the buffer's own; neither call changes content.
        unsafe {
            rustix::mm::madvise(at, len, Advice::LinuxPopulateWrite)?;
            rustix::mm::mlock(at, len)?;
        }
        self.loose = len < self.len;
        Ok(())
    }

    /// Ready for the kernel to copy a request into.
    fn ready(&mut self) -> io::Result<()> {
        self.lock(self.len)
    }

    /// Ready to be answered: only what the held request is in.
    fn hold(&mut self) -> io::Result<()> {
        let len = self.header().map_or(0, |h| h.len as usize);
        self.lock(len)
    }

    /// Whether an answer laid out past the request could meet a missing page.
    pub(super) fn loose(&self) -> bool {
        self.loose
    }

    /// Give back the memory from the first page past `keep` bytes.
    fn give_back(&mut self, keep: usize) {
        let keep = keep.next_multiple_of(PAGE);
        let Some(len) = self.len.checked_sub(keep).filter(|&len| len != 0) else {
            return;
        };
        // SAFETY: a range inside this buffer, which `&mut self` holds alone,
        // past what is kept; its pages are the file's, and read as zero after.
        let gave = unsafe {
            let at = self.at.add(keep).as_ptr().cast();
            rustix::mm::munlock(at, len)
                .and_then(|()| rustix::mm::madvise(at, len, Advice::LinuxRemove))
        };
        self.loose = true;
        if let Err(e) = gave {
            log(format_args!("a buffer's memory stays: {e}"));
        }
    }

    /// The request held here will wait in place: keep only its own pages.
    pub(super) fn trim(&mut self) {
        if let Some(header) = self.header() {
            self.give_back(header.len as usize);
        }
    }

    /// Have the kernel copy the next request here. The slot is free until it
    /// has, so a process that dies waiting leaves nothing behind.
    pub(super) fn read(&mut self, device: BorrowedFd<'_>) -> rustix::io::Result<()> {
        rustix::io::read(device, self.bytes_mut())?;
        Ok(())
    }

    /// The room after the held request, where its answer can be laid out
    /// without losing the request.
    pub(super) fn after_request(&mut self) -> &mut [u8] {
        let end = self.header().map_or(0, |h| h.len as usize);
        self.bytes_mut()
            .get_mut(end.next_multiple_of(8)..)
            .unwrap_or_default()
    }

    /// The whole buffer, for the spare, which holds no request.
    pub(super) fn whole(&mut self) -> &mut [u8] {
        self.bytes_mut()
    }

    /// Copy `from`'s request here if it fits. Its length goes last, so a
    /// process that dies half way leaves this buffer free.
    pub(super) fn copy_from(&mut self, from: &Slot) -> bool {
        let Some(len) = from.header().map(|h| h.len) else {
            return false;
        };
        let (Some(to), Some(source)) = (
            self.bytes_mut().get_mut(4..len as usize),
            from.bytes().get(4..len as usize),
        ) else {
            return false;
        };
        to.copy_from_slice(source);
        self.committed().store(len, Ordering::Release);
        true
    }

    pub(super) fn is_from(&self, pool: &Arc<Pool>) -> bool {
        self.pool.as_ref().is_some_and(|p| Arc::ptr_eq(p, pool))
    }

    pub(super) fn returning_to(mut self, pool: &Arc<Pool>) -> Self {
        self.pool = Some(Arc::clone(pool));
        self
    }

    /// The request is answered, or has moved: forget it.
    pub(super) fn free(mut self) {
        self.committed().store(0, Ordering::Release);
        self.notes.tries.store(0, Ordering::Relaxed);
        self.notes.interrupted.store(0, Ordering::Relaxed);
        self.notes.noted.store(0, Ordering::Relaxed);
        self.notes.bound.store(0, Ordering::Relaxed);
        if let Some(pool) = self.pool.take() {
            pool.put(self);
        }
    }
}

/// The buffers of one kind: enough of them ready that every reader has one,
/// however many hold a request that waits.
pub(super) struct Pool {
    free: Mutex<Free>,
    returned: Condvar,
}

/// The buffers not in use, and the counts that say how many should be ready.
struct Free {
    ready: Vec<Slot>,
    /// Without memory.
    reserve: Vec<Slot>,
    /// Buffers not in the reserve: ready, being read into, or holding.
    active: usize,
    /// Of those, the ones holding a request that waits in place.
    aside: usize,
    /// Active buffers wanted besides the ones set aside.
    keep: usize,
    /// Readers waiting for one.
    waiting: usize,
}

impl Free {
    fn wanted(&self) -> usize {
        self.keep.saturating_add(self.aside)
    }
}

impl Pool {
    /// `held` more buffers hold requests of a dead server: they come back
    /// through [`Slot::free`].
    pub(super) fn new(ready: Vec<Slot>, reserve: Vec<Slot>, held: usize) -> Self {
        let keep = ready.len();
        Self::of(ready, reserve, keep + held, keep)
    }

    /// A pool that keeps every buffer it has, as the parked entries are.
    pub(super) fn fixed(ready: Vec<Slot>) -> Self {
        Self::of(ready, Vec::new(), 0, usize::MAX)
    }

    fn of(ready: Vec<Slot>, reserve: Vec<Slot>, active: usize, keep: usize) -> Self {
        Self {
            free: Mutex::new(Free {
                ready,
                reserve,
                active,
                aside: 0,
                keep,
                waiting: 0,
            }),
            returned: Condvar::new(),
        }
    }

    fn free(&self) -> std::sync::MutexGuard<'_, Free> {
        lock(&self.free)
    }

    /// Wait for a free buffer.
    pub(super) fn take(self: &Arc<Self>) -> Slot {
        let mut free = self.free();
        loop {
            if let Some(slot) = free.ready.pop() {
                return slot.returning_to(self);
            }
            free.waiting += 1;
            free = self
                .returned
                .wait(free)
                .unwrap_or_else(PoisonError::into_inner);
            free.waiting -= 1;
        }
    }

    pub(super) fn try_take(self: &Arc<Self>) -> Option<Slot> {
        let slot = self.free().ready.pop()?;
        Some(slot.returning_to(self))
    }

    /// One buffer now holds a request that waits. [`Pool::refill`] follows.
    pub(super) fn set_aside(&self) {
        self.free().aside += 1;
    }

    /// Have a buffer ready in place of one set aside.
    pub(super) fn refill(&self) {
        let mut free = self.free();
        if free.active >= free.wanted() {
            return;
        }
        let Some(mut slot) = free.reserve.pop() else {
            drop(free);
            log(format_args!(
                "over {WAITING} requests wait in place; reading waits"
            ));
            return;
        };
        free.active += 1;
        // Not under the lock: it faults a megabyte in.
        drop(free);
        match slot.ready() {
            Ok(()) => self.offer(slot),
            Err(e) => {
                log(format_args!(
                    "no memory to read another request with, reading waits: {e}"
                ));
                self.retire(slot);
            }
        }
    }

    /// A request that waited in place no longer does.
    pub(super) fn resumed(&self) {
        self.free().aside -= 1;
    }

    fn put(&self, mut slot: Slot) {
        let surplus = {
            let free = self.free();
            free.active > free.wanted()
        };
        if surplus {
            return self.retire(slot);
        }
        if slot.loose
            && let Err(e) = slot.ready()
        {
            // Usable all the same: the kernel's copy faults the pages in.
            log(format_args!("a buffer stays unlocked: {e}"));
        }
        self.offer(slot);
    }

    fn retire(&self, mut slot: Slot) {
        slot.give_back(0);
        let mut free = self.free();
        free.active -= 1;
        free.reserve.push(slot);
    }

    fn offer(&self, slot: Slot) {
        let mut free = self.free();
        free.ready.push(slot);
        // A signal is a system call, made for every request if not asked.
        let waited = free.waiting > 0;
        drop(free);
        if waited {
            self.returned.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unit test: two mappings would hand out one range twice, and safe code
    /// could ask for them by serving twice. A dead holder's claim ends with its
    /// mapping, which `tests/restart.rs` shows thousands of times.
    #[test]
    fn the_slots_are_mapped_once() -> io::Result<()> {
        let config = Config {
            slots: 2,
            max_write: 4096,
            flags: 0,
        };
        let file = memory(config)?;
        let _mapped = map(&file, config)?;
        let again = map(&file.try_clone()?, config).err().map(|e| e.kind());
        assert_eq!(again, Some(io::ErrorKind::ResourceBusy));
        Ok(())
    }

    /// A unit test: a file another layout made is refused loudly, and a real
    /// upgrade needs two builds.
    #[test]
    fn another_layout_is_refused() -> io::Result<()> {
        let config = Config {
            slots: 2,
            max_write: 4096,
            flags: 0,
        };
        let file = memory(config)?;
        check(file.as_fd(), config)?;
        let other = Config { slots: 3, ..config };
        assert!(check(file.as_fd(), other).is_err());
        rustix::io::pwrite(&file, &(VERSION + 1).to_ne_bytes(), 8)?;
        let refused = check(file.as_fd(), config).err().map(|e| e.to_string());
        let named = format!("layout version {}", VERSION + 1);
        assert!(refused.is_some_and(|m| m.contains(&named)));
        Ok(())
    }
}
