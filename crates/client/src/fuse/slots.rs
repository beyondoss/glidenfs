//! The memory file that outlives the process serving the mount: the buffers the
//! kernel copies requests into, the parked area for requests that wait, and
//! what a successor must know about each. This module is `unsafe` because
//! there is no safe way to have the kernel copy a request into memory another
//! process still holds: the buffers must be a shared mapping.
//!
//! ```text
//! header page(s) | slots | one spare answer buffer | parked entries
//! <------------------ locked ------------------>    <- pageable ->
//! ```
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
use crate::sync::lock;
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
const VERSION: u32 = 2;
const MAGIC: [u8; 8] = *b"GNFSSLOT";
/// Magic, version, slots, max_write.
const PREFIX: usize = 20;
/// Where the count of servers that have mapped the file is.
const SERVED: u64 = 24;
/// Where the notes start.
const NOTES: usize = 64;
/// Requests that can be parked, so that a waiting program holds no slot.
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
        let header = (NOTES + (config.slots + PARKED) * size_of::<Notes>()).next_multiple_of(PAGE);
        // Whole pages: no two slots share one.
        let slot = (config.max_write as usize).next_multiple_of(PAGE) + HEADROOM;
        let layout = Self {
            header,
            slot,
            slots: config.slots,
        };
        let fits = config.slots > 0
            && (config.slots + 1)
                .checked_mul(slot)
                .and_then(|n| n.checked_add(header + PARKED * PARKED_SIZE))
                .is_some();
        fits.then_some(layout)
            .ok_or_else(|| io::ErrorKind::InvalidInput.into())
    }

    /// The part that is locked: header, slots and the spare.
    fn locked(self) -> usize {
        self.header + (self.slots + 1) * self.slot
    }

    fn total(self) -> usize {
        self.locked() + PARKED * PARKED_SIZE
    }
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
    let slots = (0..config.slots).map(|i| layout.header + i * layout.slot);
    let parked = (0..PARKED).map(|i| layout.locked() + i * PARKED_SIZE);
    let mut all = Vec::new();
    for at in slots.chain(parked) {
        let mut header = [0; IN_HEADER];
        rustix::io::pread(file, &mut header, at as u64)?;
        all.extend(
            Header::read(&header)
                .filter(|h| h.len != 0)
                .map(|h| h.unique),
        );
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
    let slots = (0..config.slots).map(|i| (i, layout.header + i * layout.slot));
    let parked = (0..PARKED).map(|i| (config.slots + i, layout.locked() + i * PARKED_SIZE));
    for (index, at) in slots.chain(parked) {
        let mut header = [0; IN_HEADER];
        rustix::io::pread(file, &mut header, at as u64)?;
        let Some(header) = Header::read(&header).filter(|h| h.len != 0) else {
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
    /// Where it goes when it is free again.
    pool: Option<Arc<Pool>>,
}

// SAFETY: a `Slot` is the only handle to its range of a mapping that lives as
// long as the process, so it may move between threads.
unsafe impl Send for Slot {}

/// The file, mapped.
pub(super) struct Memory {
    pub(super) slots: Vec<Slot>,
    pub(super) parked: Vec<Slot>,
    /// For answering a request that left its slot.
    pub(super) spare: Slot,
}

/// Claim `file`, map it, lock what the kernel copies into, and have its pages
/// present.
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
    // Page tables are per process: a successor's are empty until this.
    // SAFETY: a range inside the mapping just made; neither call changes content.
    unsafe {
        rustix::mm::madvise(base, layout.locked(), Advice::LinuxPopulateWrite)?;
        rustix::mm::mlock(base, layout.locked())?;
    }
    let base = NonNull::new(base.cast::<u8>()).ok_or(io::ErrorKind::Other)?;
    let buffer = |index: usize, offset: usize, len: usize| Slot {
        // SAFETY: the callers' offsets are inside the mapping.
        at: unsafe { base.add(offset) },
        len,
        // SAFETY: inside the header, which only holds atomics there; the
        // mapping is never removed.
        notes: unsafe { base.add(NOTES).cast::<Notes>().add(index).as_ref() },
        pool: None,
    };
    let slot = |i: usize| buffer(i, layout.header + i * layout.slot, layout.slot);
    let entry = |i: usize| {
        let offset = layout.locked() + i * PARKED_SIZE;
        buffer(config.slots + i, offset, PARKED_SIZE)
    };
    Ok(Memory {
        slots: (0..config.slots).map(slot).collect(),
        parked: (0..PARKED).map(entry).collect(),
        // Never holds a request, so its notes are nobody's.
        spare: slot(config.slots),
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
        if let Some(pool) = self.pool.take() {
            pool.put(self);
        }
    }
}

/// The free buffers of one kind.
pub(super) struct Pool {
    free: Mutex<Free>,
    returned: Condvar,
}

/// The buffers not in use, and how many wait for one.
struct Free {
    slots: Vec<Slot>,
    waiting: usize,
}

impl Pool {
    pub(super) fn new(free: Vec<Slot>) -> Self {
        Self {
            free: Mutex::new(Free {
                slots: free,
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
            if let Some(slot) = free.slots.pop() {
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
        let slot = self.free().slots.pop()?;
        Some(slot.returning_to(self))
    }

    fn put(&self, slot: Slot) {
        let mut free = self.free();
        free.slots.push(slot);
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
