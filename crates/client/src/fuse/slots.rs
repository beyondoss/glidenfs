//! Request buffers in a memory file that outlives the process reading into
//! them. This module is `unsafe` because there is no safe way to have the
//! kernel copy a request into memory another process still holds: the buffers
//! must be a shared mapping.
//!
//! What makes the references sound: each slot is a disjoint range of one
//! mapping that is never unmapped, a [`Slot`] is the only handle to its range
//! and is neither `Clone` nor shared, and only one server process maps the
//! file at a time (the parent starts a successor after it has reaped the
//! last).
#![allow(unsafe_code)]
use super::{
    Config,
    abi::{HEADROOM, Header, IN_HEADER},
};
use rustix::{
    fs::MemfdFlags,
    mm::{Advice, MapFlags, ProtFlags},
};
use std::{
    io,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    ptr::NonNull,
    sync::{Arc, Condvar, Mutex, PoisonError},
};

fn size(config: Config) -> usize {
    // Whole pages: no two slots share one.
    (config.max_write as usize).next_multiple_of(4096) + HEADROOM
}

fn total(config: Config) -> io::Result<usize> {
    size(config)
        .checked_mul(config.slots)
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

/// The memory file for `config`'s slots, all free (zero).
pub(super) fn memory(config: Config) -> io::Result<OwnedFd> {
    let file = rustix::fs::memfd_create("glidenfs-slots", MemfdFlags::CLOEXEC)?;
    rustix::fs::ftruncate(&file, total(config)? as u64)?;
    Ok(file)
}

/// One request buffer.
pub(super) struct Slot {
    at: NonNull<u8>,
    len: usize,
    /// Where it goes when it is free again.
    pool: Option<Arc<Pool>>,
}

// SAFETY: a `Slot` is the only handle to its range of a mapping that lives as
// long as the process, so it may move between threads.
unsafe impl Send for Slot {}

/// Every slot of `config`, mapped from `file`, with its pages present.
pub(super) struct Slots;

impl Slots {
    pub(super) fn map(file: OwnedFd, config: Config) -> io::Result<Vec<Slot>> {
        let (len, total) = (size(config), total(config)?);
        if rustix::fs::fstat(&file)?.st_size != i64::try_from(total).unwrap_or(-1) {
            return Err(io::Error::other(
                "the slots were made for another configuration",
            ));
        }
        // SAFETY: a new mapping at an address the kernel picks, of the whole
        // file, whose size was just checked; nothing else refers to it.
        let base = unsafe {
            rustix::mm::mmap(
                std::ptr::null_mut(),
                total,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                file.as_fd(),
                0,
            )
        }?;
        // Page tables are per process: a successor's are empty until this.
        // SAFETY: the range just mapped; populating changes no content.
        unsafe { rustix::mm::madvise(base, total, Advice::LinuxPopulateWrite) }?;
        let base = NonNull::new(base.cast::<u8>()).ok_or(io::ErrorKind::Other)?;
        Ok((0..config.slots)
            .map(|i| Slot {
                // SAFETY: `i < slots`, so the offset is inside the mapping.
                at: unsafe { base.add(i * len) },
                len,
                pool: None,
            })
            .collect())
    }
}

impl Slot {
    fn bytes(&self) -> &[u8] {
        // SAFETY: the slot's own range; `&self` excludes the writers, which
        // take `&mut self`.
        unsafe { std::slice::from_raw_parts(self.at.as_ptr(), self.len) }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: the slot's own range, borrowed exclusively.
        unsafe { std::slice::from_raw_parts_mut(self.at.as_ptr(), self.len) }
    }

    /// The request held here, if the slot is not free.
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

    pub(super) fn returning_to(mut self, pool: Arc<Pool>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// The request is answered: forget it.
    pub(super) fn free(mut self) {
        if let Some(header) = self.bytes_mut().get_mut(..IN_HEADER) {
            header.fill(0);
        }
        if let Some(pool) = self.pool.take() {
            pool.put(self);
        }
    }
}

/// The free slots.
pub(super) struct Pool {
    free: Mutex<Vec<Slot>>,
    returned: Condvar,
}

impl Pool {
    pub(super) fn new(free: Vec<Slot>) -> Self {
        Self {
            free: Mutex::new(free),
            returned: Condvar::new(),
        }
    }

    /// Wait for a free slot. The list is whole under a poisoned lock: each
    /// change to it is one push or pop.
    pub(super) fn take(self: &Arc<Self>) -> io::Result<Slot> {
        let mut free = self.free.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(slot) = free.pop() {
                return Ok(slot.returning_to(Arc::clone(self)));
            }
            free = self
                .returned
                .wait(free)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn put(&self, slot: Slot) {
        self.free
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(slot);
        self.returned.notify_one();
    }
}
