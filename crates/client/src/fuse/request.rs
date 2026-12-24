//! A request the kernel waits on: where it is held, how it is answered, and
//! how it waits without holding a reader's slot.
use super::{
    Header, abi,
    call::Call,
    slots::{Pool, Slot},
};
use crate::log;
use crate::sync::lock;
use rustix::io::Errno;
use std::{
    collections::HashMap,
    os::fd::{AsFd, OwnedFd},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU8, Ordering},
    },
};

/// Where a request that has not been answered is.
pub(super) enum Live {
    /// With the file system.
    Running(&'static super::slots::Notes),
    /// Waiting here, until resumed or interrupted.
    Waiting(Slot),
}

#[derive(Default)]
pub(super) struct Room {
    /// By `unique`.
    pub(super) live: HashMap<u64, Live>,
}

/// What requests share.
pub(super) struct Shared {
    pub(super) device: OwnedFd,
    pub(super) slots: Arc<Pool>,
    pub(super) parked: Arc<Pool>,
    /// For answering a request that left its slot.
    pub(super) spare: Mutex<Slot>,
    pub(super) room: Mutex<Room>,
}

impl Shared {
    pub(super) fn room(&self) -> MutexGuard<'_, Room> {
        lock(&self.room)
    }

    /// Write the answer from locked memory: the request's own slot past the
    /// request, so that a process killed here still holds it.
    fn send(&self, slot: &mut Slot, unique: u64, error: i32, data: &[u8]) {
        let device = self.device.as_fd();
        let mut spare;
        let loose = slot.loose();
        let mut out = slot.after_request();
        if loose || out.len() < abi::OUT_HEADER + data.len() {
            spare = lock(&self.spare);
            out = spare.whole();
        }
        if let Err(e) = abi::reply(device, out, unique, error, data) {
            // The kernel still waits for this request, so answer it with what
            // it cannot refuse, or its program hangs.
            log(format_args!(
                "the reply to {unique} was refused: {e}; answering EIO"
            ));
            let failed = abi::error_of(Errno::IO);
            if let Err(e) = abi::reply(device, out, unique, failed, &[]) {
                log(format_args!("EIO to {unique} was refused too: {e}"));
            }
        }
    }

    /// Answer the request in `slot` and let go of it.
    pub(super) fn answer(&self, mut slot: Slot, error: i32, data: &[u8]) {
        let Some(header) = slot.header() else {
            return slot.free();
        };
        self.room().live.remove(&header.unique);
        self.send(&mut slot, header.unique, error, data);
        slot.free();
    }

    fn refuse(&self, slot: Slot, error: Errno) {
        self.answer(slot, abi::error_of(error), &[]);
    }

    /// The request named `unique` is to stop waiting, or never to start.
    /// False: it is not known here (yet).
    pub(super) fn interrupt(&self, unique: u64) -> bool {
        let slot = {
            let mut room = self.room();
            match room.live.get(&unique) {
                None => return false,
                Some(Live::Running(notes)) => {
                    notes.interrupted.store(1, Ordering::Relaxed);
                    return true;
                }
                Some(Live::Waiting(_)) => self.unpark(&mut room, unique),
            }
        };
        if let Some(slot) = slot {
            self.refuse(slot, Errno::INTR);
        }
        true
    }

    /// Take a waiting request out of the room.
    fn unpark(&self, room: &mut Room, unique: u64) -> Option<Slot> {
        match room.live.remove(&unique)? {
            Live::Waiting(slot) => {
                if slot.is_from(&self.slots) {
                    self.slots.resumed();
                }
                Some(slot)
            }
            running @ Live::Running(_) => {
                room.live.insert(unique, running);
                None
            }
        }
    }

    /// Put the request in `slot` to wait: in a parked entry if it is small and
    /// one is free, else where it is, with another buffer made ready for the
    /// readers. `Err`: its caller has given up.
    fn park(&self, slot: Slot, unique: u64) -> Result<(), Slot> {
        let mut in_place = false;
        let mut room = self.room();
        if slot.notes().interrupted.load(Ordering::Relaxed) != 0 {
            return Err(slot);
        }
        let kept = match self.entry_for(&slot) {
            Some(entry) => {
                slot.free();
                entry
            }
            None => {
                let mut slot = slot;
                // A request parked before is where it may stay.
                if slot.is_from(&self.slots) {
                    slot.trim();
                    self.slots.set_aside();
                    in_place = true;
                }
                slot
            }
        };
        // It waits, so it is not what kills its servers.
        kept.notes().tries.store(0, Ordering::Relaxed);
        room.live.insert(unique, Live::Waiting(kept));
        drop(room);
        // Not under the room's lock: it faults a megabyte in.
        if in_place {
            self.slots.refill();
        }
        Ok(())
    }

    /// A parked entry holding a copy of the request in `slot`.
    fn entry_for(&self, slot: &Slot) -> Option<Slot> {
        let small = slot
            .header()
            .is_some_and(|h| h.len as usize <= super::slots::PARKED_SIZE);
        if !small || !slot.is_from(&self.slots) {
            return None;
        }
        let mut entry = self.parked.try_take()?;
        if entry.copy_from(slot) {
            Some(entry)
        } else {
            entry.free();
            None
        }
    }
}

/// One request the kernel waits on.
pub struct Request {
    slot: Option<Slot>,
    shared: Arc<Shared>,
    header: Header,
    recovered: bool,
}

impl Request {
    pub(super) fn new(slot: Slot, shared: Arc<Shared>, header: Header, recovered: bool) -> Self {
        shared
            .room()
            .live
            .insert(header.unique, Live::Running(slot.notes()));
        Self {
            slot: Some(slot),
            shared,
            header,
            recovered,
        }
    }

    /// Who asks for what.
    pub fn header(&self) -> Header {
        self.header
    }

    /// The kernel's name for this request, never used twice on one mount.
    pub fn unique(&self) -> u64 {
        self.header.unique
    }

    /// Set once the program that asked is signalled, for a file system that
    /// waits on something itself. Good until the request is answered.
    pub fn interruption(&self) -> Option<&'static AtomicU8> {
        Some(&self.slot.as_ref()?.notes().interrupted)
    }

    /// A process that died held this request: it may have run, and have been
    /// answered.
    pub fn recovered(&self) -> bool {
        self.recovered
    }

    /// What [`Request::note`] kept for this request, in this server or one
    /// that died.
    pub fn noted(&self) -> Option<u64> {
        let noted = self.slot.as_ref()?.notes().noted.load(Ordering::Relaxed);
        noted.checked_sub(1)
    }

    /// Keep a choice made for this request, before anything that depends on
    /// it is done.
    pub fn note(&self, value: u64) {
        if let Some(slot) = &self.slot {
            slot.notes()
                .noted
                .store(value.saturating_add(1), Ordering::Release);
        }
    }

    /// The arguments that follow the header.
    pub fn body(&self) -> &[u8] {
        self.slot.as_ref().map_or(&[], Slot::body)
    }

    /// What is asked, or `None` for a request this transport cannot read.
    pub fn call(&self) -> Option<Call<'_>> {
        Call::read(self.header.opcode, self.body())
    }

    /// Answer with a result.
    pub fn reply(mut self, data: &[u8]) {
        self.finish(0, data);
    }

    /// Answer with an error number.
    pub fn fail(mut self, error: Errno) {
        self.finish(abi::error_of(error), &[]);
    }

    /// The kernel expects no answer (FORGET).
    pub fn done(mut self) {
        if let Some(slot) = self.slot.take() {
            self.shared.room().live.remove(&self.header.unique);
            slot.free();
        }
    }

    /// Let this request wait for something that is not its own to do, without
    /// holding up the readers, so that whatever ends the wait can still be
    /// read. The caller keeps the returned ticket.
    ///
    /// `None`: its caller gave up and it has been answered EINTR. No request
    /// is refused for want of a place to wait (`slots.rs`).
    pub fn wait(mut self) -> Option<Waiting> {
        let slot = self.slot.take()?;
        let unique = self.header.unique;
        if let Err(slot) = self.shared.park(slot, unique) {
            self.shared.refuse(slot, Errno::INTR);
            return None;
        }
        Some(Waiting {
            shared: Arc::clone(&self.shared),
            header: self.header,
            recovered: self.recovered,
        })
    }

    fn finish(&mut self, error: i32, data: &[u8]) {
        if let Some(slot) = self.slot.take() {
            self.shared.answer(slot, error, data);
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        // A file system that loses a request must not leave a program hung.
        // One that panics is replaced, and its successor gets the request.
        if !std::thread::panicking() {
            self.finish(abi::error_of(Errno::IO), &[]);
        }
    }
}

/// A request that waits.
pub struct Waiting {
    shared: Arc<Shared>,
    header: Header,
    recovered: bool,
}

impl Waiting {
    /// The kernel's name for the request.
    pub fn unique(&self) -> u64 {
        self.header.unique
    }

    fn take(&self) -> Option<Slot> {
        let mut room = self.shared.room();
        let slot = self.shared.unpark(&mut room, self.header.unique)?;
        room.live
            .insert(self.header.unique, Live::Running(slot.notes()));
        Some(slot)
    }

    /// The request, to answer now. `None`: its caller gave up and it has been
    /// answered.
    pub fn resume(self) -> Option<Request> {
        Some(Request {
            slot: Some(self.take()?),
            shared: Arc::clone(&self.shared),
            header: self.header,
            recovered: self.recovered,
        })
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        // Never resumed: its program must not wait for ever.
        if !std::thread::panicking()
            && let Some(slot) = self.take()
        {
            self.shared.refuse(slot, Errno::IO);
        }
    }
}
