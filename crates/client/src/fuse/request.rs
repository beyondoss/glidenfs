//! A request the kernel waits on: where it is held, how it is answered, and
//! how it waits without holding a reader's slot.
use super::{
    Header, abi,
    call::Call,
    signals::ends_wait,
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
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

/// How often a signalled call that waits is looked at for a kill.
const LOOK: Duration = Duration::from_millis(100);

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
    /// A thread is looking after signalled calls that wait.
    watching: bool,
}

/// What requests share.
pub(super) struct Shared {
    pub(super) device: OwnedFd,
    pub(super) slots: Arc<Pool>,
    pub(super) parked: Arc<Pool>,
    /// For answering a request that left its slot.
    pub(super) spare: Mutex<Slot>,
    pub(super) room: Mutex<Room>,
    /// One for each reader.
    pub(super) intakes: Box<[Intake]>,
}

/// Odd from before a reader asks the kernel for a request until
/// [`Filesystem::taken`](super::Filesystem::taken) has had it. Only its reader
/// writes it, and each has a cache line pair to itself: readers share nothing.
#[derive(Default)]
#[repr(align(128))]
pub(super) struct Intake(AtomicU64);

impl Intake {
    pub(super) fn begin(&self) {
        // Before the read: the kernel's queue lock orders this ahead of
        // whatever a later request's reader does.
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    pub(super) fn end(&self) {
        self.0.fetch_add(1, Ordering::Release);
    }

    /// Returns once the read under way now, if any, has ended. Reads do not
    /// block, so this is short.
    fn pass(&self) {
        let seen = self.0.load(Ordering::SeqCst);
        while seen & 1 != 0 && self.0.load(Ordering::Acquire) == seen {
            thread::yield_now();
        }
    }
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

    /// The program of the request named `unique` was signalled. If that ends
    /// its wait ([`ends_wait`]) it stops waiting, or never starts. False: the
    /// request is not known here (yet).
    pub(super) fn interrupt(self: &Arc<Self>, unique: u64) -> bool {
        let slot = {
            let mut room = self.room();
            match room.live.get(&unique) {
                None => return false,
                Some(Live::Running(notes)) => {
                    notes.interrupted.store(1, Ordering::Relaxed);
                    return true;
                }
                Some(Live::Waiting(slot)) => {
                    if ends(slot) {
                        self.unpark(&mut room, unique)
                    } else {
                        slot.notes().interrupted.store(1, Ordering::Relaxed);
                        self.watch(&mut room);
                        return true;
                    }
                }
            }
        };
        if let Some(slot) = slot {
            self.refuse(slot, Errno::INTR);
        }
        true
    }

    /// The kernel says once that a program was signalled, and nothing when a
    /// kill follows: while signalled calls wait, a thread looks.
    fn watch(self: &Arc<Self>, room: &mut Room) {
        if room.watching {
            return;
        }
        let shared = Arc::clone(self);
        let started = thread::Builder::new().spawn(move || while shared.end_the_killed() {});
        match started {
            Ok(_) => room.watching = true,
            Err(e) => log(format_args!(
                "a kill of a waiting program may not be seen: {e}"
            )),
        }
    }

    /// One look. False: no signalled call waits any more.
    fn end_the_killed(&self) -> bool {
        thread::sleep(LOOK);
        let ending: Vec<Slot> = {
            let mut room = self.room();
            let signalled: Vec<(u64, bool)> = room
                .live
                .iter()
                .filter_map(|(unique, live)| match live {
                    Live::Waiting(slot) => {
                        let flag = slot.notes().interrupted.load(Ordering::Relaxed);
                        (flag != 0).then(|| (*unique, ends(slot)))
                    }
                    Live::Running(_) => None,
                })
                .collect();
            if signalled.is_empty() {
                room.watching = false;
                return false;
            }
            let killed = signalled.into_iter().filter(|(_, ends)| *ends);
            killed
                .filter_map(|(unique, _)| self.unpark(&mut room, unique))
                .collect()
        };
        for slot in ending {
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
    fn park(self: &Arc<Self>, slot: Slot, unique: u64) -> Result<(), Slot> {
        let mut in_place = false;
        let mut room = self.room();
        let signalled = slot.notes().interrupted.load(Ordering::Relaxed);
        let bound = slot.notes().bound.load(Ordering::Relaxed);
        if signalled != 0 && ends(&slot) {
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
        // A parked copy starts with notes of its own.
        kept.notes().interrupted.store(signalled, Ordering::Relaxed);
        kept.notes().bound.store(bound, Ordering::Relaxed);
        room.live.insert(unique, Live::Waiting(kept));
        if signalled != 0 {
            self.watch(&mut room);
        }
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

/// Whether the signalled program of the request in `slot` waits no longer.
fn ends(slot: &Slot) -> bool {
    let bound = slot.notes().bound.load(Ordering::Relaxed) != 0;
    slot.header().is_none_or(|header| {
        // A call that did what it was asked is ended only by a kill.
        let opcode = if bound { 0 } else { header.opcode };
        ends_wait(opcode, header.pid)
    })
}

/// One request the kernel waits on.
pub struct Request {
    slot: Option<Slot>,
    shared: Arc<Shared>,
    header: Header,
    recovered: bool,
}

impl Request {
    /// Returns once [`Filesystem::taken`](super::Filesystem::taken) has had
    /// every request the kernel handed out before this one. The kernel hands
    /// them out in the order it queued them, but to any reader, and one reader
    /// may run this request while another is still to say what it read.
    pub fn earlier_taken(&self) {
        self.shared.intakes.iter().for_each(Intake::pass);
    }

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

    /// What [`Request::set_in_flight`] last said of this request, in this
    /// server or one that died.
    pub fn was_in_flight(&self) -> bool {
        let slot = self.slot.as_ref();
        slot.is_some_and(|slot| slot.notes().in_flight.load(Ordering::Relaxed) != 0)
    }

    /// Say, before it is sent, that what must not be done twice is on its way,
    /// or that it did not run.
    pub fn set_in_flight(&self, in_flight: bool) {
        if let Some(slot) = &self.slot {
            slot.notes()
                .in_flight
                .store(u64::from(in_flight), Ordering::Release);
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

    /// [`Request::wait`] for something this process does itself, after which
    /// the call must still be answered with what it did: only a kill ends it,
    /// whatever the call.
    pub fn wait_until_killed(self) -> Option<Waiting> {
        if let Some(slot) = &self.slot {
            slot.notes().bound.store(1, Ordering::Relaxed);
        }
        self.wait()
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

    /// The request's header.
    pub fn header(&self) -> Header {
        self.header
    }

    fn take(&self) -> Option<Slot> {
        let mut room = self.shared.room();
        let slot = self.shared.unpark(&mut room, self.header.unique)?;
        // What waits next waits on its own terms.
        slot.notes().bound.store(0, Ordering::Relaxed);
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
