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
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicU8, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// How often a signalled call that waits is looked at for a kill.
const LOOK: Duration = Duration::from_millis(100);

/// What a call not yet answered waits on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum On {
    /// Nothing set aside: a thread has it, here or asking the server.
    #[default]
    Running,
    /// The rules of a lent folder, or an event of the server: a grant going
    /// back, a log with no room, a server not yet heard from.
    LentFolder,
    /// The server said not now.
    ServerLater,
    /// The guest kernel, to write or drop pages.
    KernelPages,
    /// Changes made here, to reach the server: an `fsync`, or a call that
    /// goes after them.
    LogUnsent,
}

impl On {
    /// Each, in order.
    pub const ALL: [Self; 5] = [
        Self::Running,
        Self::LentFolder,
        Self::ServerLater,
        Self::KernelPages,
        Self::LogUnsent,
    ];
}

/// Where a request that has not been answered is.
pub(super) enum Live {
    /// With the file system.
    Running(&'static super::slots::Notes),
    /// Waiting here, until resumed or interrupted.
    Waiting(Slot),
}

/// A request not yet answered.
pub(super) struct Noted {
    live: Live,
    /// When it was read, or taken over, and what it waits on: for an operator.
    began: Instant,
    on: On,
}

#[derive(Default)]
pub(super) struct Room {
    /// By `unique`.
    pub(super) live: HashMap<u64, Noted>,
    /// A thread is looking after signalled calls that wait.
    watching: bool,
}

/// The calls not yet answered, to be counted. It keeps nothing alive.
pub struct Calls(Weak<Shared>);

impl Calls {
    pub(super) fn of(shared: &Arc<Shared>) -> Self {
        Self(Arc::downgrade(shared))
    }

    /// How many wait on each of [`On::ALL`], and when the oldest of them was
    /// read. `None`: busy, which is not waited for.
    pub fn count(&self) -> Option<[(u64, Option<Instant>); On::ALL.len()]> {
        let mut counted = [(0, None); On::ALL.len()];
        let Some(shared) = self.0.upgrade() else {
            return Some(counted);
        };
        let room = shared.room.try_lock().ok()?;
        for Noted { began, on, .. } in room.live.values() {
            if let Some((count, oldest)) = counted.get_mut(*on as usize) {
                *count = count.saturating_add(1);
                *oldest = Some(oldest.map_or(*began, |other| other.min(*began)));
            }
        }
        Some(counted)
    }
}

/// What requests share.
pub(super) struct Shared {
    pub(super) device: OwnedFd,
    pub(super) slots: Arc<Pool>,
    pub(super) parked: Arc<Pool>,
    /// For answering a request that left its slot.
    pub(super) spare: Mutex<Spare>,
    pub(super) room: Mutex<Room>,
}

/// The one buffer for answers that have no room of their own, locked only
/// while it is in use now and then.
pub(super) struct Spare {
    slot: Slot,
    used: bool,
}

impl Spare {
    pub(super) fn new(slot: Slot) -> Self {
        Self { slot, used: false }
    }

    /// Give its memory back if nothing used it since the last call. True: it
    /// still has it.
    pub(super) fn sweep(&mut self) -> bool {
        if !std::mem::take(&mut self.used) && !self.slot.loose() {
            self.slot.rest();
        }
        !self.slot.loose()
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
            spare.used = true;
            if spare.slot.loose()
                && let Err(e) = spare.slot.ready()
            {
                log(format_args!("the spare stays unlocked: {e}"));
            }
            out = spare.slot.whole();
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
            match room.live.get(&unique).map(|noted| &noted.live) {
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
                .filter_map(|(unique, noted)| match &noted.live {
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
        let noted = room.live.remove(&unique)?;
        match noted.live {
            Live::Waiting(slot) => Some(slot),
            Live::Running(notes) => {
                let live = Live::Running(notes);
                room.live.insert(unique, Noted { live, ..noted });
                None
            }
        }
    }

    /// Put the request in `slot` to wait: in a parked entry if it is small and
    /// one is free, else where it is. `Err`: its caller has given up.
    fn park(
        self: &Arc<Self>,
        slot: Slot,
        unique: u64,
        (began, on): (Instant, On),
    ) -> Result<(), Slot> {
        let mut room = self.room();
        let signalled = slot.notes().interrupted.load(Ordering::Relaxed);
        let bound = slot.notes().bound.load(Ordering::Relaxed);
        // An append the server has, waiting for the kernel to drop pages:
        // a successor must not send it again.
        let in_flight = slot.notes().in_flight.load(Ordering::Acquire);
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
                }
                slot
            }
        };
        // It waits, so it is not what kills its servers.
        kept.notes().tries.store(0, Ordering::Relaxed);
        // A parked copy starts with notes of its own.
        kept.notes().interrupted.store(signalled, Ordering::Relaxed);
        kept.notes().bound.store(bound, Ordering::Relaxed);
        kept.notes().in_flight.store(in_flight, Ordering::Release);
        let live = Live::Waiting(kept);
        room.live.insert(unique, Noted { live, began, on });
        if signalled != 0 {
            self.watch(&mut room);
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
        // A parked entry is never locked, so taking one does not fail.
        let mut entry = self.parked.take().ok().flatten()?;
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
    /// When it was read, or taken over.
    began: Instant,
    /// What it is to wait on, if it waits.
    on: On,
}

impl Request {
    pub(super) fn new(slot: Slot, shared: Arc<Shared>, header: Header, recovered: bool) -> Self {
        let began = Instant::now();
        let noted = Noted {
            live: Live::Running(slot.notes()),
            began,
            on: On::Running,
        };
        shared.room().live.insert(header.unique, noted);
        Self {
            slot: Some(slot),
            shared,
            header,
            recovered,
            began,
            on: On::Running,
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

    /// When it was read.
    pub fn began(&self) -> Instant {
        self.began
    }

    /// Say what the wait that follows is for.
    pub fn waits_on(&mut self, on: On) {
        self.on = on;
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
        if let Err(slot) = self.shared.park(slot, unique, (self.began, self.on)) {
            self.shared.refuse(slot, Errno::INTR);
            return None;
        }
        Some(Waiting {
            shared: Arc::clone(&self.shared),
            header: self.header,
            recovered: self.recovered,
            began: self.began,
            on: self.on,
            parked: Instant::now(),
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
    began: Instant,
    on: On,
    parked: Instant,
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
        let noted = Noted {
            live: Live::Running(slot.notes()),
            began: self.began,
            on: On::Running,
        };
        room.live.insert(self.header.unique, noted);
        Some(slot)
    }

    /// What it waited on, and since when.
    pub fn waited(&self) -> (On, Instant) {
        (self.on, self.parked)
    }

    /// The request, to answer now. `None`: its caller gave up and it has been
    /// answered.
    pub fn resume(self) -> Option<Request> {
        Some(Request {
            slot: Some(self.take()?),
            shared: Arc::clone(&self.shared),
            header: self.header,
            recovered: self.recovered,
            began: self.began,
            on: self.on,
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
