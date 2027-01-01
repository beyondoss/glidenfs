//! A request the kernel waits on: where it is held, how it is answered, and
//! how it waits without holding a reader's slot.
use super::{
    Header, abi,
    call::Call,
    opcode,
    signals::{being_killed, ends_wait, killed},
    slots::{Notes, Pool, Slot},
};
use crate::sync::lock;
use crate::{log, pool};
use rustix::io::Errno;
use std::{
    collections::HashMap,
    os::fd::{AsFd, OwnedFd},
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

/// How often calls not yet answered are looked at for a kill.
const LOOK: Duration = Duration::from_millis(500);
/// The same while a signalled program waits in one.
const LOOK_SIGNALLED: Duration = Duration::from_millis(100);
/// A call this old is looked at though the kernel said nothing of its program:
/// with every reader busy no such message is read.
const UNTOLD: Duration = Duration::from_secs(1);
/// A wait this long is said, and said again when it ends.
const LONG: Duration = Duration::from_secs(30);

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
    /// A server that does not answer: the request is sent again.
    ServerSilent,
    /// The server to be done with a request it still runs: this call's, or one
    /// of a killed program that changes the same file.
    ServerStillRunning,
    /// The session with the server, being made.
    Session,
    /// One of the slots to the server.
    Slot,
    /// The platform's word after a snapshot.
    PlatformWord,
}

impl On {
    /// Each, in order.
    pub const ALL: [Self; 10] = [
        Self::Running,
        Self::LentFolder,
        Self::ServerLater,
        Self::KernelPages,
        Self::LogUnsent,
        Self::ServerSilent,
        Self::ServerStillRunning,
        Self::Session,
        Self::Slot,
        Self::PlatformWord,
    ];

    /// Each one's name, as the metrics and the log say it.
    pub(crate) const NAMES: [&str; Self::ALL.len()] = [
        "running",
        "lent_folder",
        "server_later",
        "kernel_pages",
        "log_unsent",
        "server_silent",
        "server_still_running",
        "session",
        "slot",
        "platform_word",
    ];

    pub(crate) fn name(self) -> &'static str {
        Self::NAMES.get(self as usize).copied().unwrap_or("running")
    }

    pub(crate) fn of(at: u8) -> Self {
        Self::ALL.get(usize::from(at)).copied().unwrap_or_default()
    }
}

/// Where a request that has not been finished with is.
pub(super) enum Live {
    /// With the file system.
    Running(&'static Notes),
    /// Waiting here, until resumed or interrupted.
    Waiting(Slot),
}

/// The right to answer one request. There is one of each, [`Shared::send`]
/// takes it, and so nothing is answered twice.
pub(super) struct Due(u64);

impl Due {
    /// Of a request that was never noted, which nothing else can answer.
    pub(super) fn unread(unique: u64) -> Self {
        Self(unique)
    }
}

/// Of a request, what says how it may end.
#[derive(Clone, Copy)]
struct About {
    pid: u32,
    opcode: u32,
    node: u64,
    /// A program waits in it for what it can do without: a kill answers it at
    /// once. Not what the kernel waits for on its own, nor FORGET, RELEASE.
    endable: bool,
    /// It changes what a file holds or is.
    changes: bool,
}

impl About {
    fn of(header: Header, call: Option<&Call<'_>>) -> Self {
        let never = matches!(
            header.opcode,
            opcode::RELEASE
                | opcode::RELEASEDIR
                | opcode::FORGET
                | opcode::BATCH_FORGET
                | opcode::DESTROY
                | opcode::INTERRUPT
        ) || matches!(
            call,
            Some(Call::Write {
                writeback: true,
                ..
            })
        );
        Self {
            pid: header.pid,
            opcode: header.opcode,
            node: header.nodeid,
            endable: !never,
            changes: matches!(header.opcode, opcode::WRITE | opcode::SETATTR),
        }
    }
}

/// The wait an operator was last told of.
#[derive(Clone, Copy)]
struct Seen {
    on: On,
    since: Instant,
    said: bool,
}

impl Seen {
    fn new() -> Self {
        Self {
            on: On::Running,
            since: Instant::now(),
            said: false,
        }
    }

    /// The request waits on `on` now, or on nothing (`Running`).
    fn waits(&mut self, on: On, unique: u64, about: About) {
        if on != self.on {
            self.over(unique, about);
            *self = Self {
                on,
                since: Instant::now(),
                said: false,
            };
        } else if on != On::Running && !self.said && self.since.elapsed() >= LONG {
            self.said = true;
            log(format_args!(
                "waits_long: request {unique} (opcode {}, node {}, thread {}) has waited {}s on {}",
                about.opcode,
                about.node,
                about.pid,
                self.since.elapsed().as_secs(),
                on.name(),
            ));
        }
    }

    fn over(&self, unique: u64, about: About) {
        if self.said {
            log(format_args!(
                "waits_long: request {unique} (opcode {}, node {}) waited {}s on {}, and no longer",
                about.opcode,
                about.node,
                self.since.elapsed().as_secs(),
                self.on.name(),
            ));
        }
    }
}

/// A request not yet finished with.
pub(super) struct Noted {
    live: Live,
    /// None once it is answered, which a kill does while a thread still has
    /// it.
    due: Option<Due>,
    about: About,
    /// When it was read, or taken over, and what it waits on while set aside:
    /// for an operator.
    began: Instant,
    on: On,
    seen: Seen,
}

#[derive(Default)]
pub(super) struct Room {
    /// By `unique`.
    pub(super) live: HashMap<u64, Noted>,
    /// Those of them that change a file, whose program was killed and answered
    /// with a thread still at it: the request and the node. Other changes of
    /// the node wait for these.
    dead: Vec<(u64, u64)>,
    /// A look at the calls is to come.
    looking: bool,
}

impl Room {
    fn remove(&mut self, unique: u64) -> Option<Noted> {
        let noted = self.live.remove(&unique)?;
        self.dead.retain(|(dead, _)| *dead != unique);
        noted.seen.over(unique, noted.about);
        Some(noted)
    }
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
        for noted in room.live.values() {
            let on = match noted.live {
                Live::Running(notes) => On::of(notes.on.load(Ordering::Relaxed)),
                Live::Waiting(_) => noted.on,
            };
            if let Some((count, oldest)) = counted.get_mut(on as usize) {
                let began = noted.began;
                *count = count.saturating_add(1);
                *oldest = Some(oldest.map_or(began, |other| other.min(began)));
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
    /// The most requests read that run at once.
    pub(super) readers: usize,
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
    fn send(&self, slot: &mut Slot, Due(unique): Due, error: i32, data: &[u8]) {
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

    /// Answer the request in `slot`, if it is still to be answered, and let
    /// go of it.
    pub(super) fn answer(&self, mut slot: Slot, error: i32, data: &[u8]) {
        let Some(header) = slot.header() else {
            return slot.free();
        };
        let due = self
            .room()
            .remove(header.unique)
            .and_then(|noted| noted.due);
        if let Some(due) = due {
            self.send(&mut slot, due, error, data);
        }
        slot.free();
    }

    /// [`Shared::answer`] for a request that was never noted.
    pub(super) fn answer_unread(&self, mut slot: Slot, error: Errno) {
        if let Some(header) = slot.header() {
            let due = Due::unread(header.unique);
            self.send(&mut slot, due, abi::error_of(error), &[]);
        }
        slot.free();
    }

    fn refuse(&self, slot: Slot) {
        self.answer(slot, abi::error_of(Errno::INTR), &[]);
    }

    /// Answer EINTR for a program that is killed, whoever has its request.
    /// `notes` are the request's: a successor is to find it answered.
    fn give_up(&self, due: Due, notes: &Notes) {
        let Due(unique) = due;
        // From the stack: a thread may have the request's own buffer.
        let mut out = [0; abi::OUT_HEADER];
        let error = abi::error_of(Errno::INTR);
        if let Err(e) = abi::reply(self.device.as_fd(), &mut out, unique, error, &[]) {
            log(format_args!("EINTR to {unique} was refused: {e}"));
        }
        notes.answered.store(1, Ordering::Release);
    }

    /// The program of the noted request `unique` is killed: answer it now.
    /// One that waits for this process to finish what it did for it stays to
    /// be resumed; any other that waits is let go.
    fn end(&self, room: &mut Room, unique: u64) {
        let Some(noted) = room.live.get_mut(&unique) else {
            return;
        };
        if !noted.about.endable {
            return;
        }
        let Some(due) = noted.due.take() else {
            return;
        };
        let (about, notes) = match &noted.live {
            Live::Running(notes) => (noted.about, *notes),
            Live::Waiting(slot) => (noted.about, slot.notes()),
        };
        let running = matches!(noted.live, Live::Running(_));
        // Under the lock: the thread with the request cannot finish with it,
        // and its buffer cannot be another's, until this is done.
        self.give_up(due, notes);
        if !running && notes.bound.load(Ordering::Relaxed) != 0 {
            return;
        }
        if running {
            if about.changes {
                room.dead.push((unique, about.node));
            }
        } else if let Some(Noted {
            live: Live::Waiting(slot),
            ..
        }) = room.remove(unique)
        {
            slot.free();
        }
    }

    /// The program of the request named `unique` was signalled. If that ends
    /// its wait ([`ends_wait`]) it stops waiting, or never starts. False: the
    /// request is not known here (yet).
    pub(super) fn interrupt(self: &Arc<Self>, unique: u64) -> bool {
        let mut room = self.room();
        let Some(noted) = room.live.get(&unique) else {
            return false;
        };
        let (ends, notes) = match &noted.live {
            // One that runs may yet do what was asked: only a kill ends it.
            Live::Running(notes) => (being_killed(noted.about.pid), *notes),
            Live::Waiting(slot) => (ends(slot), slot.notes()),
        };
        notes.interrupted.store(1, Ordering::Relaxed);
        if ends {
            self.end(&mut room, unique);
        }
        true
    }

    /// Have the calls looked at in a while, unless that is set.
    fn watch(self: &Arc<Self>, room: &mut Room) {
        if !std::mem::replace(&mut room.looking, true) {
            self.look_after(LOOK);
        }
    }

    fn look_after(self: &Arc<Self>, pause: Duration) {
        let shared = Arc::downgrade(self);
        match pool::pool() {
            Ok(pool) => {
                pool.after(pause, move || {
                    if let Some(shared) = shared.upgrade() {
                        shared.look();
                    }
                });
            }
            Err(e) => log(format_args!("a kill of a program may not be seen: {e}")),
        }
    }

    /// One look: the kernel says once that a program was signalled, nothing
    /// when a kill follows, and nothing at all while it is not read. And a
    /// wait that has become long is said.
    fn look(self: &Arc<Self>) {
        let mut room = self.room();
        let running = room
            .live
            .values()
            .filter(|noted| matches!(noted.live, Live::Running(_)))
            .count();
        // With a reader free the kernel's message of a parked call's kill is
        // read: only then are those left unasked about.
        let deaf = running >= self.readers;
        let mut pause = LOOK;
        let mut ending = Vec::new();
        for (&unique, noted) in &mut room.live {
            let (notes, waits) = match &noted.live {
                Live::Running(notes) => (*notes, On::of(notes.on.load(Ordering::Relaxed))),
                Live::Waiting(slot) => (slot.notes(), noted.on),
            };
            noted.seen.waits(waits, unique, noted.about);
            if noted.due.is_none() || !noted.about.endable {
                continue;
            }
            let about = noted.about;
            let ends = if notes.interrupted.load(Ordering::Relaxed) != 0 {
                pause = LOOK_SIGNALLED;
                match &noted.live {
                    Live::Running(_) => being_killed(about.pid),
                    Live::Waiting(slot) => ends(slot),
                }
            } else {
                let asked = matches!(noted.live, Live::Running(_)) || deaf;
                asked && noted.began.elapsed() >= UNTOLD && killed(about.pid)
            };
            if ends {
                ending.push(unique);
            }
        }
        for unique in ending {
            self.end(&mut room, unique);
        }
        room.looking = !room.live.is_empty();
        if room.looking {
            drop(room);
            self.look_after(pause);
        }
    }

    /// Put the request in `slot` to wait: in a parked entry if it is small and
    /// one is free, else where it is. `Err`: its caller has given up.
    fn park(
        self: &Arc<Self>,
        slot: Slot,
        unique: u64,
        (began, on, seen): (Instant, On, Seen),
    ) -> Result<(), Slot> {
        let mut room = self.room();
        let signalled = slot.notes().interrupted.load(Ordering::Relaxed);
        let bound = slot.notes().bound.load(Ordering::Relaxed);
        // An append the server has, waiting for the kernel to drop pages:
        // a successor must not send it again.
        let in_flight = slot.notes().in_flight.load(Ordering::Acquire);
        let Some(noted) = room.live.get_mut(&unique) else {
            return Err(slot);
        };
        let about = noted.about;
        let mut due = noted.due.take();
        if signalled != 0
            && about.endable
            && ends(&slot)
            && let Some(due) = due.take()
        {
            self.give_up(due, slot.notes());
        }
        // Answered, and nothing of its own left to finish here.
        if due.is_none() && bound == 0 {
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
        kept.notes().on.store(0, Ordering::Relaxed);
        kept.notes()
            .answered
            .store(u8::from(due.is_none()), Ordering::Release);
        let live = Live::Waiting(kept);
        // A killed program's call changes nothing once it waits here, and
        // what would wait for it may be what it waits for itself.
        room.dead.retain(|(dead, _)| *dead != unique);
        room.live.insert(
            unique,
            Noted {
                live,
                due,
                about,
                began,
                on,
                seen,
            },
        );
        self.watch(&mut room);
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

/// One request the kernel waits on. It may be answered before this is done
/// with it: its program was killed.
pub struct Request {
    slot: Option<Slot>,
    shared: Arc<Shared>,
    header: Header,
    recovered: bool,
    /// When it was read, or taken over.
    began: Instant,
    /// What it is to wait on, if it waits.
    on: On,
    seen: Seen,
}

impl Request {
    pub(super) fn new(slot: Slot, shared: Arc<Shared>, header: Header, recovered: bool) -> Self {
        let began = Instant::now();
        let notes = slot.notes();
        notes.on.store(0, Ordering::Relaxed);
        // A successor takes an answered request up only to give back what it
        // got.
        let due = (notes.answered.load(Ordering::Acquire) == 0).then_some(Due(header.unique));
        let call = Call::read(header.opcode, slot.body());
        let seen = Seen::new();
        let noted = Noted {
            live: Live::Running(notes),
            due,
            about: About::of(header, call.as_ref()),
            began,
            on: On::Running,
            seen,
        };
        {
            let mut room = shared.room();
            room.live.insert(header.unique, noted);
            shared.watch(&mut room);
        }
        Self {
            slot: Some(slot),
            shared,
            header,
            recovered,
            began,
            on: On::Running,
            seen,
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

    /// Where the thread that has this request says what it waits on.
    pub(crate) fn waiting_at(&self) -> Option<&'static AtomicU8> {
        Some(&self.slot.as_ref()?.notes().on)
    }

    /// Whether the kernel has its answer already: the program was killed.
    /// Nothing more reaches it, and what it was to be given is given back.
    pub fn answered(&self) -> bool {
        let room = self.shared.room();
        let noted = room.live.get(&self.header.unique);
        noted.is_some_and(|noted| noted.due.is_none())
    }

    /// Whether a change of this request's file, of a killed program, is still
    /// at it: one made now could be overtaken by that one, and undone.
    pub fn behind_the_dead(&self) -> bool {
        let (unique, node) = (self.header.unique, self.header.nodeid);
        let room = self.shared.room();
        room.dead
            .iter()
            .any(|&(dead, of)| of == node && dead != unique)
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
    /// the call must still be finished with what it did: only a kill answers
    /// it before, whatever the call, and it is resumed all the same.
    pub fn wait_until_killed(self) -> Option<Waiting> {
        if let Some(slot) = &self.slot {
            slot.notes().bound.store(1, Ordering::Relaxed);
        }
        self.wait()
    }

    /// Answer with a result, if the request is still to be answered.
    pub fn reply(self, data: &[u8]) {
        drop(self.try_reply(data));
    }

    /// Answer with an error number, as [`Request::reply`].
    pub fn fail(self, error: Errno) {
        drop(self.try_fail(error));
    }

    /// [`Request::reply`]. `Err`: it was answered before, nobody has this one,
    /// and the request comes back so that what the result gives can be given
    /// back.
    pub fn try_reply(self, data: &[u8]) -> Result<(), Box<Self>> {
        self.finish(0, data)
    }

    /// [`Request::fail`]; `Err` as [`Request::try_reply`].
    pub fn try_fail(self, error: Errno) -> Result<(), Box<Self>> {
        self.finish(abi::error_of(error), &[])
    }

    /// The kernel expects no answer (FORGET).
    pub fn done(mut self) {
        if let Some(slot) = self.slot.take() {
            self.shared.room().remove(self.header.unique);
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
        let noted = (self.began, self.on, self.seen);
        if let Err(slot) = self.shared.park(slot, unique, noted) {
            self.shared.refuse(slot);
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

    fn finish(mut self, error: i32, data: &[u8]) -> Result<(), Box<Self>> {
        let Some(mut slot) = self.slot.take() else {
            return Ok(());
        };
        let unique = self.header.unique;
        // Taken in one step with the kill's: whoever is second finds nothing.
        let due = {
            let mut room = self.shared.room();
            let due = room.live.get_mut(&unique).and_then(|n| n.due.take());
            if due.is_some() {
                room.remove(unique);
            }
            due
        };
        match due {
            Some(due) => {
                self.shared.send(&mut slot, due, error, data);
                slot.free();
                Ok(())
            }
            None => {
                self.slot = Some(slot);
                Err(Box::new(self))
            }
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        // A file system that loses a request must not leave a program hung.
        // One that panics is replaced, and its successor gets the request.
        if !std::thread::panicking()
            && let Some(slot) = self.slot.take()
        {
            self.shared.answer(slot, abi::error_of(Errno::IO), &[]);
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

    fn take(&self) -> Option<(Slot, Seen)> {
        let mut room = self.shared.room();
        let unique = self.header.unique;
        let noted = room.live.remove(&unique)?;
        let slot = match noted.live {
            Live::Waiting(slot) => slot,
            Live::Running(notes) => {
                let live = Live::Running(notes);
                room.live.insert(unique, Noted { live, ..noted });
                return None;
            }
        };
        // What waits next waits on its own terms.
        slot.notes().bound.store(0, Ordering::Relaxed);
        let seen = noted.seen;
        let running = Noted {
            live: Live::Running(slot.notes()),
            on: On::Running,
            ..noted
        };
        room.live.insert(unique, running);
        Some((slot, seen))
    }

    /// What it waited on, and since when.
    pub fn waited(&self) -> (On, Instant) {
        (self.on, self.parked)
    }

    /// The request, to finish now. `None`: its caller gave up, it has been
    /// answered and nothing is left of it.
    pub fn resume(self) -> Option<Request> {
        let (slot, seen) = self.take()?;
        Some(Request {
            slot: Some(slot),
            shared: Arc::clone(&self.shared),
            header: self.header,
            recovered: self.recovered,
            began: self.began,
            on: self.on,
            seen,
        })
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        // Never resumed: its program must not wait for ever.
        if !std::thread::panicking()
            && let Some((slot, _)) = self.take()
        {
            self.shared.answer(slot, abi::error_of(Errno::IO), &[]);
        }
    }
}
