//! The holder's line to the server: the ownership program on a connection of
//! its own.
//!
//! What is owed is [`Owner::due`]'s to say and every answer goes back to the
//! kernel as an event; `talk` turns the one into records and the records into
//! the other, with no I/O. Nothing is remembered that a new connection, or a
//! new worker, cannot ask again: a connection that fails is opened again,
//! HELLO is said, and the log is sent from where the server says it is. A lost
//! or doubled message therefore changes nothing.
//!
//! Nothing is sent in a generation the holder was not told about, so a copy of
//! the sandbox writes nothing under the original's name; once told it is a
//! copy, the kernel says [`Tell::NewOwner`] and the link ends.
//!
//! [`Tell::NewOwner`]: glidenfs_kernels::ownership::holder::Tell::NewOwner
mod history;
mod recover;
mod rpc;
mod talk;

pub use crate::nfs::{Cred, Route};
use crate::{
    log,
    owner::Owner,
    pool::{self, Alarm, Pool},
    sync::lock,
    tree::Handle,
};
use glidenfs_kernels::ownership::{GrantId, Node, Position, holder::Clock};
use glidenfs_wire::owner::{AdoptLock, Adopted, Made, OwnerId, SessionId};
use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::fd::OwnedFd,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};
pub(crate) use talk::named::ids as named_ids;
use talk::{Talk, Turn};

/// How often a sleep's or a leave's caller looks again when nothing woke it.
const TICK: Duration = Duration::from_millis(20);
/// The first and the longest pause before a connection is opened again.
const PAUSE: Duration = Duration::from_millis(5);
const LONGEST_PAUSE: Duration = Duration::from_secs(1);

/// A file as ADOPT names it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum File {
    /// The server's handle.
    Held(Handle),
    /// Made here, its handle not yet here.
    Made(Made),
}

/// An open answered alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalOpen {
    /// The NFS client's name for it, which is its open-owner.
    pub id: u64,
    /// The file.
    pub file: File,
    /// OPEN4_SHARE_ACCESS_*.
    pub access: u32,
}

/// What only a grant protects, to be given to the server before it.
#[derive(Clone, Debug, Default)]
pub struct Adoption {
    /// The opens.
    pub opens: Vec<LocalOpen>,
    /// The locks, each under one of the opens or one the server already has.
    pub locks: Vec<AdoptLock>,
}

/// What became of looking a file up for the server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Placed {
    /// The server was asked for one of its names and answered with it.
    Found,
    /// The server did not answer: nothing is known, ask again.
    Later,
    /// Every folder it is known to be in was read and none has it: the server
    /// no longer has the file.
    Nowhere,
}

/// What the link asks of the worker round it.
pub trait Host: Send + Sync {
    /// The NFS session the calls are made under, once there is one. Neither
    /// this nor [`Host::session_gone`] waits for the server.
    fn session(&self) -> Option<SessionId>;
    /// Whether the opens and locks at the server are given to that session.
    /// Before, it hears who this is and nothing of the log: a change may take
    /// the last name of a file that is still to be reclaimed.
    fn reclaimed(&self) -> bool {
        true
    }
    /// The server no longer knows session `old`: have another made.
    fn session_gone(&self, old: SessionId);
    /// This machine is a copy of the one the calls were made from: before the
    /// next, be another client of the server.
    fn copied(&self) {}
    /// The time and the platform's generation.
    fn clock(&self) -> Clock;
    /// The holder's own chain of the folder lent in answer to a GRANT of
    /// `asked`, which the server names by the fileids from the export root to
    /// it. None: it is no folder the holder knows.
    fn lent(&self, asked: Handle, fileids: &[u64]) -> Option<Node>;
    /// `grant` is going back. True: its files may have writes only in the
    /// guest's kernel, which are being written back, and the holder hears
    /// [`Event::Drained`](glidenfs_kernels::ownership::holder::Event::Drained)
    /// from the host once they are answered. False: it has none.
    fn drain(&self, _grant: GrantId) -> bool {
        false
    }
    /// Whether `folder`, queued to be asked for, still overlaps nothing held.
    fn askable(&self, folder: Handle) -> bool;
    /// What `grant` alone protects.
    fn adoption(&self, grant: GrantId) -> Adoption;
    /// The server cannot tell which folder a file of the change at `at` is
    /// in: look the file up by a name it has there, which makes the server
    /// remember.
    fn place(&self, at: Position) -> io::Result<Placed>;
    /// The server made an object again, after a crash: what was open on
    /// `old` is open on `new`.
    fn rehandled(&self, old: &Handle, new: &Handle) -> io::Result<()>;
    /// The server says to ask again what it told to wait (PROCEED).
    fn proceed(&self);
    /// The server has a page of it, under these stateids.
    fn adopted(&self, grant: GrantId, page: &Adopted) -> io::Result<()>;
}

/// One connection, as its two halves and what ends both.
pub struct Pipe {
    /// The server's records.
    pub read: Box<dyn Read + Send>,
    /// Ours.
    pub write: Box<dyn Write + Send>,
    /// Make both halves fail.
    pub close: Box<dyn Fn() + Send + Sync>,
    /// Can be read when `read` can.
    pub ready: OwnedFd,
}

/// Where connections come from.
pub trait Dial: Send + Sync {
    /// A new connection to the server.
    fn dial(&self) -> io::Result<Pipe>;
}

impl Dial for Route {
    fn dial(&self) -> io::Result<Pipe> {
        let stream = crate::nfs::dial(self)?;
        // A quiet connection is not a broken one: the sender bounds waits.
        stream.set_read_timeout(None)?;
        let (read, closer) = (stream.try_clone()?, stream.try_clone()?);
        let ready = stream.try_clone()?.into();
        Ok(Pipe {
            ready,
            read: Box::new(read),
            write: Box::new(stream),
            close: Box::new(move || drop(closer.shutdown(Shutdown::Both))),
        })
    }
}

/// Who the link speaks for.
#[derive(Clone, Debug)]
pub struct Identity {
    /// The owner, which the ring is made for.
    pub owner: OwnerId,
    /// The credential of its calls.
    pub cred: Cred,
}

/// Why the link ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ended {
    /// [`Link::stop`].
    Stopped,
    /// What the owner id named is someone else's: a new id and a new ring,
    /// and a new link.
    NewOwner,
    /// The server speaks another version of the program.
    Version(u32),
}

/// The line of one owner.
pub struct Link {
    owner: Arc<Owner>,
    host: Arc<dyn Host>,
    talk: Mutex<Talk>,
    stop: AtomicBool,
}

impl Link {
    /// A link for `owner`, which [`Link::run`] keeps up.
    pub fn new(owner: Arc<Owner>, host: Arc<dyn Host>, identity: Identity) -> Self {
        Self::waiting(owner, host, identity, talk::SILENCE)
    }

    /// [`Link::new`] that waits `first` for an answer before it takes the
    /// connection for silent.
    fn waiting(
        owner: Arc<Owner>,
        host: Arc<dyn Host>,
        identity: Identity,
        first: Duration,
    ) -> Self {
        Self {
            owner,
            host,
            talk: Mutex::new(Talk::new(identity, first)),
            stop: AtomicBool::new(false),
        }
    }

    /// End [`Link::run`].
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.owner.poke();
    }

    /// The owner id is spent: end [`Link::run`] with [`Ended::NewOwner`].
    pub fn renew(&self) {
        lock(&self.talk).renew();
        self.owner.poke();
    }

    /// Ask to own the folder of `handle`. The grant, if one is made, reaches
    /// the holder as any other answer.
    pub fn ask(&self, folder: Handle) {
        lock(&self.talk).ask(folder);
        self.owner.poke();
    }

    /// Whether the folder of `folder` is asked for and not yet answered.
    pub fn asking(&self, folder: Handle) -> bool {
        lock(&self.talk).asking(folder)
    }

    /// Tell the server the sandbox is about to sleep or be copied, and wait
    /// until nothing is unsent and no grant is held. False: `patience` ran
    /// out first.
    pub fn prepare_sleep(&self, patience: Duration) -> bool {
        lock(&self.talk).sleep();
        self.owner.poke();
        let deadline = Instant::now() + patience;
        let mut seen = 0;
        loop {
            let slept = lock(&self.talk).slept();
            let given = self
                .owner
                .holder(|h| h.grants.is_empty() && h.entries.is_empty());
            if slept && given {
                return true;
            }
            if Instant::now() >= deadline || self.stop.load(Ordering::Acquire) {
                return false;
            }
            seen = self.owner.wait(seen, TICK);
        }
    }

    /// Send what is unsent and give every grant back. True: nothing is left.
    /// False: the link was stopped first, by whoever waited long enough.
    pub fn leave(&self) -> bool {
        lock(&self.talk).leave();
        self.owner.poke();
        let mut seen = 0;
        loop {
            if lock(&self.talk).gone(&self.owner) {
                return true;
            }
            if self.stop.load(Ordering::Acquire) {
                return false;
            }
            seen = self.owner.wait(seen, TICK);
        }
    }

    /// The sandbox is to sleep, as [`Link::prepare_sleep`] says, with nobody
    /// waiting for it.
    pub(crate) fn sleep(&self) {
        lock(&self.talk).sleep();
        self.owner.poke();
    }

    /// The platform's word after a resume: this is the sandbox that slept, or
    /// a copy of it. A copy's link ends without a byte sent under the old id.
    pub fn woke(&self, copy: bool) -> io::Result<()> {
        self.woke_about(copy, None)
    }

    /// [`Link::woke`], of a word said when the counter read `about`.
    pub(crate) fn woke_about(&self, copy: bool, about: Option<u64>) -> io::Result<()> {
        lock(&self.talk).woke(&self.owner, self.host.as_ref(), copy, about)?;
        self.owner.poke();
        Ok(())
    }

    /// Whether the platform's word is out. A link that has ended takes no
    /// turns, and until the next one this is all that settles it.
    pub(crate) fn unworded(&self) -> io::Result<bool> {
        let out = self.owner.unworded();
        if out {
            let moved = self.host.clock().generation;
            lock(&self.talk).unworded(&self.owner, self.host.as_ref(), moved)?;
        }
        Ok(out)
    }

    /// [`Link::start`], waited for.
    #[cfg(test)]
    fn run(self: &Arc<Self>, dial: Arc<dyn Dial>) -> Ended {
        let (ended, told) = std::sync::mpsc::channel();
        let started = self.start(dial, move |why| {
            let _ = ended.send(why);
        });
        started
            .ok()
            .and_then(|()| told.recv().ok())
            .unwrap_or(Ended::Stopped)
    }

    /// Keep the line up on the pool's threads; `ended` hears why it is over.
    pub fn start(
        self: &Arc<Self>,
        dial: Arc<dyn Dial>,
        ended: impl FnOnce(Ended) + Send + 'static,
    ) -> io::Result<()> {
        // A copy whose client was restarted before it had an id of its own.
        if self.owner.disowned() {
            self.woke(true)?;
        }
        let runner = Arc::new(Runner {
            link: Arc::clone(self),
            dial,
            pool: pool::pool()?,
            pumping: AtomicU8::new(RESTING),
            state: Mutex::new(Up {
                line: None,
                pause: PAUSE,
                alarm: None,
                redialing: false,
                ended: Some(Box::new(ended)),
            }),
        });
        let changed = Arc::downgrade(&runner);
        self.owner.on_change(move || {
            if let Some(runner) = changed.upgrade() {
                runner.kick();
            }
        });
        runner.kick();
        Ok(())
    }

    fn ended(&self) -> Option<Ended> {
        if self.stop.load(Ordering::Acquire) {
            return Some(Ended::Stopped);
        }
        lock(&self.talk).ended()
    }

    /// Send what is owed now. `Ok(None)`: look again at once; `Ok(Some)`: at
    /// the next change, or after that long. `Err`: the connection is over.
    fn send(&self, write: &mut dyn Write) -> Result<Option<Duration>, ()> {
        let generation = self.host.clock().generation;
        let mut talk = lock(&self.talk);
        let events = talk.events();
        let turn = talk.turn(&self.owner, self.host.as_ref());
        let own = talk.events() - events;
        let sleeps = talk.sleeps(&self.owner, self.host.as_ref());
        drop(talk);
        let records = match turn {
            Ok(Turn::Send(records)) => records,
            Ok(Turn::Silent) => {
                log(format_args!("owner link: the server stopped answering"));
                return Err(());
            }
            Ok(Turn::Anew) => {
                log(format_args!(
                    "owner link: the server is to be told who this is: a new connection"
                ));
                return Err(());
            }
            Err(e) => {
                log(format_args!("owner link: {e}"));
                return Err(());
            }
        };
        let sent = records.iter().try_for_each(|r| {
            // The last step before every send: the sandbox may have been
            // restored since the records were made.
            if self.host.clock().generation != generation {
                return Err(io::Error::other("restored with records unsent"));
            }
            write.write_all(r)
        });
        if let Err(e) = sent {
            log(format_args!("owner link: {e}"));
            return Err(());
        }
        #[cfg(test)]
        {
            lock(&self.talk).turns += 1;
        }
        // An event of this turn may have made something due at once.
        Ok((records.is_empty() && own == 0).then_some(sleeps))
    }
}

/// [`Runner::pumping`].
const RESTING: u8 = 0;
const PUMPING: u8 = 1;
/// Something changed while it was pumping.
const AGAIN: u8 = 2;

/// A link as the pool's threads keep it up: one job at a time connects and
/// sends, and one reads each record as it arrives.
struct Runner {
    link: Arc<Link>,
    dial: Arc<dyn Dial>,
    pool: &'static Pool,
    pumping: AtomicU8,
    state: Mutex<Up>,
}

struct Up {
    line: Option<Arc<Line>>,
    /// Before the next connection.
    pause: Duration,
    /// When to look again if nothing changes.
    alarm: Option<Alarm>,
    /// Waiting out `pause`.
    redialing: bool,
    /// Taken once.
    ended: Option<Box<dyn FnOnce(Ended) + Send>>,
}

/// One connection.
struct Line {
    read: Mutex<Box<dyn Read + Send>>,
    write: Mutex<Box<dyn Write + Send>>,
    close: Box<dyn Fn() + Send + Sync>,
    ready: OwnedFd,
    watch: OnceLock<u64>,
    broken: AtomicBool,
    /// The server answered on it.
    answered: AtomicBool,
    /// Held over each record taken: nothing of a connection that was given up
    /// reaches `talk` after.
    live: Mutex<bool>,
}

impl Runner {
    fn kick(self: &Arc<Self>) {
        let was = self
            .pumping
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
                Some(if now == RESTING { PUMPING } else { AGAIN })
            });
        if was == Ok(RESTING) {
            let runner = Arc::clone(self);
            self.pool.run(move || runner.pump());
        }
    }

    fn pump(self: &Arc<Self>) {
        loop {
            self.pumping.store(PUMPING, Ordering::SeqCst);
            self.step();
            let rested =
                self.pumping
                    .compare_exchange(PUMPING, RESTING, Ordering::SeqCst, Ordering::SeqCst);
            if rested.is_ok() {
                return;
            }
        }
    }

    fn step(self: &Arc<Self>) {
        let line = {
            let mut state = lock(&self.state);
            // A change does not cut a pause short; the link's end does.
            if state.ended.is_none() || state.redialing && self.link.ended().is_none() {
                return;
            }
            if let Some(alarm) = state.alarm.take() {
                self.pool.cancel(alarm);
            }
            state.line.clone()
        };
        let Some(line) = line else {
            return self.connect();
        };
        if !line.broken.load(Ordering::Acquire) && self.link.ended().is_none() {
            match self.link.send(&mut **lock(&line.write)) {
                Ok(None) => return self.kick(),
                Ok(Some(sleeps)) => return self.look_again(sleeps),
                Err(()) => {}
            }
        }
        self.give_up(&line);
    }

    fn look_again(self: &Arc<Self>, after: Duration) {
        let runner = Arc::clone(self);
        let alarm = self.pool.after(after, move || runner.kick());
        lock(&self.state).alarm = Some(alarm);
    }

    fn connect(self: &Arc<Self>) {
        if self.finished() {
            return;
        }
        match self.dial.dial().and_then(|pipe| self.take_up(pipe)) {
            Ok(()) => self.kick(),
            Err(e) => {
                log(format_args!("owner link: cannot connect: {e}"));
                self.redial_later();
            }
        }
    }

    fn take_up(self: &Arc<Self>, pipe: Pipe) -> io::Result<()> {
        let line = Arc::new(Line {
            read: Mutex::new(pipe.read),
            write: Mutex::new(pipe.write),
            close: pipe.close,
            ready: pipe.ready,
            watch: OnceLock::new(),
            broken: AtomicBool::new(false),
            answered: AtomicBool::new(false),
            live: Mutex::new(true),
        });
        lock(&self.link.talk).connected();
        let (runner, read) = (Arc::clone(self), Arc::downgrade(&line));
        let watch = self
            .pool
            .watch(&line.ready, Arc::new(move || runner.read(&read)))?;
        // Set here only, and before the first event.
        let _ = line.watch.set(watch);
        lock(&self.state).line = Some(Arc::clone(&line));
        self.pool.arm(&line.ready, watch)
    }

    /// Take one record, which has begun to arrive.
    fn read(self: &Arc<Self>, line: &Weak<Line>) {
        let Some(line) = line.upgrade() else { return };
        let record = rpc::read(&mut **lock(&line.read));
        let live = lock(&line.live);
        if !*live {
            return;
        }
        let taken = record.and_then(|record| {
            let host = self.link.host.as_ref();
            lock(&self.link.talk).received(&self.link.owner, host, &record)
        });
        drop(live);
        let taken = taken.and_then(|()| {
            line.answered.store(true, Ordering::Release);
            match line.watch.get() {
                Some(&watch) => self.pool.arm(&line.ready, watch),
                None => Ok(()),
            }
        });
        if let Err(e) = taken
            && !line.broken.swap(true, Ordering::AcqRel)
        {
            log(format_args!("owner link: {e}"));
        }
        self.link.owner.poke();
    }

    fn give_up(self: &Arc<Self>, line: &Line) {
        line.broken.store(true, Ordering::Release);
        (line.close)();
        // After the close, which ends a read that holds it up.
        *lock(&line.live) = false;
        if let Some(&watch) = line.watch.get() {
            self.pool.unwatch(&line.ready, watch);
        }
        {
            let mut state = lock(&self.state);
            state.line = None;
            if line.answered.load(Ordering::Acquire) {
                state.pause = PAUSE;
            }
        }
        if !self.finished() {
            self.redial_later();
        }
    }

    fn redial_later(self: &Arc<Self>) {
        let runner = Arc::clone(self);
        let mut state = lock(&self.state);
        let pause = state.pause;
        state.pause = (pause * 2).min(LONGEST_PAUSE);
        state.redialing = true;
        state.alarm = Some(self.pool.after(pause, move || {
            lock(&runner.state).redialing = false;
            runner.kick();
        }));
    }

    /// End the link if it is over.
    fn finished(&self) -> bool {
        let Some(why) = self.link.ended() else {
            return false;
        };
        let ended = lock(&self.state).ended.take();
        if let Some(ended) = ended {
            ended(why);
        }
        true
    }
}

#[cfg(test)]
mod tests;
