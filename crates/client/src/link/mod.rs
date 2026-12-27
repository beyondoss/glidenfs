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
use crate::{log, owner::Owner, sync::lock, tree::Handle};
use glidenfs_kernels::ownership::{GrantId, Node, Position, holder::Clock};
use glidenfs_wire::owner::{AdoptLock, Adopted, Made, OwnerId, SessionId};
use std::{
    io::{self, Read, Write},
    net::Shutdown,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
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
    /// The NFS session the calls are made under, once there is one.
    fn session(&self) -> Option<SessionId>;
    /// The server no longer knows session `old`: make another.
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
        Ok(Pipe {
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
        lock(&self.talk).woke(&self.owner, self.host.as_ref(), copy)?;
        self.owner.poke();
        Ok(())
    }

    /// Keep the line up until it is stopped or the owner is over.
    pub fn run(&self, dial: &dyn Dial) -> Ended {
        let mut pause = PAUSE;
        loop {
            if let Some(ended) = self.ended() {
                return ended;
            }
            match dial.dial() {
                Ok(pipe) => {
                    if self.serve(pipe) {
                        pause = PAUSE;
                    }
                }
                Err(e) => log(format_args!("owner link: cannot connect: {e}")),
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(LONGEST_PAUSE);
        }
    }

    fn ended(&self) -> Option<Ended> {
        if self.stop.load(Ordering::Acquire) {
            return Some(Ended::Stopped);
        }
        lock(&self.talk).ended()
    }

    /// One connection, until it fails. True if the server answered on it.
    fn serve(&self, pipe: Pipe) -> bool {
        let Pipe {
            mut read,
            mut write,
            close,
        } = pipe;
        let broken = AtomicBool::new(false);
        lock(&self.talk).connected();
        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut answered = false;
                loop {
                    let done = rpc::read(&mut *read).and_then(|record| {
                        lock(&self.talk).received(&self.owner, self.host.as_ref(), &record)
                    });
                    if let Err(e) = done {
                        if !broken.load(Ordering::Acquire) {
                            log(format_args!("owner link: {e}"));
                        }
                        break;
                    }
                    answered = true;
                    self.owner.poke();
                }
                broken.store(true, Ordering::Release);
                self.owner.poke();
                answered
            });
            self.send(&mut *write, &broken);
            broken.store(true, Ordering::Release);
            close();
            reader.join().unwrap_or(false)
        })
    }

    fn send(&self, write: &mut dyn Write, broken: &AtomicBool) {
        while !broken.load(Ordering::Acquire) && self.ended().is_none() {
            // What moves the count past this and our own events came from
            // elsewhere, and is looked at before any wait.
            let before = self.owner.changes();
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
                    return;
                }
                Ok(Turn::Anew) => {
                    log(format_args!(
                        "owner link: the server is to be told who this is: a new connection"
                    ));
                    return;
                }
                Err(e) => {
                    log(format_args!("owner link: {e}"));
                    return;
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
                return;
            }
            #[cfg(test)]
            {
                lock(&self.talk).turns += 1;
            }
            // An event of this turn may have made something due at once.
            if records.is_empty() && own == 0 {
                self.owner.wait(before, sleeps);
            }
        }
    }
}

#[cfg(test)]
mod tests;
