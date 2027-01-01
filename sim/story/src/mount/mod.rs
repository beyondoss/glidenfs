//! Stories of programs on mounts of the real client: two machines, each with a mount of the same folder, and programs that share files on them.
//! The one promise: some order explains every answer as one local disk would have given it, whatever died meanwhile.

pub mod check;
pub mod disk;
mod generate;
mod observed;
mod reach;

pub use reach::{Known, Situation};

use crate::Story;
use crate::check::Violation;
use crate::plan::{LinkState, Plan, Step};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MACHINES: u8 = 2;
/// Program `p` runs on machine `p % MACHINES`.
pub const PROGRAMS: u8 = 6;
/// Folders, made before the story begins, each with [`NAMES`] names.
pub const FOLDERS: u8 = 2;
pub const NAMES: u8 = 3;
/// Descriptors of one program.
pub const FDS: u8 = 2;
/// Eight-byte blocks written by number; appends go past them.
pub const BLOCKS: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum What {
    Act { program: u8, act: Act },
    /// `fault`, of `machine` if it is one machine's, at the step's time.
    Fault { machine: u8, fault: Fault },
    /// `fault` when `machine` is next in `state`; not at all if that does not come within `within_ms`.
    When { machine: u8, state: State, fault: Fault, within_ms: u32 },
}

/// What goes wrong.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum Fault {
    /// The client's process is killed, and another takes the mount up `down_ms` later.
    KillClient { down_ms: u32 },
    /// The machine goes down with its programs, and boots again `down_ms` later. Its disk is as it was.
    Reboot { down_ms: u32 },
    KillServer { down_ms: u32 },
    /// The server is stopped as a planned one is, and the next takes up what
    /// it saved.
    StopServer { down_ms: u32 },
    /// The machine's mount is told it is to sleep, and `ms` later that it woke, as `wake` says.
    Sleep { ms: u32, wake: Wake },
    /// The machine is copied as it runs, having said nothing first, and goes on as the copy, told so or not. The original never runs again.
    Snapshot { told: bool },
    Link { state: LinkState, ms: u32 },
}

impl Fault {
    pub fn trouble(self) -> Trouble {
        match self {
            Self::KillClient { .. } => Trouble::Client,
            Self::Reboot { .. } => Trouble::Reboot,
            Self::KillServer { .. } => Trouble::Server,
            Self::StopServer { .. } => Trouble::Planned,
            Self::Sleep { wake: Wake::Same, .. } => Trouble::Sleep,
            Self::Sleep { wake: Wake::Copy | Wake::CopyUntold, .. } => Trouble::Copy,
            Self::Snapshot { .. } => Trouble::Snapshot,
            Self::Link { state: LinkState::Cut, .. } => Trouble::Cut,
            Self::Link { state: LinkState::Silent, .. } => Trouble::Silent,
            Self::Link { state: LinkState::LoseReplies | LinkState::Healthy, .. } => Trouble::LoseReplies,
        }
    }
}

/// The kind of a [`Fault`], without how long and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Trouble {
    Client,
    Reboot,
    Server,
    Planned,
    Sleep,
    Copy,
    Snapshot,
    Cut,
    Silent,
    LoseReplies,
}

/// Where a change is on its way from the log to its program (`probe::Point`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Stage {
    Logged,
    Shown,
    Replying,
}

/// A state of a machine that a fault can be aimed at: a question asked of the holder and the server as the replay keeps them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum State {
    /// A change is between two points of its way.
    Asked(Stage),
    /// Entries written that the server has not applied.
    Unsent,
    /// Applied, and not yet durable.
    Unsaved,
    /// A create the server has not answered, so its handle has not come.
    Unnamed,
    /// A lock only the holder knows.
    OwnLock,
    /// A name went to the guest kernel just now.
    Lent,
    /// A grant was asked back and is not given back.
    Recalled,
    /// The server ran a change of this machine and has not answered.
    Ran,
    /// The server is about to answer that a folder of this machine went back.
    Releasing,
}

/// What a machine's holder had when a fault began.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Facts {
    /// Entries the server has not applied.
    pub unsent: u32,
    /// Entries it has not said are durable.
    pub unsaved: u32,
    /// Locks only the holder knows.
    pub own_locks: u32,
    pub grants: u32,
    /// Of those, asked back.
    pub recalled: u32,
    /// Requests of the machine's kernel the client has not answered.
    pub calls_out: u32,
}

/// Which way a call's change went, where the client says.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum By {
    /// The holder logged it, at this place of its log.
    Holder(u64),
    /// It was asked of the server the plain way.
    Server,
    /// The client says nothing of it: a read, a lock, or an answer from what is held.
    Unsaid,
}

/// What a machine that slept wakes as. It is copied only once its mount has said it slept.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum Wake {
    /// The one that slept.
    Same,
    /// A copy of it, restored from a snapshot, and the platform says so.
    Copy,
    /// A copy that nobody tells anything: it sees its generation counter move.
    CopyUntold,
}

/// What a program does. `name` is `folder * NAMES + name in it`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum Act {
    Open { fd: u8, name: u8, create: bool, exclusive: bool, append: bool },
    Close { fd: u8 },
    Write { fd: u8, block: u8 },
    Read { fd: u8, block: u8 },
    Fsync { fd: u8 },
    Size { fd: u8 },
    Resize { fd: u8, blocks: u8 },
    /// A record lock of the blocks `from..to`; `to` past [`BLOCKS`] is to the end of any file.
    Lock { fd: u8, from: u8, to: u8, exclusive: bool, wait: bool },
    Unlock { fd: u8, from: u8, to: u8 },
    Stat { name: u8 },
    Unlink { name: u8 },
    Rename { name: u8, to: u8 },
    Link { name: u8, to: u8 },
    List { folder: u8 },
    /// The next thing done to a folder inside `folder`: it is made with a file
    /// in it, moved, and removed.
    Fold { folder: u8 },
}

/// One request of a guest kernel. `node` is what a LOOKUP on that machine named a file; `open` is the id of the open.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum Op {
    Lookup { name: u8 },
    Open { node: u64, append: bool },
    /// Opens what is there, unless `exclusive`.
    Create { name: u8, exclusive: bool, append: bool },
    Close { open: u64 },
    /// The end of the program's locks on that file, as each `close` is.
    Flush { open: u64 },
    Write { open: u64, block: u8, tag: u64 },
    Read { open: u64, block: u8 },
    Fsync { open: u64 },
    /// By the open, or by the name's node.
    Size { open: Option<u64>, node: u64 },
    Resize { open: u64, blocks: u8 },
    Lock { open: u64, from: u8, to: u8, exclusive: bool, wait: bool },
    Unlock { open: u64, from: u8, to: u8 },
    Unlink { name: u8 },
    Rename { name: u8, to: u8 },
    Link { node: u64, name: u8 },
    List { folder: u8 },
    /// What [`Act::Fold`] asks: no name a story looks at changes.
    Fold { folder: u8 },
    /// Never asked: the program died with its machine, and its locks go.
    Gone,
    /// Never asked: the program goes on in a copy of its machine, and its locks are lost.
    Copied,
}

impl Op {
    /// The open it is asked of.
    pub fn open(self) -> Option<u64> {
        match self {
            Self::Close { open }
            | Self::Flush { open }
            | Self::Write { open, .. }
            | Self::Read { open, .. }
            | Self::Fsync { open }
            | Self::Resize { open, .. }
            | Self::Lock { open, .. }
            | Self::Unlock { open, .. } => Some(open),
            Self::Size { open, .. } => open,
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum Outcome {
    Ok,
    Node(u64),
    Value(u64),
    /// The read began at or past the end.
    End,
    /// The length in blocks, and how many names the file has.
    Size { blocks: u64, links: u32 },
    /// Bit `n`: the folder's name `n`.
    Names(u8),
    Errno(i32),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Event {
    Asked { program: u8, id: u64, at_us: u64, op: Op },
    Answered { program: u8, id: u64, at_us: u64, outcome: Outcome, by: By },
    Unanswered { program: u8, id: u64, at_us: u64 },
    Skipped { program: u8, act: String },
    /// `waiting`: how many requests of that machine the client had not answered.
    ClientKilled { machine: u8, waiting: u32, at_us: u64 },
    ClientStarted { machine: u8, at_us: u64 },
    /// The machine went down, and every program on it: what they asked goes unheard, and what they had open or locked is theirs no more.
    WentDown { machine: u8, at_us: u64 },
    Booted { machine: u8, at_us: u64 },
    ServerKilled { at_us: u64 },
    ServerStarted { at_us: u64 },
    /// A planned stop that saved everything, and the start that took it up.
    ServerStopped { at_us: u64 },
    ServerResumed { at_us: u64 },
    /// The machine's mount said it has given everything back, and later woke.
    Slept { machine: u8, at_us: u64 },
    /// What slept goes on as a copy from now.
    Copied { machine: u8, slept: bool, at_us: u64 },
    Link { machine: u8, state: LinkState, at_us: u64 },
    /// A fault began; `state`: the one it was aimed at. `facts`: of each machine, just before.
    Fault { machine: u8, fault: Fault, state: Option<State>, facts: [Facts; MACHINES as usize], at_us: u64 },
    /// The holder of `machine` lost what it had past `from` of its log, as it took `why`.
    Lost { machine: u8, from: u64, why: String, at_us: u64 },
    /// The acts are over: what follows looks at everything, from each machine.
    Looking { at_us: u64 },
    Over { at_us: u64 },
}

pub struct Mount;

impl Story for Mount {
    type What = What;
    type Event = Event;
    type Situation = Situation;
    const FAILS_UNREACHED: bool = true;

    fn situations() -> Vec<Situation> {
        reach::situations()
    }
    fn excused(situation: Situation) -> Option<&'static str> {
        reach::excused(situation)
    }

    fn plan(seed: u64) -> Plan<What> {
        generate::plan(seed)
    }
    fn judge(history: &[Event]) -> Result<(), Violation> {
        check::judge(history)
    }
    fn heard(line: &str) -> Option<Situation> {
        reach::heard(line)
    }

    fn reach(history: &[Event]) -> BTreeSet<Situation> {
        reach::reach(history)
    }
    fn observed(history: &[Event]) -> String {
        observed::observed(history)
    }
    fn act(step: &Step<What>) -> Option<String> {
        match step.what {
            What::Act { act, .. } => Some(format!("{act:?}")),
            _ => None,
        }
    }
    fn skipped(event: &Event) -> Option<&str> {
        match event {
            Event::Skipped { act, .. } => Some(act),
            _ => None,
        }
    }
}
