//! The world around the two kernels: the server's disk, the network, two
//! holders, one plain NFS client and the platform. Only the kernels decide;
//! this file does to the world what their answers say.
use std::collections::{BTreeMap, BTreeSet};

use glidenfs_kernels::ownership::index::Walk;
use glidenfs_kernels::ownership::redo::{Class, Mark, Name, Redo, Replay, Touch};
use glidenfs_kernels::ownership::room::{LEAST, Promise, Takes, takes};
use glidenfs_kernels::ownership::{
    Boot, CrossId, GrantId, LEASE, Millis, Node, NodeId, OwnerId, Position,
    holder::{self, Answer, Call, Clock, Holder, Kind, Tell},
    server::{self, Reply, Server},
};

/// One step of the model's clock: two make a lease.
pub const TICK: u64 = LEASE.0 / 2;
/// A log with no mark yet.
pub const UNMARKED: Mark = Mark {
    position: Position(0),
    saved: Position(0),
    count: 0,
};

/// Whether a change is of names or of data.
pub fn class_of(keep: Keep) -> Class {
    match keep {
        Keep::No => Class::Data,
        Keep::One | Keep::Drop(_) => Class::Names,
    }
}

/// What `batch_end` sees of a change of names: the name of the file deleted, or
/// the hidden name closed.
pub fn touch_of(change: &Change) -> Option<Touch> {
    let (folder, name, objects) = match change.keep {
        Keep::No => return None,
        Keep::One => (0, change.at as u64, vec![NodeId(change.at as u64)]),
        Keep::Drop(id) => (u64::MAX, u64::from(id), Vec::new()),
    };
    Some(Touch {
        class: Class::Names,
        names: vec![Name {
            folder: NodeId(folder),
            name,
        }],
        objects,
    })
}

/// Owner ids of holder `h` are `h` plus multiples of this.
pub const IDS: u64 = 16;
/// The plain client's owner number.
pub const PLAIN: u64 = 9;

/// The folders and files. `d` holds `f` and the folder `e`, which holds `g`.
/// `link` is a second name of `f` in the folder `x`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum At {
    D,
    F,
    E,
    G,
    X,
    Link,
    /// A second folder beside `E`.
    H,
    /// The file in `H`.
    I,
}

impl At {
    pub const ALL: [At; 8] = [At::D, At::F, At::E, At::G, At::X, At::Link, At::H, At::I];

    pub fn folder(self) -> bool {
        matches!(self, At::D | At::E | At::X | At::H)
    }

    pub fn node(self) -> Node {
        let chain: &[u64] = match self {
            At::D => &[0, 1],
            At::F => &[0, 1, 2],
            At::E => &[0, 1, 3],
            At::G => &[0, 1, 3, 4],
            At::X => &[0, 5],
            At::Link => &[0, 5, 2],
            At::H => &[0, 1, 6],
            At::I => &[0, 1, 6, 7],
        };
        chain.iter().map(|&n| NodeId(n)).collect()
    }
}

/// The folder each name sits in and what it names, a bit each in a holder's
/// tree: what a walk lists, top down.
pub const LINKS: [(At, At); 4] = [
    (At::D, At::F),
    (At::D, At::E),
    (At::E, At::G),
    (At::X, At::Link),
];
pub const ALL_LINKS: u8 = 0b1111;

pub const CRASHED_BETWEEN: u8 = 1;
pub const MOVED_BETWEEN: u8 = 2;
/// A later mount listed a folder the file had left.
pub const MOUNTED_BETWEEN: u8 = 4;

/// The [`LINKS`] between `at` and the top: each is one folder to list.
pub fn links_to(at: At) -> u8 {
    match at {
        At::F => 0b0001,
        At::E => 0b0010,
        At::G => 0b0110,
        At::Link => 0b1000,
        _ => 0,
    }
}

/// An owner id as the kernels type it.
pub fn oid(owner: u64) -> OwnerId {
    OwnerId(u128::from(owner))
}

/// And back.
pub fn id_of(owner: OwnerId) -> u64 {
    u64::try_from(owner.0).unwrap_or(u64::MAX)
}

/// The most holders a scenario has.
pub const HOLDERS: usize = 3;

/// A third holder, for the circles two cannot make.
#[derive(Clone, Copy, Debug)]
pub struct Third {
    pub asks: &'static [At],
    pub files: &'static [At],
    pub opens_of: Option<At>,
    pub deleted: bool,
}

/// What one scenario contains.
#[derive(Clone, Copy, Debug)]
pub struct Scenario {
    /// What each holder asks to own; empty for an absent holder.
    pub asks: [&'static [At]; 2],
    /// The files the programs use.
    pub files: [&'static [At]; 2],
    /// What the plain client does.
    pub plain: &'static [Use],
    /// `f` has a second name, `link`.
    pub linked: bool,
    /// The holders have not seen the second name, only the count of two.
    pub unseen: bool,
    pub room: u64,
    /// Keep what the server and a restart's marks have set aside for each
    /// grant, and hold the holders to it. Elsewhere it is dropped after each
    /// step.
    pub rooms: bool,
    pub cap: u64,
    pub asked: u8,
    pub writes: u8,
    /// Stores into a mapping.
    pub stores: u8,
    pub fsyncs: u8,
    pub ticks: u8,
    pub drops: u8,
    pub dups: u8,
    /// The holder process alone restarts from its journal.
    pub crashes: u8,
    /// The guest crashes and boots again, keeping all of its log or none.
    pub reboots: u8,
    /// The file system is mounted again in the same boot, on the same log.
    pub remounts: u8,
    /// The mount has a new NFS client and its link's connection is kept.
    pub forgets: u8,
    /// Holder 0 never answers a recall: it lives, sends its changes and
    /// keeps what it was lent.
    pub mute: bool,
    /// Changes the server cannot run.
    pub fails: u8,
    /// Changes the server's machine could not run yet (no room): sent again.
    pub postpones: u8,
    /// Holder 0's clock falls a third of a lease behind, unannounced.
    pub drifts: u8,
    /// The sandbox dies, holder and log with it.
    pub deaths: u8,
    pub restarts: u8,
    /// A restart may also keep every change that ran, not only what was
    /// synced.
    pub kept: bool,
    /// The log positions past a create at which it is named by id; 0 where
    /// every object is named by its handle.
    pub window: u64,
    pub pauses: u8,
    pub copies: u8,
    /// Holder 0 is snapshotted, runs on, dies, and the snapshot is restored in
    /// its place, at its address, and told it is the one that slept.
    pub restores: u8,
    /// The platform may never say which a resumed holder is: the holder then
    /// takes itself for a copy.
    pub no_word: bool,
    /// Days an owner can stay silent.
    pub days: u8,
    /// Replies to a holder arrive at once; elsewhere they are messages that
    /// may be late, lost or repeated.
    pub eager: bool,
    /// How often each holder's program may lock `f`.
    pub locks: [u8; 2],
    /// Each holder's program opened `f` at the server, and locks it through
    /// that open.
    pub served_open: bool,
    /// Holders also rename or link across their edge.
    pub borders: bool,
    /// The server takes its time: running a change and making the volume
    /// durable are steps of their own.
    pub slow: bool,
    /// A writer writes again in every round of the fair run.
    pub nonstop: bool,
    /// How long a name is lent to the guest kernel.
    pub lend: u64,
    /// Programs also look things up, and hold `f` open.
    pub looks: bool,
    pub opens: bool,
    /// Where each holder's rename goes, besides the file it moves.
    pub into: [Option<At>; 2],
    /// Flushes that fail.
    pub flush_fails: u8,
    /// Nothing gives anyone a cause to lose work, or to be ended as overdue.
    pub calm: bool,
    /// The server does not know which folder the plain client's file is in.
    pub unplaced: bool,
    /// Every grant's index is complete and true.
    pub indexed: bool,
    /// One holder and nobody else wants anything: nothing of its own takes
    /// anything back, and it keeps what it is lent.
    pub alone: bool,
    /// A plain move is admitted and runs for a while before it lands.
    pub long_moves: bool,
    /// The plain client's move is read and asked about in two steps, and
    /// meanwhile another client may put the folder `E` under its name.
    pub raced: bool,
    /// The folder `E` is made under that name instead, by what takes no name
    /// away (a mkdir, an owner's log): no move ends, and `E` is lent only
    /// once it is there.
    pub makes: bool,
    /// A plain change of `link` is read and asked about in two steps, and
    /// meanwhile another client may move `X`, the folder over it, into `D`.
    pub carried: bool,
    /// The plain client makes its requests again and again.
    pub again: bool,
    /// A folder that is removed, once, while nothing is lent over it. A
    /// holder's handle of it still names it at the server, which has it open.
    pub vanishes: Option<At>,
    /// A folder or file that another client, or a plain one, moves out of the
    /// lent folder once, while nothing is lent over it. Its holder writes what
    /// lies under it through an open it made before.
    pub moves_away: Option<At>,
    /// A folder of holder 0's that nobody else touches: it is lent whenever
    /// holder 0 holds nothing and asks for it.
    pub aside: Option<At>,
    /// A logged write is answered in a step of its own, and a crash before
    /// it makes the successor answer it from the log or make it again.
    pub pending: bool,
    /// The places for opens a grant comes with.
    pub opens_room: u64,
    /// The most blocks a holder takes of what the server says a new grant
    /// has room for: less than was set aside, to run short.
    pub blocks_room: u64,
    /// A program closes `f` again, and may open it again.
    pub reopens: bool,
    /// A request at the server is sent, run and answered in steps of their
    /// own, so a crash can fall between them.
    pub unanswered: bool,
    /// Files a holder's programs delete while they have them open. The
    /// server keeps each until it is closed.
    pub unlinks: u8,
    /// The programs close them again.
    pub shuts: bool,
    /// The most of them the server keeps for one owner.
    pub keeps_most: u64,
    /// The file each holder's program opens, where [`Scenario::opens`].
    pub opens_of: [Option<At>; 2],
    /// Folders lent before anything else happens, in this order, each as
    /// asked: a plain client has been in the folder above them, so none is
    /// lent higher.
    pub lent: &'static [(usize, At)],
    /// The server cannot place the files the programs open (hard links),
    /// while it places the plain client's.
    pub unplaced_opens: bool,
    /// The folder lent to each holder is too large to index: its grant may
    /// hold any file with no known folder.
    pub refused: [bool; 2],
    /// An index is whole only once its walk, a step of its own, has run.
    pub walks: bool,
    /// Indexes given up after they were made, once a request wants one.
    pub spoils: u8,
    /// Times the holder's log disk fills as it writes an entry.
    pub full: u8,
    /// Grants whose holder cannot be told of them.
    pub untold: u8,
    /// The restarted export lends nothing any more.
    pub stops_lending: bool,
    /// Grace runs out whether or not everything has been reclaimed.
    pub expires: bool,
    /// A restarted server has no table of owners.
    pub forgets_table: bool,
    /// Each holder's program deletes the file it holds open, and the server
    /// is given it, before the scenario begins ([`Scenario::lent`]).
    pub deleted: [bool; 2],
    /// Absent, the scenario has two holders.
    pub third: Option<Third>,
}

pub const NOTHING: Scenario = Scenario {
    asks: [&[], &[]],
    files: [&[], &[]],
    plain: &[],
    linked: false,
    unseen: false,
    room: 2,
    rooms: false,
    cap: 3,
    asked: 0,
    writes: 0,
    stores: 0,
    fsyncs: 0,
    ticks: 0,
    drops: 0,
    dups: 0,
    crashes: 0,
    deaths: 0,
    restarts: 0,
    kept: false,
    window: 0,
    pauses: 0,
    copies: 0,
    restores: 0,
    no_word: false,
    locks: [0, 0],
    served_open: false,
    borders: false,
    eager: false,
    reboots: 0,
    remounts: 0,
    forgets: 0,
    mute: false,
    fails: 0,
    postpones: 0,
    drifts: 0,
    slow: false,
    nonstop: false,
    lend: 0,
    looks: false,
    opens: false,
    into: [None, None],
    flush_fails: 0,
    days: 0,
    calm: false,
    unplaced: false,
    indexed: false,
    alone: false,
    long_moves: false,
    raced: false,
    makes: false,
    carried: false,
    again: false,
    vanishes: None,
    moves_away: None,
    aside: None,
    pending: false,
    opens_room: 100,
    blocks_room: u64::MAX,
    reopens: false,
    unanswered: false,
    unlinks: 0,
    shuts: false,
    keeps_most: 0,
    opens_of: [Some(At::F), Some(At::F)],
    lent: &[],
    unplaced_opens: false,
    refused: [false, false],
    walks: false,
    spoils: 0,
    full: 0,
    untold: 0,
    stops_lending: false,
    expires: false,
    forgets_table: false,
    deleted: [false, false],
    third: None,
};

/// What the plain client does.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Use {
    Read(At),
    Write(At),
    /// Rename or remove it.
    Move(At),
    /// Open with a delegation: it then reads without asking.
    Delegate(At),
    /// Lock `f`.
    Lock,
    /// Open a file and keep it open.
    Hold(At),
}

/// One thing a restarted server is to be given back: a client reclaims them
/// one call at a time, in this order.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Item {
    /// The open of the file the program holds.
    Open,
    /// The lock under it.
    Lock,
    /// A delegation.
    Delegation,
    /// A file it deleted and has open: the change that deleted it.
    Kept(u8, At),
}

/// A move whose claim is made and whose name has not been looked at again.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Claim {
    /// Made for the name as it was read: whether it showed `E`.
    Made(bool),
    /// The name showed another folder: the move is placed again, the claim
    /// still made.
    Again,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Msg {
    Ask {
        owner: u64,
        boot: u64,
        at: At,
        sent: u64,
        generation: u64,
    },
    Change {
        owner: u64,
        boot: u64,
        number: u64,
        seq: u64,
        id: u8,
        at: At,
        keep: Keep,
        /// What the holder's repeat says of it.
        redo: Redo,
        /// The position of a create it names by id.
        by_id: Option<u64>,
    },
    Sync {
        owner: u64,
        upto: u64,
    },
    Release {
        owner: u64,
        number: u64,
    },
    /// The lease, renewed.
    Renew {
        owner: u64,
        sent: u64,
        generation: u64,
        grants: Vec<u64>,
    },
    /// The opens and locks under a grant.
    Adopt {
        owner: u64,
        number: u64,
        lock: bool,
        open: bool,
        /// The deleted files its programs have open.
        kept: BTreeSet<u8>,
    },
    Hello {
        owner: u64,
        boot: u64,
        /// Where its log ends.
        end: u64,
    },
    /// A SYNC answered: the server has no log of this owner.
    Gone {
        h: usize,
    },
    Adopted {
        h: usize,
        number: u64,
    },
    Granted {
        h: usize,
        number: u64,
        upto: u64,
        at: At,
        depth: usize,
        sent: u64,
        generation: u64,
        room: u64,
        /// The blocks and inodes set aside for it.
        disk: (u64, u64),
        keeps: u64,
    },
    Position {
        h: usize,
        upto: u64,
    },
    Synced {
        h: usize,
        upto: u64,
        /// The last change applied when `kept` was counted.
        applied: u64,
        /// Each grant, with the blocks and inodes kept for it.
        kept: Vec<(u64, u64, u64)>,
    },
    Renewed {
        h: usize,
        sent: u64,
        generation: u64,
        recalled: Vec<u64>,
        stale: Vec<u64>,
    },
    /// A call refused because the server does not know who sent it.
    Unheard {
        h: usize,
    },
    Stale {
        h: usize,
        number: u64,
    },
    Failed {
        h: usize,
    },
    /// An ADOPT answered DELAY.
    PutOff {
        h: usize,
        number: u64,
    },
    /// The answer to HELLO, with every grant the server has of the owner.
    Greeted {
        h: usize,
        boot: u64,
        upto: u64,
        held: Vec<u64>,
        instance: u8,
        /// Where the saved mark stood, for a log read from disk.
        mark: Option<u64>,
    },
    Unknown {
        h: usize,
    },
    Recall {
        h: usize,
        number: u64,
    },
}

/// What a change does to the files the server keeps for its owner.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Keep {
    /// Nothing.
    No,
    /// It deletes a file that is open: one more is kept.
    One,
    /// The file the change of this id deleted is closed: it goes.
    Drop(u8),
}

/// One change to the file system.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Change {
    pub by: u64,
    /// Which of its logs: a holder that starts over numbers from the start.
    pub epoch: u8,
    pub id: u8,
    pub at: At,
    pub keep: Keep,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum Paused {
    #[default]
    No,
    /// After an announced pause that gave everything back.
    Clean,
    /// Without that: unannounced, or the bound on the wait ran out.
    Cut,
}

/// The numbers of a program's requests: the rename sent beside the log, and
/// any other call, which is over at once.
pub const BORDER: CrossId = CrossId(1);
pub const OTHER: CrossId = CrossId(2);

/// A rename sent beside the log.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Cross {
    /// How long its program's history was when the kernel let it go.
    pub since: usize,
    /// For [`Scenario::alone`]: a GRANT, its answer or a RELEASE was on its
    /// way when it left.
    pub raced: bool,
}

/// A request let go to the server, where [`Scenario::unanswered`] tells its
/// steps apart.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum Flight {
    #[default]
    Unsent,
    /// The server has it and will run it.
    Sent,
    /// The server ran it; no answer is back.
    Ran,
}

/// One holder, and what its programs have seen.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Side {
    pub h: Holder,
    /// The changes its programs made, in order: change `i` has position
    /// `skipped + i + 1` in the log.
    pub history: Vec<Change>,
    /// The server instance that last greeted it.
    pub instance: u8,
    /// The repeat it runs over its log, in the worker's memory.
    pub replay: Replay,
    /// It has the handles of every create up to here, read from the instance
    /// that answers now.
    pub read: u64,
    pub epoch: u8,
    /// What its disk kept of the log at the last guest crash, until the
    /// server has said where it got to.
    pub kept: Option<u64>,
    /// Where the log its disk kept ended when it was last mounted anew.
    pub carried: u64,
    /// A rename or link not yet made: sent beside the log, or, with no
    /// crossing, to be asked again.
    pub blocked: Option<(At, Option<Cross>)>,
    /// Where the request `blocked` let go has got to.
    pub flight: Flight,
    /// A call of that request has run and the next one is waited for: nothing
    /// of it runs at the server.
    pub put_off: bool,
    /// A successor has that request again and has not put it to the kernel.
    pub again: bool,
    /// Names lent to the guest kernel, and until when.
    pub lent: BTreeMap<At, u64>,
    /// A file its program stored into through a mapping, not yet written
    /// back.
    pub mapped: Option<At>,
    /// Its program holds `f` open.
    pub open: bool,
    /// The grant under which it last looked at the names of the file it has
    /// open.
    pub learnt: Option<GrantId>,
    /// Its tree has these [`LINKS`]; a new worker has none, until a listing.
    /// The guest kernel knows the moved node from the start.
    pub named: u8,
    /// The records it keeps still give these [`LINKS`].
    pub recorded: u8,
    /// A walk down to the file under this grant has listed this many folders.
    pub walk: Option<(GrantId, u8)>,
    /// The grant the holder counts that open under; `None` for one at the
    /// server.
    pub under: Option<GrantId>,
    /// What the holder's count of losses said when it was opened.
    pub since: u64,
    /// The holder has been lost while it was open.
    pub broke: bool,
    /// The server restarted: HELLO comes before anything else.
    pub greet: bool,
    /// What the restarted server does not yet have of what its NFS client had
    /// there: no other call of it goes until all are reclaimed.
    pub half: Vec<Item>,
    /// Grace ended before it was done: every reclaim left is refused.
    pub refused: bool,
    /// Its open was refused and is to be made again by its filehandle.
    pub reopen: bool,
    /// The file it reclaims was looked up by a name first.
    pub looked: bool,
    /// The grant whose ADOPT this connection was last refused.
    pub adopt_refused: Option<u64>,
    /// A new process took that over and reclaims before its link runs.
    pub connecting: bool,
    /// Positions a new log at the server started past, none of them ours.
    pub skipped: u64,
    /// The largest position an fsync asked for.
    pub want: u64,
    pub paused: Paused,
    pub announced: bool,
    /// It booted or mounted again with a sleep announced.
    pub slept_over: bool,
    /// The last pause was an announced one that gave everything back.
    pub clean: bool,
    /// A copy that has not been told so.
    pub is_copy: bool,
    pub generation: u64,
    /// Which boot of its guest this is, and which mount.
    pub guest: u64,
    pub mount: u64,
    /// Its mount has a new NFS client that HELLO has not been said with.
    pub anew: bool,
    /// Time its clock missed while stopped.
    pub lag: u64,
    pub asked: u8,
    /// Its program believes it holds the lock on `f`.
    pub locked: bool,
    /// Locks taken so far; the last one's number is its id.
    pub taken: u8,
    /// A conflict ended its NFS client, and its lock with it: it has no
    /// session, and nothing it sends is run, until it has a new client, which
    /// is when its program hears of the loss.
    pub no_session: bool,
    /// Someone else held the lock while this program believed it did.
    pub stolen: bool,
    /// The sandbox is gone.
    pub dead: bool,
    /// The position of the change its program has no answer for.
    pub awaited: Option<u64>,
    /// The first position the ring still holds.
    pub kept_from: u64,
}

impl Side {
    /// Its log begins again, from nothing.
    pub fn start_over(&mut self) {
        self.replay = Replay::Over;
        self.read = 0;
        self.history.clear();
        self.skipped = 0;
        self.want = 0;
        self.kept = None;
        self.carried = 0;
        self.blocked = None;
        self.flight = Flight::Unsent;
        self.put_off = false;
        self.again = false;
        self.awaited = None;
        self.mapped = None;
        self.kept_from = 1;
    }
}

/// What is left of the scenario's budgets.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Left {
    pub writes: u8,
    /// Stores into a mapping.
    pub stores: u8,
    pub fsyncs: u8,
    pub ticks: u8,
    pub drops: u8,
    pub dups: u8,
    pub crashes: u8,
    pub reboots: u8,
    pub remounts: u8,
    pub forgets: u8,
    pub fails: u8,
    pub postpones: u8,
    pub drifts: u8,
    pub deaths: u8,
    pub restarts: u8,
    pub pauses: u8,
    pub copies: u8,
    pub restores: u8,
    pub flush_fails: u8,
    /// Days an owner can stay silent.
    pub days: u8,
    pub unlinks: u8,
    pub spoils: u8,
    pub full: u8,
    pub untold: u8,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct World {
    pub server: Server,
    /// What the server holds of who has waited for its NAMES since it started.
    pub table_rooms: Vec<Promise>,
    /// The room the owners' marks list, one row a grant.
    pub listed: Vec<Promise>,
    pub disk: Vec<Change>,
    /// How much of `disk` survives a crash of the server.
    pub synced: usize,
    /// One for each of [`Scenario::holders`].
    pub holders: Vec<Side>,
    /// The plain client's request still waiting.
    pub waiting: Option<Use>,
    /// Requests of the plain client not yet made, as a bit set.
    pub todo: u8,
    pub delegated: Option<At>,
    /// What a plain move that was admitted and has not landed is on.
    pub moving: Option<At>,
    /// The running move, of a folder, has changed the name and not landed.
    pub renamed: bool,
    /// [`Scenario::carried`]: `X` is in `D`.
    pub carried: bool,
    /// The plain client's move has read its name: whether it showed `E` then,
    /// and how many moves had ended. For [`Scenario::carried`], whether `X` was
    /// in `D` then.
    pub placed: Option<(bool, u8)>,
    /// The plain client's move has claimed and not yet looked again.
    pub claim: Option<Claim>,
    /// Requests that took a name and have ended.
    pub names_ended: u8,
    /// [`Scenario::vanishes`] has no name any more.
    pub vanished: bool,
    /// [`Scenario::moves_away`] has moved.
    pub away: bool,
    /// A holder's rename or link brought the first into the second while
    /// another had it in use: it lies there now.
    pub landed: Option<(At, At)>,
    /// A holder's own rename or link was told to wait for the folder it goes
    /// into.
    pub arrival_waited: bool,
    /// What came between two listings of a walk: [`CRASHED_BETWEEN`],
    /// [`MOVED_BETWEEN`]; and [`MOUNTED_BETWEEN`].
    pub between: u8,
    /// A GRANT for it was asked after that.
    pub asked_vanished: bool,
    /// The name the plain client moves shows `E`.
    pub swapped: bool,
    /// A move was told to read its name again.
    pub again: bool,
    pub plain_locked: bool,
    /// The file the plain client holds open.
    pub plain_open: Option<At>,
    /// What the plain client has still to reclaim.
    pub plain_owed: Vec<Item>,
    /// Grace ended before the plain client was done.
    pub plain_refused: bool,
    /// Where the walk of each grant's index has got ([`Scenario::walks`]).
    pub indexes: BTreeMap<u64, Walk>,
    /// Something was asked whose folder is not known: walks are worth it.
    pub index_wanted: bool,
    /// Whether the export lends, and witnesses.
    pub lends: bool,
    pub untell: bool,
    pub untold: bool,
    pub filled: bool,
    pub stopped_over_grants: bool,
    /// Deleted files whose program has lost them, and is told so.
    pub told_lost: BTreeSet<u8>,
    /// A reclaim waited for another holder's grant.
    pub waited_for_other: bool,
    /// What grace ran out on, a bit each, for the witnesses.
    pub ran_out: u8,
    pub net: BTreeSet<Msg>,
    pub now: u64,
    /// Changes told to run and not yet run, in order.
    pub running: Vec<(u64, u64, Change, Redo, Option<u64>)>,
    /// Syncs started: the position and how much of the disk each covers.
    pub flushes: BTreeSet<(u64, u64, usize)>,
    /// Changes running, and syncs started, whose caller's connection is gone:
    /// their answer reaches nobody.
    pub deaf_runs: BTreeSet<Change>,
    pub deaf_flushes: BTreeSet<(u64, u64, usize)>,
    /// Which events have met, a bit each, for the witnesses that need two.
    pub together: u8,
    /// When the server's lease of each owner ends.
    pub lease: BTreeMap<u64, u64>,
    /// Owners whose lease ran out.
    pub ended: BTreeSet<u64>,
    /// Owners the server could not serve as promised. Each learns it at its
    /// next call; until then what it still does locally is lost with the rest.
    pub failed: BTreeSet<u64>,
    /// (grant number, node): changed by someone else since that grant.
    pub dirty: BTreeSet<(u64, At)>,
    /// Who each number was given to.
    pub issued: BTreeMap<u64, u64>,
    /// Changes unsent when the server cut their holder off: the holder will
    /// be told, so others need not see them.
    pub cut: BTreeSet<u8>,
    /// Which holders have `f` open at the server.
    pub opened: [bool; HOLDERS],
    /// An open the holder counted has been closed.
    pub closed: bool,
    /// The server restarted and grace is not over.
    pub grace: bool,
    /// The server's lock table: the holder that has `f`.
    pub lock: Option<usize>,
    /// Take backs a plain request caused, counted up to two, where a folder
    /// is kept aside.
    pub recalls: u8,
    pub linked: bool,
    pub next_id: u8,
    pub left: Left,
    /// A delete went to the server because the holder had no room for it.
    pub past: bool,
    /// A lock at the server was let go there with its folder lent.
    pub let_go_lent: bool,
    /// A write back was logged under a grant going back.
    pub backed: bool,
    /// Deleted files the server has open for their holder: ADOPT handed
    /// them over, and no program has closed them since.
    pub handed: BTreeSet<u8>,
    /// Deleted files a program closed at the server.
    pub shut: BTreeSet<u8>,
    /// Deleted files whose hidden name the server removed by itself.
    pub forgotten: BTreeSet<u8>,
    /// An ADOPT that named only forgotten files was refused.
    pub late: bool,
    /// The server's instance: one more after every restart.
    pub instance: u8,
    /// The saved mark of each holder's log, on the server's disk, and how long
    /// the disk was when it last moved without a flush.
    pub marks: [Mark; HOLDERS],
    pub mark_len: [usize; HOLDERS],
    /// The name changes run since the mark, in the server's memory.
    pub batch: [Vec<Change>; HOLDERS],
    /// The mark a restarted server answers each holder, once it has cut it.
    pub answered: [Option<u64>; HOLDERS],
    /// The creates, by position, whose ids the server keeps.
    pub held_ids: [BTreeSet<u64>; HOLDERS],
    /// A change that named a create by its id ran.
    pub named_by_id: bool,
    /// Files whose folder a restarted server was told again by a LOOKUP.
    pub shown: BTreeSet<At>,
    /// Grants whose ADOPT the server told to wait (`Table::waiting`).
    pub put_off_grants: BTreeSet<u64>,
    /// An unplaced file was adopted while two folders were lent.
    pub adopted_beside: bool,
    /// An ADOPT, and a reclaim, was told to wait.
    pub adopt_waited: bool,
    /// An ADOPT gave the server opens or locks while State waited for
    /// reclaims.
    pub adopted_in_grace: bool,
    pub reclaim_waited: bool,
    /// A reclaim was made only after the server had ended the loan it was
    /// under.
    pub reclaimed_late: bool,
    /// A new process took up a session half reclaimed.
    pub taken_half: bool,
    /// The scenario's [`Scenario::window`].
    pub window: u64,
    /// Holder 0 as it was snapshotted, until it is restored.
    pub snapshot: Option<Box<Side>>,
    /// The changes the original made past the snapshot it was restored from.
    pub ran_past: BTreeSet<u8>,
    /// A HELLO's answer showed a holder that another had used its id.
    pub outran: bool,
    pub broken: Option<&'static str>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Action {
    Ask(usize, At),
    /// [`Scenario::vanishes`] is removed.
    Vanish,
    /// [`Scenario::carried`]: another client moves `X` into `D`.
    Carry,
    /// [`Scenario::moves_away`] moves; by the other holder's client, or by a
    /// plain one.
    MoveAway(bool),
    Write(usize, At),
    /// A program stores into a mapping of a file.
    Store(usize, At),
    /// The guest kernel writes the page back.
    Back(usize),
    Border(usize, At),
    /// A program deletes a file it has open.
    Unlink(usize, At),
    /// A program closes a file it deleted.
    Shut(usize),
    /// A program with no grant closes a deleted file it has at the server.
    ShutHanded(usize),
    /// The server removes the hidden names it need not keep for this owner.
    Sweep(u64),
    Lock(usize),
    Unlock(usize),
    /// Another lock under the one listed.
    Relock(usize),
    /// Part of the listed lock let go.
    Narrow(usize),
    Heard(usize),
    Fsync(usize),
    Pump(usize, holder::Due),
    /// The server runs the oldest change of this holder's, or fails to.
    Finish(u64, bool),
    /// The server's machine could not run the oldest change of this owner's
    /// now: it is told to run again.
    Postpone(u64),
    Flushed(u64, u64, usize, bool),
    Lapse(u64),
    /// A day passes with the owners whose lease ran out saying nothing.
    ADay,
    /// A program looks a file up.
    Look(usize, At),
    /// A program opens `f`.
    Open(usize),
    /// The NFS client asks for an open or lock it had again.
    GiveAgain(usize),
    /// A program closes `f`.
    Close(usize),
    /// Another client renames `E` onto the name the plain client moves, or
    /// makes it there ([`Scenario::makes`]).
    Swap,
    /// The server runs a rename sent beside the log.
    Execute(usize),
    /// The rename leaves for the server.
    Send(usize),
    /// The call ran and the next one of the request is put off: the worker
    /// waits for it, holding nothing back.
    PutOff(usize),
    /// Its answer arrives.
    Returned(usize),
    /// A successor puts the request it was left with to the kernel.
    Replay(usize),
    Deliver(Msg),
    Dup(Msg),
    Drop(Msg),
    Recall(usize, u64),
    /// The link of an owner id its holder gave up releases a grant of it.
    Spent(u64, u64),
    Want(Use),
    /// The plain request is made, the indexes answering as the number says.
    Try(u8),
    Done,
    /// The running plain move of a folder changes the name, before it lands.
    Renamed,
    /// The running plain move lands.
    Moved,
    Tick,
    Crash(usize),
    /// The program is answered for its logged change.
    Answer(usize),
    /// The guest crashes and boots again, keeping all its log or none.
    Reboot(usize, bool),
    /// The file system is mounted again, the guest not booting.
    Remount(usize),
    /// The mount has a new NFS client; the link's connection is kept.
    Forget(usize),
    /// The link sees that the session is not the one it said HELLO with.
    Notice(usize),
    Drift,
    /// The data of every entry is in place.
    Written(usize),
    /// The platform says which this is.
    Wake(usize),
    /// The platform said nothing in time.
    NoWord(usize),
    /// Every file open at the loss is closed.
    Clear(usize),
    Die(usize),
    /// The platform says a dead sandbox's holder is stopped.
    Report(usize),
    Restart,
    /// A restart that keeps every change that ran.
    RestartKept,
    Reclaim,
    /// The plain client reclaims the next thing it had.
    PlainReclaim,
    /// A program uses a file whose open was refused: it is opened again.
    Reopen(usize),
    /// The walk of a grant's index runs to its end.
    Walk(u64),
    /// The index of a grant is given up.
    Spoil(u64),
    /// The holder's log disk fills as it writes an entry.
    DiskFull(usize),
    /// A GRANT whose holder cannot be told.
    DeliverUntold(Msg),
    Announce(usize),
    Slept(usize),
    Bound(usize),
    Pause(usize),
    Resume(usize),
    Copy,
    /// A snapshot of holder 0 is taken.
    Snapshot,
    /// Holder 0 dies and the snapshot runs in its place.
    Restore,
}

impl Scenario {
    /// The file holder `h`'s program opens, `f` where it opens none.
    pub fn holders(&self) -> usize {
        if self.third.is_some() { HOLDERS } else { 2 }
    }

    pub fn asks(&self, h: usize) -> &'static [At] {
        match self.asks.get(h) {
            Some(&asks) => asks,
            None => self.third.map_or(&[], |third| third.asks),
        }
    }

    pub fn files(&self, h: usize) -> &'static [At] {
        match self.files.get(h) {
            Some(&files) => files,
            None => self.third.map_or(&[], |third| third.files),
        }
    }

    pub fn opens_of(&self, h: usize) -> Option<At> {
        match self.opens_of.get(h) {
            Some(&file) => file,
            None => self.third.and_then(|third| third.opens_of),
        }
    }

    pub fn deleted(&self, h: usize) -> bool {
        match self.deleted.get(h) {
            Some(&deleted) => deleted,
            None => self.third.is_some_and(|third| third.deleted),
        }
    }

    pub fn refused(&self, h: usize) -> bool {
        self.refused.get(h) == Some(&true)
    }

    pub fn locks(&self, h: usize) -> u8 {
        self.locks.get(h).copied().unwrap_or(0)
    }

    pub fn into(&self, h: usize) -> Option<At> {
        self.into.get(h).copied().flatten()
    }

    pub fn opened_by(&self, h: usize) -> At {
        self.opens_of(h).unwrap_or(At::F)
    }
}

impl World {
    pub fn new(s: &Scenario) -> World {
        // What lets [`World::apply`] drop what is spent of a grant's room
        // where a scenario does not keep it: every write run, and run again
        // after a restart, takes less than the least a grant is made with.
        let one = takes(Takes::Write { offset: 0, len: 1 });
        let name = takes(Takes::Name);
        let writes =
            u64::from(s.writes + s.stores) * one.blocks + u64::from(s.unlinks) * name.blocks;
        assert!(
            writes * (1 + u64::from(s.restarts)) < LEAST.blocks
                && one.inodes == 0
                && name.inodes == 0,
            "a scenario spends room that decides something"
        );
        let side = |_| Side {
            h: Holder::new(LEASE, Millis(s.lend), s.cap, u64::MAX, Boot(1)),
            history: Vec::new(),
            epoch: 0,
            kept: None,
            carried: 0,
            blocked: None,
            flight: Flight::Unsent,
            put_off: false,
            again: false,
            lent: BTreeMap::new(),
            mapped: None,
            open: false,
            learnt: None,
            named: ALL_LINKS,
            recorded: ALL_LINKS,
            walk: None,
            under: None,
            since: 0,
            broke: false,
            greet: false,
            half: Vec::new(),
            refused: false,
            reopen: false,
            connecting: false,
            looked: false,
            adopt_refused: None,
            skipped: 0,
            want: 0,
            paused: Paused::No,
            announced: false,
            slept_over: false,
            clean: false,
            is_copy: false,
            instance: 0,
            replay: Replay::Over,
            read: 0,
            generation: 0,
            guest: 1,
            mount: 1,
            anew: false,
            lag: 0,
            asked: s.asked,
            locked: false,
            taken: 0,
            no_session: false,
            stolen: false,
            dead: false,
            awaited: None,
            kept_from: 1,
        };
        World {
            instance: 0,
            marks: [UNMARKED; HOLDERS],
            mark_len: [0; HOLDERS],
            batch: std::array::from_fn(|_| Vec::new()),
            answered: [None; HOLDERS],
            held_ids: std::array::from_fn(|_| BTreeSet::new()),
            named_by_id: false,
            put_off_grants: BTreeSet::new(),
            shown: BTreeSet::new(),
            adopted_beside: false,
            adopt_waited: false,
            adopted_in_grace: false,
            reclaim_waited: false,
            reclaimed_late: false,
            taken_half: false,
            snapshot: None,
            ran_past: BTreeSet::new(),
            outran: false,
            window: s.window,
            server: Server::new(LEASE),
            table_rooms: Vec::new(),
            listed: Vec::new(),
            disk: Vec::new(),
            synced: 0,
            holders: (0..s.holders()).map(side).collect(),
            waiting: None,
            todo: (1u8 << s.plain.len()) - 1,
            recalls: 0,
            delegated: None,
            moving: None,
            renamed: false,
            placed: None,
            claim: None,
            names_ended: 0,
            vanished: false,
            away: false,
            landed: None,
            arrival_waited: false,
            between: 0,
            asked_vanished: false,
            carried: false,
            swapped: false,
            again: false,
            plain_locked: false,
            plain_open: None,
            plain_owed: Vec::new(),
            plain_refused: false,
            indexes: BTreeMap::new(),
            index_wanted: false,
            lends: true,
            untell: false,
            untold: false,
            filled: false,
            stopped_over_grants: false,
            told_lost: BTreeSet::new(),
            waited_for_other: false,
            ran_out: 0,
            net: BTreeSet::new(),
            now: 0,
            running: Vec::new(),
            flushes: BTreeSet::new(),
            deaf_runs: BTreeSet::new(),
            deaf_flushes: BTreeSet::new(),
            together: 0,
            lease: BTreeMap::new(),
            ended: BTreeSet::new(),
            failed: BTreeSet::new(),
            dirty: BTreeSet::new(),
            issued: BTreeMap::new(),
            cut: BTreeSet::new(),
            opened: [false; HOLDERS],
            closed: false,
            grace: false,
            lock: None,
            linked: s.linked,
            next_id: 0,
            left: Left {
                writes: s.writes,
                stores: s.stores,
                fsyncs: s.fsyncs,
                ticks: s.ticks,
                drops: s.drops,
                dups: s.dups,
                crashes: s.crashes,
                reboots: s.reboots,
                remounts: s.remounts,
                forgets: s.forgets,
                fails: s.fails,
                postpones: s.postpones,
                drifts: s.drifts,
                deaths: s.deaths,
                restarts: s.restarts,
                pauses: s.pauses,
                copies: s.copies,
                restores: s.restores,
                flush_fails: s.flush_fails,
                days: s.days,
                unlinks: s.unlinks,
                spoils: s.spoils,
                full: s.full,
                untold: s.untold,
            },
            past: false,
            let_go_lent: false,
            backed: false,
            handed: BTreeSet::new(),
            shut: BTreeSet::new(),
            forgotten: BTreeSet::new(),
            late: false,
            broken: None,
        }
    }

    pub fn clock(&self, h: usize) -> Clock {
        let side = &self.holders[h];
        Clock {
            now: Millis(self.now - side.lag),
            generation: side.generation,
        }
    }

    /// The names a program gives for `at`.
    pub fn names(s: &Scenario, at: At) -> (Vec<Node>, u64) {
        if s.linked && matches!(at, At::F | At::Link) {
            (
                vec![at.node(), if at == At::F { At::Link } else { At::F }.node()],
                2,
            )
        } else {
            (vec![at.node()], 1)
        }
    }

    /// The names a holder has seen for `at`, and the count it was told.
    pub fn told(s: &Scenario, at: At) -> (Vec<Node>, u64) {
        let (mut names, links) = World::names(s, at);
        if s.unseen {
            names.truncate(1);
        }
        (names, links)
    }

    /// The owner id of holder `h` now.
    pub fn owner(&self, h: usize) -> u64 {
        h as u64 + IDS * u64::from(self.holders[h].epoch)
    }

    /// When the server's lease of `owner` ends. The lease is the NFS
    /// client's: an id given up lives as long as anything of its holder is
    /// heard.
    pub fn leased(&self, owner: u64) -> Option<u64> {
        let now = self.owner(World::holder_of(owner));
        let heard = self.lease.get(&owner);
        heard.max(self.lease.get(&now)).copied()
    }

    /// Which holder an owner id was taken by.
    pub fn holder_of(owner: u64) -> usize {
        // A stranger's and the plain client's ids are no holder's: they
        // count as the second's.
        let h = (owner % IDS) as usize;
        if h < HOLDERS { h } else { 1 }
    }

    /// Holder `h` takes a new owner id: nothing sent to the old one reaches
    /// it, and a log that starts again starts its history again.
    pub fn new_owner(&mut self, h: usize) {
        self.holders[h].epoch += 1;
        self.holders[h].greet = false;
        // Nothing lent to the old id is the new one's.
        self.net.retain(|m| m.for_holder() != Some(h));
        if holder::log_end(&self.holders[h].h).0 == 0 {
            // The shell finishes what it had at the server.
            self.drop_crossing(h);
            let side = &mut self.holders[h];
            let unsent = side.history.iter().filter(|c| !self.disk.contains(c));
            self.cut.extend(unsent.map(|c| c.id));
            side.start_over();
        }
        // Another owner: the server has nothing of the old one's for it.
        self.marks[h] = UNMARKED;
        self.batch[h].clear();
        self.answered[h] = None;
        self.held_ids[h].clear();
    }

    /// The request holder `h` had at the server is done with.
    /// Let go of what the kernel lets leave the ring.
    pub fn trim(&mut self) {
        for side in &mut self.holders {
            let end = holder::log_end(&side.h).0;
            side.kept_from = side.kept_from.min(end + 1);
            while side.kept_from <= end
                && holder::leaves(
                    Position(side.kept_from),
                    side.h.base,
                    None,
                    side.awaited == Some(side.kept_from),
                )
            {
                side.kept_from += 1;
            }
        }
    }

    pub fn drop_crossing(&mut self, h: usize) {
        (self.holders[h].flight, self.holders[h].again) = (Flight::Unsent, false);
        self.holders[h].put_off = false;
        if let Some((_, Some(_))) = self.holders[h].blocked.take() {
            self.tell(h, holder::Event::Crossed { id: BORDER });
        }
    }

    /// Whether holder `h`'s request at the server still holds its names back.
    pub fn holds_back(&self, h: usize) -> bool {
        let crossings = &self.holders[h].h.crossings;
        crossings
            .iter()
            .any(|c| c.id == BORDER && !c.names.is_empty())
    }

    /// As the mount does it between two calls of one request.
    pub fn tell_ran(&mut self, h: usize) {
        self.holders[h].put_off = true;
        self.tell(h, holder::Event::Ran { id: BORDER });
    }

    /// What the log must hold at the server before holder `h`'s request there
    /// goes; `None` when the holder has no record of it.
    pub fn border_upto(&self, h: usize) -> Option<Position> {
        let crossings = &self.holders[h].h.crossings;
        crossings.iter().find(|c| c.id == BORDER).map(|c| c.upto)
    }

    /// What holder `h` answers to a call, without doing it.
    pub fn answer(&self, s: &Scenario, h: usize, at: At, kind: Kind) -> (Holder, Answer) {
        let (names, links) = World::told(s, at);
        let call = Call {
            id: OTHER,
            names,
            links,
            opened: None,
            write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
            kind,
        };
        self.asked_of(h, call)
    }

    /// Whether a program that reads a file nothing is held over is answered
    /// while the volume still lacks a change the disk of `h` kept when it was
    /// mounted anew. One cut off for good is not waited for.
    pub fn told_too_early(&self, h: usize) -> bool {
        let side = &self.holders[h];
        let kept = side.carried.saturating_sub(side.skipped);
        let mut kept = side
            .history
            .iter()
            .take(usize::try_from(kept).unwrap_or(usize::MAX));
        if side.h.lost || kept.all(|c| self.disk.contains(c) || self.cut.contains(&c.id)) {
            return false;
        }
        let call = Call {
            id: OTHER,
            names: vec![vec![NodeId(u64::MAX)]],
            links: 1,
            opened: None,
            write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
            kind: Kind::Read,
        };
        matches!(self.asked_of(h, call).1, Answer::Local | Answer::Server)
    }

    /// The holder's answer to `call`.
    pub fn asked_of(&self, h: usize, call: Call) -> (Holder, Answer) {
        holder::call(self.holders[h].h.clone(), call, self.clock(h))
    }

    pub fn tell(&mut self, h: usize, event: holder::Event) -> Tell {
        let clock = self.clock(h);
        let was = self.holders[h].h.lost;
        let (next, tell) = holder::step(self.holders[h].h.clone(), event, clock);
        self.holders[h].broke |= !was && next.lost && self.holders[h].open;
        self.holders[h].h = next;
        if tell == Tell::NewOwner {
            self.new_owner(h);
        }
        tell
    }

    /// Run one server event and do what its answer says to the world.
    pub fn serve(&mut self, event: server::Event) -> Reply {
        let owners: BTreeSet<OwnerId> = self.server.grants.iter().map(|g| g.owner).collect();
        let released = matches!(event, server::Event::Release { .. });
        if let server::Event::Finished {
            owner,
            errno: Some(_),
            ..
        }
        | server::Event::SyncFailed { owner } = &event
        {
            self.failed.insert(id_of(*owner));
        }
        let (next, out) = server::step(self.server.clone(), event, Millis(self.now));
        self.server = next;
        if let Reply::Flush { owner, upto } = out.reply {
            self.flushes.insert((id_of(owner), upto.0, self.disk.len()));
        }
        if !released {
            for (h, side) in self.holders.iter().enumerate() {
                let owner = oid(self.owner(h));
                if owners.contains(&owner) && !self.server.grants.iter().any(|g| g.owner == owner) {
                    let unsent = side.history.iter().filter(|c| !self.disk.contains(c));
                    self.cut.extend(unsent.map(|c| c.id));
                    self.ended.insert(id_of(owner));
                    self.opened[h] = false;
                }
            }
        }
        out.reply
    }

    /// Whether the server has a grant of `owner`'s.
    pub fn owns(&self, owner: u64) -> bool {
        self.server.grants.iter().any(|g| g.owner == oid(owner))
    }

    /// The file `at` names: both names of a linked file are one.
    pub fn file(&self, at: At) -> At {
        if self.linked && at == At::Link {
            At::F
        } else {
            at
        }
    }

    /// The deleted files the server keeps a hidden name for, with their
    /// owners.
    pub fn hidden(&self) -> impl Iterator<Item = (u64, u8)> + '_ {
        let dropped = |id| self.disk.iter().any(|c| c.keep == Keep::Drop(id));
        self.disk
            .iter()
            .filter(move |c| {
                c.keep == Keep::One && !dropped(c.id) && !self.forgotten.contains(&c.id)
            })
            .map(|c| (c.by + IDS * u64::from(c.epoch), c.id))
    }

    /// How many deleted files the server keeps for `owner`: the hidden names
    /// on the volume, which a restart reads again.
    pub fn kept_by(&self, owner: u64) -> u64 {
        self.hidden().filter(|(o, _)| *o == owner).count() as u64
    }

    /// The files `h`'s programs deleted and have not closed, oldest first.
    pub fn deleted_open(&self, h: usize) -> impl Iterator<Item = Change> + '_ {
        let history = &self.holders[h].history;
        let closed = |id| history.iter().any(|c| c.keep == Keep::Drop(id));
        history
            .iter()
            .filter(move |c| c.keep == Keep::One && !closed(c.id) && !self.shut.contains(&c.id))
            .copied()
    }

    /// Someone other than the owner of each grant changed `at` and all below.
    pub fn changed(&mut self, by: u64, at: At) {
        let node = at.node();
        let below: Vec<At> = At::ALL
            .into_iter()
            .filter(|a| a.node().starts_with(&node))
            .map(|a| self.file(a))
            .collect();
        for (&number, &owner) in &self.issued {
            if owner != by {
                self.dirty.extend(below.iter().map(|&a| (number, a)));
            }
        }
        // H1: nobody may still be using a name it was lent once someone else
        // could change it, unless its owner was ended.
        for (h, side) in self.holders.iter().enumerate() {
            let now = self.clock(h).now.0;
            let stale = below
                .iter()
                .any(|a| side.lent.get(a).is_some_and(|&until| until > now));
            if h as u64 != by && stale && !side.dead && !self.ended.contains(&self.owner(h)) {
                self.broken = Some("a name lent outlived the take back");
            }
        }
    }

    pub fn append(&mut self, by: u64, at: At) {
        let id = self.next_id;
        self.next_id += 1;
        self.disk.push(Change {
            by,
            epoch: 0,
            id,
            at,
            keep: Keep::No,
        });
    }
}
