//! The world around the two kernels: the server's disk, the network, two
//! holders, one plain NFS client and the platform. Only the kernels decide;
//! this file does to the world what their answers say.
use std::collections::{BTreeMap, BTreeSet};

use glidenfs_kernels::ownership::{
    LEASE_MS, Node,
    holder::{self, Answer, Clock, Due, Holder, Kind},
    server::{self, Reply, Server},
};

/// One step of the model's clock: two make a lease.
pub const TICK: u64 = LEASE_MS / 2;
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
}

impl At {
    pub const ALL: [At; 6] = [At::D, At::F, At::E, At::G, At::X, At::Link];

    pub fn node(self) -> Node {
        match self {
            At::D => vec![0, 1],
            At::F => vec![0, 1, 2],
            At::E => vec![0, 1, 3],
            At::G => vec![0, 1, 3, 4],
            At::X => vec![0, 5],
            At::Link => vec![0, 5, 2],
        }
    }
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
    pub cap: u64,
    pub asked: u8,
    pub writes: u8,
    pub fsyncs: u8,
    pub ticks: u8,
    pub drops: u8,
    pub dups: u8,
    /// The holder process alone restarts from its journal.
    pub crashes: u8,
    /// The sandbox dies, holder and log with it.
    pub deaths: u8,
    pub restarts: u8,
    pub pauses: u8,
    pub copies: u8,
    /// Replies to a holder arrive at once; elsewhere they are messages that
    /// may be late, lost or repeated.
    pub eager: bool,
    /// How often each holder's program may lock `f`.
    pub locks: [u8; 2],
    /// Holders also rename or link across their edge.
    pub borders: bool,
}

pub const NOTHING: Scenario = Scenario {
    asks: [&[], &[]],
    files: [&[], &[]],
    plain: &[],
    linked: false,
    unseen: false,
    room: 2,
    cap: 3,
    asked: 0,
    writes: 0,
    fsyncs: 0,
    ticks: 0,
    drops: 0,
    dups: 0,
    crashes: 0,
    deaths: 0,
    restarts: 0,
    pauses: 0,
    copies: 0,
    locks: [0, 0],
    borders: false,
    eager: false,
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
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Msg {
    Ask {
        h: usize,
        at: At,
        sent: u64,
        generation: u64,
    },
    Change {
        h: usize,
        number: u64,
        seq: u64,
        id: u8,
        at: At,
    },
    Sync {
        h: usize,
        number: u64,
    },
    Release {
        h: usize,
        number: u64,
    },
    Renew {
        h: usize,
        number: u64,
        sent: u64,
        generation: u64,
    },
    /// A renewal asked for after a lock was taken.
    Confirm {
        h: usize,
        number: u64,
        id: u64,
    },
    Confirmed {
        h: usize,
        id: u64,
    },
    Granted {
        h: usize,
        number: u64,
        upto: u64,
        at: At,
        sent: u64,
        generation: u64,
    },
    Position {
        h: usize,
        upto: u64,
    },
    Synced {
        h: usize,
        upto: u64,
    },
    Renewed {
        h: usize,
        number: u64,
        sent: u64,
        generation: u64,
    },
    Stale {
        h: usize,
        number: u64,
    },
    Recall {
        h: usize,
        number: u64,
    },
}

/// One change to the file system.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Change {
    pub by: u64,
    pub id: u8,
    pub at: At,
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

/// One holder, and what its programs have seen.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Side {
    pub h: Holder,
    /// The changes its programs made, in order: change `i` has position
    /// `skipped + i + 1` in the log.
    pub history: Vec<Change>,
    /// Positions a new log at the server started past, none of them ours.
    pub skipped: u64,
    /// The largest position an fsync asked for.
    pub want: u64,
    pub paused: Paused,
    pub announced: bool,
    pub generation: u64,
    /// Time its clock missed while stopped.
    pub lag: u64,
    pub asked: u8,
    /// Its program believes it holds the lock on `f`.
    pub locked: bool,
    /// Locks taken so far; the last one's number is its id.
    pub taken: u8,
    /// That lock was revoked and the program has not heard.
    pub revoked: bool,
    /// Someone else held the lock while this program believed it did.
    pub stolen: bool,
    /// The sandbox is gone.
    pub dead: bool,
}

/// What is left of the scenario's budgets.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Left {
    pub writes: u8,
    pub fsyncs: u8,
    pub ticks: u8,
    pub drops: u8,
    pub dups: u8,
    pub crashes: u8,
    pub deaths: u8,
    pub restarts: u8,
    pub pauses: u8,
    pub copies: u8,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct World {
    pub server: Server,
    pub disk: Vec<Change>,
    /// How much of `disk` survives a crash of the server.
    pub synced: usize,
    pub holders: [Side; 2],
    /// The plain client's request still waiting.
    pub waiting: Option<Use>,
    /// Requests of the plain client not yet made, as a bit set.
    pub todo: u8,
    pub delegated: Option<At>,
    /// The server knows of the delegation (false after a restart until
    /// reclaimed).
    pub known: bool,
    pub plain_locked: bool,
    pub net: BTreeSet<Msg>,
    pub now: u64,
    /// (grant number, node): changed by someone else since that grant.
    pub dirty: BTreeSet<(u64, At)>,
    /// Who each number was given to.
    pub issued: BTreeMap<u64, u64>,
    /// Changes unsent when the server cut their holder off: the holder will
    /// be told, so others need not see them.
    pub cut: BTreeSet<u8>,
    /// The server's lock table: the holder that has `f`.
    pub lock: Option<usize>,
    pub linked: bool,
    pub next_id: u8,
    pub left: Left,
    /// Set when something happened that nothing should allow.
    pub broken: Option<&'static str>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Action {
    Ask(usize, At),
    Write(usize, At),
    Border(usize, At),
    Lock(usize),
    Unlock(usize),
    Heard(usize),
    Fsync(usize),
    Pump(usize, Due),
    Deliver(Msg),
    Dup(Msg),
    Drop(Msg),
    Recall(usize, u64),
    Want(Use),
    Try,
    Done,
    Tick,
    Crash(usize),
    Die(usize),
    /// The platform says a dead sandbox's holder is stopped.
    Report(usize),
    Restart,
    Reclaim,
    Announce(usize),
    Slept(usize),
    Bound(usize),
    Pause(usize),
    Resume(usize),
    Copy,
}

impl World {
    pub fn new(s: &Scenario) -> World {
        let side = |_| Side {
            h: Holder::new(s.cap, u64::MAX),
            history: Vec::new(),
            skipped: 0,
            want: 0,
            paused: Paused::No,
            announced: false,
            generation: 0,
            lag: 0,
            asked: s.asked,
            locked: false,
            taken: 0,
            revoked: false,
            stolen: false,
            dead: false,
        };
        World {
            server: Server::new(),
            disk: Vec::new(),
            synced: 0,
            holders: [0, 1].map(side),
            waiting: None,
            todo: (1u8 << s.plain.len()) - 1,
            delegated: None,
            known: true,
            plain_locked: false,
            net: BTreeSet::new(),
            now: 0,
            dirty: BTreeSet::new(),
            issued: BTreeMap::new(),
            cut: BTreeSet::new(),
            lock: None,
            linked: s.linked,
            next_id: 0,
            left: Left {
                writes: s.writes,
                fsyncs: s.fsyncs,
                ticks: s.ticks,
                drops: s.drops,
                dups: s.dups,
                crashes: s.crashes,
                deaths: s.deaths,
                restarts: s.restarts,
                pauses: s.pauses,
                copies: s.copies,
            },
            broken: None,
        }
    }

    pub fn clock(&self, h: usize) -> Clock {
        let side = &self.holders[h];
        Clock {
            now: self.now - side.lag,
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

    /// What holder `h` answers to a call, without doing it.
    pub fn answer(&self, s: &Scenario, h: usize, at: At, kind: Kind) -> (Holder, Answer) {
        let (names, links) = World::told(s, at);
        let event = holder::Event::Call { names, links, kind };
        holder::step(self.holders[h].h.clone(), event, self.clock(h))
    }

    pub fn tell(&mut self, h: usize, event: holder::Event) -> Answer {
        let clock = self.clock(h);
        let (next, answer) = holder::step(std::mem::take(&mut self.holders[h].h), event, clock);
        self.holders[h].h = next;
        answer
    }

    /// Run one server event and do what its answer says to the disk.
    pub fn serve(&mut self, event: server::Event) -> Reply {
        let owners: BTreeSet<u64> = self.server.grants.iter().map(|g| g.owner).collect();
        let released = matches!(event, server::Event::Release { .. });
        let (next, out) = server::step(std::mem::take(&mut self.server), event, self.now);
        self.server = next;
        if out.sync {
            self.synced = self.disk.len();
        }
        if !released {
            for (h, side) in self.holders.iter().enumerate() {
                let owner = h as u64;
                if owners.contains(&owner) && !self.server.grants.iter().any(|g| g.owner == owner) {
                    let unsent = side.history.iter().filter(|c| !self.disk.contains(c));
                    self.cut.extend(unsent.map(|c| c.id));
                }
            }
        }
        out.reply
    }

    /// The file `at` names: both names of a linked file are one.
    pub fn file(&self, at: At) -> At {
        if self.linked && at == At::Link {
            At::F
        } else {
            at
        }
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
    }

    pub fn append(&mut self, by: u64, at: At) {
        let id = self.next_id;
        self.next_id += 1;
        self.disk.push(Change { by, id, at });
    }

    /// Every change `h`'s programs made is on the server's disk.
    pub fn arrived(&self, h: usize) -> bool {
        self.holders[h]
            .history
            .iter()
            .all(|c| self.disk.contains(c))
    }
}
