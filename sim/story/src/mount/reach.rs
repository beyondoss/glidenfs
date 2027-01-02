//! The situations a sweep should reach. One it never reaches is a hole in the stories, and a sweep of 200 or more fails on it.

use super::{LockBy, Event, MACHINES, Op, Outcome, Set, Stage, State, Trouble};
use crate::plan::LinkState;
use std::collections::{BTreeMap, BTreeSet};

macro_rules! known {
    ($($id:ident => $name:literal,)*) => {
        /// A situation that is not a pair of a state and a fault.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum Known {
            $($id,)*
        }

        impl Known {
            pub const ALL: &[Self] = &[$(Self::$id,)*];

            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$id => $name,)*
                }
            }
        }
    };
}

known! {
    AskedHolder => "who holds a lock was asked",
    NamedLock => "a lock in the way was named",
    Flocked => "a flock",
    OpenLocked => "a lock of an open file description",
    HeldAndWaited => "a program that holds a lock waited for another",
    CircleRefused => "a circle of waits refused",
    FolderSynced => "a folder synced",
    OwnerSet => "an owner or group set",
    ModeSet => "a mode or a time set",
    OutsiderRefused => "a caller with no id in the volume refused",
    NameRefused => "a name no folder holds refused",
    SymlinkMade => "a symlink made",
    SymlinkRead => "a symlink read",
    SpecialMade => "a special file made",
    DeviceRefused => "a device refused",
    AskedStatfs => "statfs asked",
    ByHandle => "opened by handle",
    HandleAfterMount => "a handle asked of a mount made again",
    WroteFar => "a write far past the end",
    WroteLong => "a write of several pages",
    Burst => "a burst of changes",
    Signalled => "a signal to a program with a call out",
    KilledWriting => "client killed with a write unanswered",
    KilledCreating => "client killed with a create unanswered",
    KilledRenaming => "client killed with a rename or link or unlink unanswered",
    KilledAppending => "client killed with an append unanswered",
    KilledLocking => "client killed with a lock unanswered",
    KilledHoldingLock => "client killed while a lock is held",
    KilledWaitingLock => "client killed while a program waits for a lock",
    KilledWithUnnamed => "client killed while a file without a name is open",
    ServerKilledCallOut => "server killed with a call unanswered",
    LinkBrokenCallOut => "link broken with a call unanswered",
    LockRefused => "a lock refused",
    LockWaitedAcross => "a lock waited for, held on the other machine",
    ReadAcross => "a file read on a machine that did not write it",
    RemovedWhileOpenAcross => "a file removed on one machine and open on the other",
    Renamed => "a file renamed",
    TwoNames => "a file with two names",
    BothAtOnce => "calls of both machines at once",
    CreatesAtOnce => "two creates of one name at once",
    AppendsAtOnce => "two appends at once",
    ExclusiveRefused => "an exclusive create refused",
    DownChanging => "machine went down with a change unanswered",
    DownHoldingLock => "machine went down holding a lock",
    DownLockWaited => "machine went down as the other waits for its lock",
    Lent => "a folder was lent",
    AskedBack => "a lent folder was asked back",
    WentBackForOwnCall => "a lent folder went back for the machine's own call",
    MovedWhileGranting => "a folder moved while a grant was decided",
    IndexedInSteps => "a lent folder indexed in more than one step",
    SentAgain => "a change sent again to a server that had run it",
    RanAgain => "a change run again by a restarted server",
    RestartedAfterReturn => "a server restarted with a return the last thing it saved",
    FoundMoved => "a file open here was moved or removed by others, and found so when its folder was lent again",
    ServerStopped => "the server stopped as planned",
    Slept => "a machine slept",
    WentOnAsCopy => "a machine went on as a copy",
    CopiedRunning => "a machine was copied as it ran",
    KilledUnsent => "client killed with entries unsent",
    DownUnsent => "machine went down with entries unsent",
    KilledUnsaved => "client killed with entries not yet durable",
    AimedInBreak => "an aimed fault while the machine's link was broken",
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Situation {
    Known(Known),
    /// A fault of that kind began on a machine in that state.
    Aimed(State, Trouble),
}

impl std::fmt::Display for Situation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Known(known) => f.write_str(known.name()),
            Self::Aimed(state, trouble) => write!(f, "aimed: {trouble:?} at {state:?}"),
        }
    }
}

const STATES: [State; 11] = [
    State::Asked(Stage::Logged),
    State::Asked(Stage::Shown),
    State::Asked(Stage::Replying),
    State::Unsent,
    State::Unsaved,
    State::Unnamed,
    State::OwnLock,
    State::Lent,
    State::Recalled,
    State::Ran,
    State::Releasing,
];

/// The faults each state is to meet. Said here apart from what the generator draws (`generate::PAIRS`), so that a pair it no longer draws is
/// missed.
fn met(state: State) -> &'static [Trouble] {
    use Trouble::{Client, Copy, Cut, LoseReplies, Planned, Reboot, Server, Silent, Sleep};
    match state {
        State::Asked(Stage::Logged) => &[Client, Reboot],
        State::Asked(Stage::Shown | Stage::Replying) => &[Client],
        State::Unsent => &[Client, Reboot, Server, Cut, Sleep],
        State::Unsaved => &[Server, Planned, Reboot],
        State::Unnamed => &[Client, Server],
        State::OwnLock => &[Client, Reboot, Cut, Copy],
        State::Lent => &[Client, Sleep],
        State::Recalled => &[Client, Server, Silent],
        State::Ran => &[Server, LoseReplies, Client],
        State::Releasing => &[Server],
    }
}

pub fn situations() -> Vec<Situation> {
    let aimed = STATES.into_iter().flat_map(|state| met(state).iter().map(move |&trouble| Situation::Aimed(state, trouble)));
    Known::ALL.iter().map(|&known| Situation::Known(known)).chain(aimed).collect()
}

/// Why one may stay unreached, and which test has it then.
pub fn excused(situation: Situation) -> Option<&'static str> {
    match situation {
        // It takes a program that waits on the other machine for the very bytes locked, as this one goes down: one story in 2,000.
        Situation::Known(Known::DownLockWaited) => Some("glidenfs nfs::tests::owners::adopt::a_lapsed_owner_does_not_make_a_rival_wait"),
        Situation::Known(_) | Situation::Aimed(..) => None,
    }
}

/// What the client says of lent folders. No program can tell: a folder answers the same lent or not.
pub fn heard(line: &str) -> Option<Situation> {
    // What only the run of both ends can tell (`world/src/replay.rs`).
    if let Some(reached) = line.strip_prefix("replay-reach ") {
        return Known::ALL.iter().find(|k| k.name() == reached).map(|&k| Situation::Known(k));
    }
    let said = line.strip_prefix("glidenfs-client: lent: ")?;
    if said == "a file open here was moved or removed while its folder was not" {
        return Some(Situation::Known(Known::FoundMoved));
    }
    if said.contains("cause=own_outside_call") {
        return Some(Situation::Known(Known::WentBackForOwnCall));
    }
    let rest = said.strip_prefix("grant ")?.trim_start_matches(|c: char| c.is_ascii_digit());
    match rest {
        "" => Some(Situation::Known(Known::Lent)),
        " is asked back" => Some(Situation::Known(Known::AskedBack)),
        _ => None,
    }
}

/// The act of programs that a call answered so shows.
fn acted(op: Op, outcome: Outcome) -> Option<Known> {
    let ok = outcome == Outcome::Ok;
    let refused = matches!(outcome, Outcome::Errno(_));
    Some(match op {
        Op::TestLock { .. } if matches!(outcome, Outcome::Held { .. }) => Known::NamedLock,
        Op::TestLock { .. } if ok => Known::AskedHolder,
        Op::Lock { by: LockBy::Flock, .. } if ok => Known::Flocked,
        Op::Lock { by: LockBy::Open, .. } if ok => Known::OpenLocked,
        Op::Lock { .. } if outcome == Outcome::Errno(super::disk::libc_errno::EDEADLK) => Known::CircleRefused,
        Op::FsyncFolder { .. } if ok => Known::FolderSynced,
        Op::SetAttr { set: Set::Owner(_) | Set::Group(_), .. } if ok => Known::OwnerSet,
        Op::SetAttr { set: Set::Mode(_) | Set::Times(_), .. } if ok => Known::ModeSet,
        Op::Outsider { .. } if refused => Known::OutsiderRefused,
        Op::Refused { .. } if refused => Known::NameRefused,
        Op::Symlink { .. } if ok => Known::SymlinkMade,
        Op::Readlink { .. } if !refused => Known::SymlinkRead,
        Op::Mknod { .. } if ok => Known::SpecialMade,
        Op::Mknod { .. } if outcome == Outcome::Errno(super::disk::libc_errno::EPERM) => Known::DeviceRefused,
        Op::Statfs if ok => Known::AskedStatfs,
        Op::ByHandle { .. } if ok => Known::ByHandle,
        Op::Write { block, .. } if ok && block >= super::FAR => Known::WroteFar,
        Op::Write { blocks, .. } if ok && blocks > 1 => Known::WroteLong,
        Op::Burst { .. } if ok => Known::Burst,
        _ => return None,
    })
}

pub fn reach(history: &[Event]) -> BTreeSet<Situation> {
    let mut found = BTreeSet::new();
    let mut aimed = BTreeSet::new();
    let mut out: BTreeMap<u8, (Op, u64)> = BTreeMap::new();
    let mut opens: BTreeMap<u64, u8> = BTreeMap::new();
    let mut appends: BTreeSet<u64> = BTreeSet::new();
    let mut locks: BTreeSet<u64> = BTreeSet::new();
    let mut wrote: BTreeMap<u64, u8> = BTreeMap::new();
    let mut unnamed = false;
    let mut broken = [false; MACHINES as usize];
    let mut holders: BTreeSet<u8> = BTreeSet::new();
    let mut booted: BTreeSet<u8> = BTreeSet::new();
    let append = |appends: &BTreeSet<u64>, op: &Op| matches!(op, Op::Write { open, .. } if appends.contains(open));
    for event in history {
        match event {
            Event::Looking { .. } => break,
            Event::Booted { machine, .. } => {
                booted.insert(*machine);
            }
            Event::Signalled { program, .. } if out.contains_key(program) => {
                found.insert(Known::Signalled);
            }
            Event::Fault { machine, fault, state, facts, .. } => {
                let of = facts[usize::from(*machine)];
                if let Some(state) = *state {
                    aimed.insert(Situation::Aimed(state, fault.trouble()));
                    if broken[usize::from(*machine)] {
                        found.insert(Known::AimedInBreak);
                    }
                }
                match fault.trouble() {
                    Trouble::Client => {
                        if of.unsent > 0 {
                            found.insert(Known::KilledUnsent);
                        }
                        if of.unsaved > 0 {
                            found.insert(Known::KilledUnsaved);
                        }
                    }
                    Trouble::Reboot if of.unsent > 0 => {
                            found.insert(Known::DownUnsent);
                        },
                    _ => {}
                }
            }
            Event::ServerStopped { .. } => {
                            found.insert(Known::ServerStopped);
                        },
            Event::Slept { .. } => {
                            found.insert(Known::Slept);
                        },
            Event::Copied { slept: true, .. } => {
                            found.insert(Known::WentOnAsCopy);
                        },
            Event::Copied { slept: false, .. } => {
                            found.insert(Known::CopiedRunning);
                        },
            Event::Asked { program, op, id, .. } => {
                for (other, (theirs, _)) in &out {
                    if other % MACHINES != program % MACHINES {
                        found.insert(Known::BothAtOnce);
                    }
                    match (op, theirs) {
                        (Op::Create { name: a, .. }, Op::Create { name: b, .. }) if a == b => {
                            found.insert(Known::CreatesAtOnce);
                        },
                        _ if append(&appends, op) && append(&appends, theirs) => {
                            found.insert(Known::AppendsAtOnce);
                        },
                        _ => {}
                    }
                }
                if matches!(op, Op::Lock { wait: true, .. }) && holders.contains(program) {
                    found.insert(Known::HeldAndWaited);
                }
                match op {
                    Op::Open { append: true, .. } | Op::Create { append: true, .. } => drop(appends.insert(*id)),
                    Op::Write { tag, .. } => drop(wrote.insert(*tag, program % MACHINES)),
                    _ => {}
                }
                out.insert(*program, (*op, *id));
            }
            Event::Answered { program, id, outcome, .. } => {
                let Some((op, _)) = out.remove(program) else { continue };
                if let Some(acted) = acted(op, *outcome) {
                    found.insert(acted);
                }
                if matches!(op, Op::ByHandle { .. }) && booted.contains(&(program % MACHINES)) {
                    found.insert(Known::HandleAfterMount);
                }
                if matches!((op, outcome), (Op::Lock { .. }, Outcome::Ok)) {
                    holders.insert(*program);
                }
                match (op, outcome) {
                    (Op::Open { .. }, Outcome::Ok) | (Op::Create { .. }, Outcome::Node(_)) => drop(opens.insert(*id, *program)),
                    (Op::Create { exclusive: true, .. }, Outcome::Errno(_)) => {
                            found.insert(Known::ExclusiveRefused);
                        },
                    (Op::Close { open }, _) => drop(opens.remove(&open)),
                    (Op::Flush { open } | Op::Unlock { open, .. }, _) => drop(locks.remove(&open)),
                    (Op::Lock { open, .. }, Outcome::Ok) => drop(locks.insert(open)),
                    (Op::Lock { .. }, _) => {
                            found.insert(Known::LockRefused);
                        },
                    (Op::Read { .. }, Outcome::Value(tag)) if wrote.get(tag).is_some_and(|m| *m != program % MACHINES) => {
                        found.insert(Known::ReadAcross);
                    }
                    (Op::Size { open, .. }, Outcome::Attr { links, .. }) => {
                        if *links == 0 && open.is_some() {
                            unnamed = true;
                        }
                        if *links > 1 {
                            found.insert(Known::TwoNames);
                        }
                    }
                    (Op::Unlink { .. }, Outcome::Ok) => {
                        unnamed = !opens.is_empty();
                        if opens.values().any(|p| p % MACHINES != program % MACHINES) {
                            found.insert(Known::RemovedWhileOpenAcross);
                        }
                    }
                    (Op::Rename { .. }, Outcome::Ok) => {
                            found.insert(Known::Renamed);
                        },
                    _ => {}
                }
            }
            Event::ClientKilled { machine, .. } => {
                for (op, _) in out.iter().filter(|(p, _)| *p % MACHINES == *machine).map(|o| o.1) {
                    match op {
                        op if append(&appends, op) => {
                            found.insert(Known::KilledAppending);
                        },
                        Op::Write { .. } => {
                            found.insert(Known::KilledWriting);
                        },
                        Op::Create { .. } => {
                            found.insert(Known::KilledCreating);
                        },
                        Op::Rename { .. } | Op::Link { .. } | Op::Unlink { .. } => {
                            found.insert(Known::KilledRenaming);
                        }
                        Op::Lock { wait, .. } => {
                            found.insert(if *wait {
                                Known::KilledWaitingLock
                            } else {
                                Known::KilledLocking
                            });
                        }
                        _ => {}
                    }
                }
                if locks.iter().any(|o| opens.get(o).is_some_and(|p| p % MACHINES == *machine)) {
                    found.insert(Known::KilledHoldingLock);
                }
                if unnamed && opens.values().any(|p| p % MACHINES == *machine) {
                    found.insert(Known::KilledWithUnnamed);
                }
            }
            Event::WentDown { machine, .. } => {
                let theirs = |p: &u8| p % MACHINES == *machine;
                let change = |op: &Op| {
                    matches!(op, Op::Write { .. } | Op::Create { .. } | Op::Rename { .. } | Op::Link { .. } | Op::Unlink { .. } | Op::Resize { .. })
                };
                if out.iter().any(|(p, (op, _))| theirs(p) && change(op)) {
                    found.insert(Known::DownChanging);
                }
                if locks.iter().any(|o| opens.get(o).is_some_and(theirs)) {
                    found.insert(Known::DownHoldingLock);
                    if out.iter().any(|(p, (op, _))| !theirs(p) && matches!(op, Op::Lock { wait: true, .. })) {
                        found.insert(Known::DownLockWaited);
                    }
                }
                out.retain(|p, _| !theirs(p));
                opens.retain(|open, p| {
                    let gone = theirs(p);
                    if gone {
                        locks.remove(open);
                    }
                    !gone
                });
            }
            Event::ServerKilled { .. } if !out.is_empty() => {
                            found.insert(Known::ServerKilledCallOut);
                        },
            Event::Link { machine, state, .. } => {
                broken[usize::from(*machine)] = *state != LinkState::Healthy;
                if out.keys().any(|p| p % MACHINES == *machine) {
                    found.insert(Known::LinkBrokenCallOut);
                }
            }
            _ => {}
        }
        let held = |p: u8| locks.iter().any(|o| opens.get(o).is_some_and(|q| q % MACHINES != p % MACHINES));
        if out.iter().any(|(p, (op, _))| matches!(op, Op::Lock { wait: true, .. }) && held(*p)) {
            found.insert(Known::LockWaitedAcross);
        }
    }
    found.into_iter().map(Situation::Known).chain(aimed).collect()
}
