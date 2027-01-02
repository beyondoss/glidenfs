//! The situations a sweep should reach. One it never reaches is a hole in the stories.

use super::{By, Event, MACHINES, Op, Outcome, Set};
use std::collections::{BTreeMap, BTreeSet};

pub const SITUATIONS: [&str; 58] = [
    "who holds a lock was asked",
    "a lock in the way was named",
    "a flock",
    "a lock of an open file description",
    "a program that holds a lock waited for another",
    "a circle of waits refused",
    "a folder synced",
    "an owner or group set",
    "a mode or a time set",
    "a caller with no id in the volume refused",
    "a name no folder holds refused",
    "a symlink made",
    "a symlink read",
    "a special file made",
    "a device refused",
    "statfs asked",
    "opened by handle",
    "a handle asked of a mount made again",
    "a write far past the end",
    "a write of several pages",
    "a burst of changes",
    "a signal to a program with a call out",
    "client killed with a write unanswered",
    "client killed with a create unanswered",
    "client killed with a rename or link or unlink unanswered",
    "client killed with an append unanswered",
    "client killed with a lock unanswered",
    "client killed while a lock is held",
    "client killed while a program waits for a lock",
    "client killed while a file without a name is open",
    "server killed with a call unanswered",
    "link broken with a call unanswered",
    "a lock refused",
    "a lock waited for, held on the other machine",
    "a file read on a machine that did not write it",
    "a file removed on one machine and open on the other",
    "a file renamed",
    "a file with two names",
    "calls of both machines at once",
    "two creates of one name at once",
    "two appends at once",
    "an exclusive create refused",
    "machine went down with a change unanswered",
    "machine went down holding a lock",
    "machine went down as the other waits for its lock",
    "a folder was lent",
    "a lent folder was asked back",
    "a lent folder went back for the machine's own call",
    "a folder moved while a grant was decided",
    "a lent folder indexed in more than one step",
    "a change sent again to a server that had run it",
    "a change run again by a restarted server",
    "a server restarted with a return the last thing it saved",
    "a file open here was moved or removed by others, and found so when its folder was lent again",
    "the server stopped as planned",
    "a machine slept",
    "a machine went on as a copy",
    "a machine was copied as it ran",
];

/// What the client says of lent folders. No program can tell: a folder answers the same lent or not.
pub fn heard(line: &str) -> Option<&'static str> {
    // What only the run of both ends can tell (`world/src/replay.rs`).
    if let Some(reached) = line.strip_prefix("replay-reach ") {
        return SITUATIONS.iter().copied().find(|s| *s == reached);
    }
    let said = line.strip_prefix("glidenfs-client: lent: ")?;
    if said == "a file open here was moved or removed while its folder was not" {
        return Some("a file open here was moved or removed by others, and found so when its folder was lent again");
    }
    if said.contains("cause=own_outside_call") {
        return Some("a lent folder went back for the machine's own call");
    }
    let rest = said.strip_prefix("grant ")?.trim_start_matches(|c: char| c.is_ascii_digit());
    match rest {
        "" => Some("a folder was lent"),
        " is asked back" => Some("a lent folder was asked back"),
        _ => None,
    }
}

/// The act of programs that a call answered so shows.
fn acted(op: Op, outcome: Outcome) -> Option<&'static str> {
    let ok = outcome == Outcome::Ok;
    let refused = matches!(outcome, Outcome::Errno(_));
    Some(match op {
        Op::TestLock { .. } if matches!(outcome, Outcome::Held { .. }) => "a lock in the way was named",
        Op::TestLock { .. } if ok => "who holds a lock was asked",
        Op::Lock { by: By::Flock, .. } if ok => "a flock",
        Op::Lock { by: By::Open, .. } if ok => "a lock of an open file description",
        Op::Lock { .. } if outcome == Outcome::Errno(super::disk::libc_errno::EDEADLK) => "a circle of waits refused",
        Op::FsyncFolder { .. } if ok => "a folder synced",
        Op::SetAttr { set: Set::Owner(_) | Set::Group(_), .. } if ok => "an owner or group set",
        Op::SetAttr { set: Set::Mode(_) | Set::Times(_), .. } if ok => "a mode or a time set",
        Op::Outsider { .. } if refused => "a caller with no id in the volume refused",
        Op::Refused { .. } if refused => "a name no folder holds refused",
        Op::Symlink { .. } if ok => "a symlink made",
        Op::Readlink { .. } if !refused => "a symlink read",
        Op::Mknod { .. } if ok => "a special file made",
        Op::Mknod { .. } if outcome == Outcome::Errno(super::disk::libc_errno::EPERM) => "a device refused",
        Op::Statfs if ok => "statfs asked",
        Op::ByHandle { .. } if ok => "opened by handle",
        Op::Write { block, .. } if ok && block >= super::FAR => "a write far past the end",
        Op::Write { blocks, .. } if ok && blocks > 1 => "a write of several pages",
        Op::Burst { .. } if ok => "a burst of changes",
        _ => return None,
    })
}

pub fn reach(history: &[Event]) -> BTreeSet<&'static str> {
    let mut found = BTreeSet::new();
    let mut out: BTreeMap<u8, (Op, u64)> = BTreeMap::new();
    let mut opens: BTreeMap<u64, u8> = BTreeMap::new();
    let mut appends: BTreeSet<u64> = BTreeSet::new();
    let mut locks: BTreeSet<u64> = BTreeSet::new();
    let mut wrote: BTreeMap<u64, u8> = BTreeMap::new();
    let mut unnamed = false;
    let mut holders: BTreeSet<u8> = BTreeSet::new();
    let mut booted: BTreeSet<u8> = BTreeSet::new();
    let append = |appends: &BTreeSet<u64>, op: &Op| matches!(op, Op::Write { open, .. } if appends.contains(open));
    for event in history {
        match event {
            Event::Looking { .. } => break,
            Event::Booted { machine, .. } => drop(booted.insert(*machine)),
            Event::Signalled { program, .. } if out.contains_key(program) => drop(found.insert("a signal to a program with a call out")),
            Event::ServerStopped { .. } => drop(found.insert("the server stopped as planned")),
            Event::Slept { .. } => drop(found.insert("a machine slept")),
            Event::Copied { slept: true, .. } => drop(found.insert("a machine went on as a copy")),
            Event::Copied { slept: false, .. } => drop(found.insert("a machine was copied as it ran")),
            Event::Asked { program, op, id, .. } => {
                for (other, (theirs, _)) in &out {
                    if other % MACHINES != program % MACHINES {
                        found.insert("calls of both machines at once");
                    }
                    match (op, theirs) {
                        (Op::Create { name: a, .. }, Op::Create { name: b, .. }) if a == b => drop(found.insert("two creates of one name at once")),
                        _ if append(&appends, op) && append(&appends, theirs) => drop(found.insert("two appends at once")),
                        _ => {}
                    }
                }
                if matches!(op, Op::Lock { wait: true, .. }) && holders.contains(program) {
                    found.insert("a program that holds a lock waited for another");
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
                    found.insert("a handle asked of a mount made again");
                }
                if matches!((op, outcome), (Op::Lock { .. }, Outcome::Ok)) {
                    holders.insert(*program);
                }
                match (op, outcome) {
                    (Op::Open { .. }, Outcome::Ok) | (Op::Create { .. }, Outcome::Node(_)) => drop(opens.insert(*id, *program)),
                    (Op::Create { exclusive: true, .. }, Outcome::Errno(_)) => drop(found.insert("an exclusive create refused")),
                    (Op::Close { open }, _) => drop(opens.remove(&open)),
                    (Op::Flush { open } | Op::Unlock { open, .. }, _) => drop(locks.remove(&open)),
                    (Op::Lock { open, .. }, Outcome::Ok) => drop(locks.insert(open)),
                    (Op::Lock { .. }, _) => drop(found.insert("a lock refused")),
                    (Op::Read { .. }, Outcome::Value(tag)) if wrote.get(tag).is_some_and(|m| *m != program % MACHINES) => {
                        found.insert("a file read on a machine that did not write it");
                    }
                    (Op::Size { open, .. }, Outcome::Attr { links, .. }) => {
                        if *links == 0 && open.is_some() {
                            unnamed = true;
                        }
                        if *links > 1 {
                            found.insert("a file with two names");
                        }
                    }
                    (Op::Unlink { .. }, Outcome::Ok) => {
                        unnamed = !opens.is_empty();
                        if opens.values().any(|p| p % MACHINES != program % MACHINES) {
                            found.insert("a file removed on one machine and open on the other");
                        }
                    }
                    (Op::Rename { .. }, Outcome::Ok) => drop(found.insert("a file renamed")),
                    _ => {}
                }
            }
            Event::ClientKilled { machine, .. } => {
                for (op, _) in out.iter().filter(|(p, _)| *p % MACHINES == *machine).map(|o| o.1) {
                    match op {
                        op if append(&appends, op) => drop(found.insert("client killed with an append unanswered")),
                        Op::Write { .. } => drop(found.insert("client killed with a write unanswered")),
                        Op::Create { .. } => drop(found.insert("client killed with a create unanswered")),
                        Op::Rename { .. } | Op::Link { .. } | Op::Unlink { .. } => {
                            found.insert("client killed with a rename or link or unlink unanswered");
                        }
                        Op::Lock { wait, .. } => {
                            found.insert(if *wait {
                                "client killed while a program waits for a lock"
                            } else {
                                "client killed with a lock unanswered"
                            });
                        }
                        _ => {}
                    }
                }
                if locks.iter().any(|o| opens.get(o).is_some_and(|p| p % MACHINES == *machine)) {
                    found.insert("client killed while a lock is held");
                }
                if unnamed && opens.values().any(|p| p % MACHINES == *machine) {
                    found.insert("client killed while a file without a name is open");
                }
            }
            Event::WentDown { machine, .. } => {
                let theirs = |p: &u8| p % MACHINES == *machine;
                let change = |op: &Op| {
                    matches!(op, Op::Write { .. } | Op::Create { .. } | Op::Rename { .. } | Op::Link { .. } | Op::Unlink { .. } | Op::Resize { .. })
                };
                if out.iter().any(|(p, (op, _))| theirs(p) && change(op)) {
                    found.insert("machine went down with a change unanswered");
                }
                if locks.iter().any(|o| opens.get(o).is_some_and(theirs)) {
                    found.insert("machine went down holding a lock");
                    if out.iter().any(|(p, (op, _))| !theirs(p) && matches!(op, Op::Lock { wait: true, .. })) {
                        found.insert("machine went down as the other waits for its lock");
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
            Event::ServerKilled { .. } if !out.is_empty() => drop(found.insert("server killed with a call unanswered")),
            Event::Link { machine, .. } if out.keys().any(|p| p % MACHINES == *machine) => {
                found.insert("link broken with a call unanswered");
            }
            _ => {}
        }
        let held = |p: u8| locks.iter().any(|o| opens.get(o).is_some_and(|q| q % MACHINES != p % MACHINES));
        if out.iter().any(|(p, (op, _))| matches!(op, Op::Lock { wait: true, .. }) && held(*p)) {
            found.insert("a lock waited for, held on the other machine");
        }
    }
    found
}
