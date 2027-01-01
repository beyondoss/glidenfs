//! Holders against the server's own decisions, in memory: every message a
//! holder owes is given to `server::step` and the answer given back.
use super::*;
use crate::{
    kept::Geometry,
    owner::Owner,
    ring::{Mount, Stamp},
    tree::Tree,
};
use glidenfs_kernels::ownership::room::{Disk as Free, Takes};
use glidenfs_kernels::ownership::{
    Boot, CrossId, GrantId, Millis, Node, NodeId, OwnerId, Principal,
    holder::Room,
    server::{self, Reply, Server},
};
use glidenfs_wire::{
    codec::Bytes,
    owner::{Made, Object},
};
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::Arc,
};

const ROOT: NodeId = NodeId(1);
const LEASE: Millis = Millis(90_000);
const BOOT: Boot = Boot(1);
const GEOMETRY: Geometry = Geometry {
    slots: 1,
    opens: 1,
    locks: 1,
    nodes: 1,
};

/// One holder's memory file and ring, which outlive its workers.
struct Sandbox {
    owner: OwnerId,
    memory: File,
    folder: PathBuf,
    owned: Owned,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // A test's scratch: nothing depends on it going.
        drop(std::fs::remove_dir_all(&self.folder));
    }
}

fn clock(now: u64) -> Clock {
    Clock {
        now: Millis(now),
        generation: 0,
    }
}

fn worker(memory: &File, folder: &Path, owner: OwnerId, now: u64) -> io::Result<Owned> {
    let kept = Kept::open(Arc::new(memory.try_clone()?), GEOMETRY)?;
    let ring = Ring::open(folder, owner)?;
    let fresh = Holder::new(LEASE, Millis(500), 20_000, 200 << 20, BOOT);
    Owned::open(&kept, ring, fresh, clock(now))
}

impl Sandbox {
    fn new(name: &str, owner: u128) -> io::Result<Self> {
        let owner = OwnerId(owner);
        let folder = std::env::temp_dir().join(format!(
            "gnfs-holder-{name}-{}-{}",
            owner.0,
            std::process::id()
        ));
        std::fs::create_dir_all(&folder)?;
        let fd = rustix::fs::memfd_create("holder", rustix::fs::MemfdFlags::CLOEXEC)?;
        rustix::fs::ftruncate(&fd, Kept::length(GEOMETRY))?;
        let memory = File::from(fd);
        Kept::create(Arc::new(memory.try_clone()?), GEOMETRY)?;
        let owned = worker(&memory, &folder, owner, 0)?;
        Ok(Self {
            owner,
            memory,
            folder,
            owned,
        })
    }

    /// The worker dies and another takes over.
    fn restart(&mut self, now: u64) -> io::Result<()> {
        self.owned = worker(&self.memory, &self.folder, self.owner, now)?;
        Ok(())
    }

    fn hello(&mut self, server: &mut Far, now: u64) {
        server.step(
            server::Event::Hello {
                owner: self.owner,
                principal: Principal(u64::try_from(self.owner.0).unwrap_or(0)),
                boot: BOOT,
            },
            now,
        );
    }

    /// Ask to own `chain`'s folder while others use what is in `busy`.
    fn grant(
        &mut self,
        server: &mut Far,
        chain: Node,
        busy: Vec<Node>,
        now: u64,
    ) -> io::Result<()> {
        let reply = server.step(
            server::Event::Grant {
                grace: false,
                owner: self.owner,
                principal: Principal(u64::try_from(self.owner.0).unwrap_or(0)),
                boot: BOOT,
                chain: chain.clone(),
                busy,
                held: Vec::new(),
                moving: Vec::new(),
                taking: Vec::new(),
                revoked: false,
                stale: false,
                free: Free {
                    blocks: u64::MAX,
                    inodes: u64::MAX,
                },
            },
            now,
        );
        let Reply::Granted {
            number,
            depth,
            upto,
            ..
        } = reply
        else {
            return Err(io::Error::other(format!("no grant: {reply:?}")));
        };
        let room = Room {
            opens: 1 << 20,
            locks: 1 << 20,
            blocks: 1 << 30,
            inodes: 1 << 20,
        };
        let event = Event::Granted {
            number,
            node: server::prefix(&chain, depth),
            upto,
            sent: Millis(now),
            generation: 0,
            ids: u32::MAX,
            times: holder::Times {
                oldest: i64::MIN,
                newest: i64::MAX,
            },
            keeps: 1 << 20,
            room,
        };
        self.owned.event(event, clock(now))?;
        Ok(())
    }

    /// Write one byte to the file `name` of the folder `chain` ends in.
    fn write(&mut self, chain: &Node, name: u64, now: u64) -> io::Result<Answer> {
        let mut file = chain.clone();
        file.push(NodeId(name));
        let asked = Call {
            id: CrossId(name),
            names: vec![file],
            links: 1,
            opened: None,
            write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
            kind: Kind::Change {
                bytes: 1,
                takes: Takes::Write { offset: 0, len: 1 },
                keeps: false,
            },
        };
        let draft = Draft {
            stamp: Stamp {
                mount: Mount(1),
                unique: name,
                node: NodeId(name),
                ..Stamp::default()
            },
            time: Time::default(),
            change: Change::Write {
                file: Object::Created { id: Made(name) },
                offset: 0,
                data: Bytes(b"x"),
            },
        };
        self.owned.call(asked, Some(draft), clock(now))
    }

    /// Pay what is due once. False when nothing was done.
    fn pump(&mut self, server: &mut Far, now: u64) -> io::Result<bool> {
        for number in server.table.recalled.clone() {
            if server
                .table
                .grants
                .iter()
                .any(|g| g.number == number && g.owner == self.owner)
            {
                self.owned.event(Event::Recalled { number }, clock(now))?;
            }
        }
        let mut did = false;
        for due in self.owned.due(clock(now)) {
            did |= self.pay(server, due, now)?;
        }
        self.owned.release(None, |_| false, |_| Ok(()))?;
        Ok(did)
    }

    fn pay(&mut self, server: &mut Far, due: Due, now: u64) -> io::Result<bool> {
        let owner = self.owner;
        let event = match due {
            Due::Entries { from, upto } => {
                let mut applied = from.0 - 1;
                for seq in from.0..=upto.0 {
                    let entry = self.owned.entry(Position(seq))?;
                    let entry = entry.ok_or_else(|| io::Error::other("an entry due has gone"))?;
                    if server.apply(owner, entry.stamp.grant, Position(seq), now) {
                        applied = seq;
                    }
                }
                Event::Position {
                    upto: Position(applied),
                }
            }
            Due::Sync { upto, .. } => {
                let asked = server.step(server::Event::Sync { owner, upto }, now);
                let Reply::Flush { upto, .. } = asked else {
                    return Ok(false);
                };
                if server.disk_fails {
                    server.step(server::Event::SyncFailed { owner }, now);
                    Event::Failed
                } else {
                    let done = server.step(server::Event::SyncDone { owner, upto }, now);
                    let Reply::Synced { upto } = done else {
                        return Ok(false);
                    };
                    Event::Synced { upto }
                }
            }
            Due::Drain { number } => Event::Drained { number },
            Due::Adopt { number } => {
                server.step(server::Event::Adopt { owner, number }, now);
                Event::Adopted { number }
            }
            Due::GiveBack { number } => Event::GiveBack { number },
            Due::Renew => Event::Renewed {
                sent: Millis(now),
                generation: 0,
            },
            Due::Hello { .. } => return Ok(false),
        };
        if let Tell::Release { number } = self.owned.event(event, clock(now))? {
            server.step(server::Event::Release { owner, number }, now);
        }
        Ok(true)
    }
}

/// The server, and what it has been told to run.
struct Far {
    table: Server,
    applied: Vec<(OwnerId, Position)>,
    disk_fails: bool,
}

impl Far {
    fn new() -> Self {
        Self {
            table: Server::new(LEASE),
            applied: Vec::new(),
            disk_fails: false,
        }
    }

    fn step(&mut self, event: server::Event, now: u64) -> Reply {
        let table = std::mem::replace(&mut self.table, Server::new(LEASE));
        let (table, out) = server::step(table, event, Millis(now));
        self.table = table;
        out.reply
    }

    fn apply(&mut self, owner: OwnerId, number: GrantId, seq: Position, now: u64) -> bool {
        let change = server::Event::Change {
            owner,
            boot: BOOT,
            number,
            seq,
            took: Free::default(),
        };
        if self.step(change, now) != (Reply::Apply { seq }) {
            return false;
        }
        self.applied.push((owner, seq));
        self.step(
            server::Event::Finished {
                owner,
                seq,
                errno: None,
                took: None,
            },
            now,
        );
        true
    }

    /// What `owner` had run: each position once and in order.
    fn ran(&self, owner: OwnerId) -> Vec<u64> {
        let theirs = self.applied.iter().filter(|(o, _)| *o == owner);
        theirs.map(|(_, p)| p.0).collect()
    }
}

fn drain(sandboxes: &mut [&mut Sandbox], server: &mut Far, mut now: u64) -> io::Result<u64> {
    for _ in 0..64 {
        let mut did = false;
        for sandbox in sandboxes.iter_mut() {
            did |= sandbox.pump(server, now)?;
        }
        now += 600;
        if !did {
            break;
        }
    }
    Ok(now)
}

/// The most a holder may have unsent is given back: all of it runs, once, and
/// the grant goes to the other.
#[test]
fn take_back_with_a_full_log() -> io::Result<()> {
    let mut server = Far::new();
    let mut a = Sandbox::new("full", 1)?;
    a.hello(&mut server, 0);
    let root = vec![ROOT];
    a.grant(&mut server, root.clone(), Vec::new(), 0)?;
    for name in 0..20_000 {
        assert_eq!(a.write(&root, name + 10, 1)?, Answer::Local, "{name}");
    }
    // One more waits for room.
    assert_eq!(a.write(&root, 9, 1)?, Answer::Wait);
    let touched = vec![vec![ROOT, NodeId(10)]];
    let access = server::Event::Access {
        who: OwnerId(99),
        touched,
        moves: false,
        arrives: false,
        stale: false,
    };
    assert_eq!(server.step(access, 2), Reply::Wait);
    drain(&mut [&mut a], &mut server, 3)?;
    assert_eq!(server.ran(a.owner), (1..=20_000).collect::<Vec<_>>());
    assert!(server.table.grants.is_empty());
    assert!(a.owned.holder().grants.is_empty());
    assert_eq!(a.owned.ring().last(), None);
    Ok(())
}

/// A grant goes back, the file is written at the server, and it is lent again,
/// while the log still keeps the older write (a request is yet to be answered
/// from it): the read takes the server's bytes, not the log's.
#[test]
fn a_write_given_back_is_not_read_from_the_log_again() -> io::Result<()> {
    let mut server = Far::new();
    let mut a = Sandbox::new("given", 7)?;
    a.hello(&mut server, 0);
    let root = vec![ROOT];
    a.grant(&mut server, root.clone(), Vec::new(), 0)?;
    assert_eq!(a.write(&root, 10, 1)?, Answer::Local);
    let mut into = [0];
    let plan = a.owned.read(NodeId(10), true, 0, &mut into)?;
    assert_eq!((plan.server, into), (vec![], *b"x"), "the log has it first");
    // Sent, synced and given back, with no entry let go.
    let number = a.owned.holder().grants.first().map(|g| g.number);
    let number = number.ok_or_else(|| io::Error::other("no grant"))?;
    a.owned.event(Event::Recalled { number }, clock(2))?;
    for now in (2_000..20_000).step_by(1_000) {
        for due in a.owned.due(clock(now)) {
            a.pay(&mut server, due, now)?;
        }
    }
    assert!(a.owned.holder().grants.is_empty(), "given back");
    assert!(a.owned.ring().last().is_some(), "and still logged");
    // The plain write is at the server now, and only there.
    let plan = a.owned.read(NodeId(10), true, 0, &mut into)?;
    assert_eq!(plan.server, std::iter::once(0..1).collect::<Vec<_>>());
    Ok(())
}

/// A worker dies between writes and sends, over and over: the successor has
/// every answered change, and the server runs each once.
#[test]
fn a_successor_has_every_answered_change() -> io::Result<()> {
    let mut server = Far::new();
    let mut a = Sandbox::new("restart", 2)?;
    a.hello(&mut server, 0);
    let root = vec![ROOT];
    a.grant(&mut server, root.clone(), Vec::new(), 0)?;
    let mut now = 1;
    for name in 1..=300 {
        assert_eq!(a.write(&root, name + 10, now)?, Answer::Local);
        if name % 7 == 0 {
            a.restart(now)?;
        }
        if name % 11 == 0 {
            a.pump(&mut server, now)?;
        }
        if name % 13 == 0 {
            // Died having sent, before it heard.
            a.restart(now)?;
        }
        now += 100;
    }
    now = drain(&mut [&mut a], &mut server, now + 2_000)?;
    assert_eq!(server.ran(a.owner), (1..=300).collect::<Vec<_>>());
    assert_eq!(a.owned.saved(Position(300)), Saved::Yes, "at {now}");
    Ok(())
}

/// A volume that cannot be flushed: the fsync fails, and so does every call.
#[test]
fn a_failed_sync_loses_the_holder() -> io::Result<()> {
    let mut server = Far::new();
    server.disk_fails = true;
    let mut a = Sandbox::new("lost", 3)?;
    a.hello(&mut server, 0);
    let root = vec![ROOT];
    a.grant(&mut server, root.clone(), Vec::new(), 0)?;
    assert_eq!(a.write(&root, 10, 1)?, Answer::Local);
    let upto = holder::log_end(a.owned.holder());
    // Once a change has waited a second it is synced.
    drain(&mut [&mut a], &mut server, 2_000)?;
    assert_eq!(a.owned.saved(upto), Saved::Lost);
    assert_eq!(a.write(&root, 11, 3_000)?, Answer::Server);
    a.restart(3_100)?;
    assert_eq!(a.owned.saved(upto), Saved::Lost);
    assert!(server.table.grants.is_empty());
    Ok(())
}

/// Two holders rename into each other's folder: a crossing that cannot go is
/// let go, both give their grants back and both finish.
#[test]
fn two_holders_cross_into_each_other() -> io::Result<()> {
    let mut server = Far::new();
    let mut a = Sandbox::new("swap", 4)?;
    let mut b = Sandbox::new("swap", 5)?;
    let (mine, theirs) = (vec![ROOT, NodeId(2)], vec![ROOT, NodeId(3)]);
    for (sandbox, chain, busy) in [(&mut a, &mine, &theirs), (&mut b, &theirs, &mine)] {
        sandbox.hello(&mut server, 0);
        // The other works in its folder, so each is lent its own.
        sandbox.grant(&mut server, chain.clone(), vec![busy.clone()], 0)?;
    }
    assert_eq!(a.write(&mine, 10, 1)?, Answer::Local);
    assert_eq!(b.write(&theirs, 20, 1)?, Answer::Local);
    let mut now = 2;
    let mut waiting = [true, true];
    for _ in 0..32 {
        for (i, (sandbox, from, to)) in [(&mut a, &mine, &theirs), (&mut b, &theirs, &mine)]
            .into_iter()
            .enumerate()
        {
            if waiting.get(i) != Some(&true) {
                continue;
            }
            let rename = Call {
                id: CrossId(u64::try_from(i).unwrap_or_default()),
                names: vec![from.clone(), to.clone()],
                links: 1,
                opened: None,
                write_back: glidenfs_kernels::ownership::holder::WriteBack::Apart,
                kind: Kind::Outside,
            };
            match sandbox.owned.call(rename, None, clock(now))? {
                // Its own grants went first: now the server is asked, and a
                // grant of the other's makes it wait, so it lets go.
                Answer::After { upto, id } => {
                    let access = server::Event::Access {
                        who: sandbox.owner,
                        touched: vec![from.clone(), to.clone()],
                        moves: true,
                        arrives: false,
                        stale: false,
                    };
                    let ready = sandbox.owned.saved(upto) == Saved::Yes;
                    if ready
                        && server.step(access, now) == Reply::Admit
                        && let Some(w) = waiting.get_mut(i)
                    {
                        *w = false;
                    }
                    sandbox.owned.event(Event::Crossed { id }, clock(now))?;
                }
                Answer::Wait => {}
                other => return Err(io::Error::other(format!("a rename answered {other:?}"))),
            }
        }
        now = drain(&mut [&mut a, &mut b], &mut server, now)?;
    }
    assert_eq!(waiting, [false, false]);
    assert_eq!(server.ran(a.owner), [1]);
    assert_eq!(server.ran(b.owner), [1]);
    Ok(())
}

/// The files of `sandbox` as a worker's owner, holding what `unanswered` wrote.
fn owner_of(sandbox: &Sandbox, unanswered: &[u64]) -> io::Result<Owner> {
    let owned = worker(&sandbox.memory, &sandbox.folder, sandbox.owner, 10)?;
    let kept = Kept::open(Arc::new(sandbox.memory.try_clone()?), GEOMETRY)?;
    let owner = Owner::new(owned, Tree::open(&kept)?)?;
    owner.resume(Mount(1), unanswered.iter().copied());
    Ok(owner)
}

/// A worker dies after logging a change and before answering: its successor
/// finds the answer, also once the server holds the change durably, and lets
/// the entry go only when the program has it. A unit test: no run can be
/// stopped between the append and the reply.
#[test]
fn a_logged_and_unanswered_change_outlives_its_worker() -> io::Result<()> {
    let mut server = Far::new();
    let mut a = Sandbox::new("unanswered", 5)?;
    a.hello(&mut server, 0);
    a.grant(&mut server, vec![ROOT], Vec::new(), 0)?;
    assert_eq!(a.write(&vec![ROOT], 10, 1)?, Answer::Local);
    let logged = |owner: &Owner| {
        let state = owner.state();
        state.owned.ring().answered(BOOT, Mount(1), 10).is_some()
    };
    let synced = Event::Synced { upto: Position(1) };
    let first = owner_of(&a, &[10])?;
    first.event(synced, first.clock())?;
    assert!(logged(&first), "kept while the program waits");
    let successor = owner_of(&a, &[10])?;
    assert!(logged(&successor), "its successor answers from it");
    successor.answered(10)?;
    assert!(!logged(&successor), "told: it may go");
    Ok(())
}

/// A new memory file (the guest, or the mount, began again) sends what the
/// ring holds: the server is told where the log ends.
#[test]
fn a_new_memory_file_sends_the_log_again() -> io::Result<()> {
    let mut server = Far::new();
    let mut a = Sandbox::new("rebooted", 6)?;
    a.hello(&mut server, 0);
    a.grant(&mut server, vec![ROOT], Vec::new(), 0)?;
    for name in [10, 11] {
        assert_eq!(a.write(&vec![ROOT], name, 1)?, Answer::Local);
    }
    rustix::fs::ftruncate(&a.memory, 0)?;
    rustix::fs::ftruncate(&a.memory, Kept::length(GEOMETRY))?;
    Kept::create(Arc::new(a.memory.try_clone()?), GEOMETRY)?;
    a.restart(5)?;
    let holder = a.owned.holder();
    assert_eq!((holder.entries.len(), holder.grants.len()), (2, 0));
    let tail = holder::log_end(holder);
    assert_eq!(a.owned.due(clock(5)), [Due::Hello { boot: BOOT, tail }]);
    Ok(())
}

/// A lost log is set aside and the next begins under another owner id, so that
/// nothing of the old one can reach the server in the new one's name.
#[test]
fn a_lost_log_is_set_aside_under_a_new_owner() -> io::Result<()> {
    let mut server = Far::new();
    let mut a = Sandbox::new("aside", 7)?;
    a.hello(&mut server, 0);
    a.grant(&mut server, vec![ROOT], Vec::new(), 0)?;
    assert_eq!(a.write(&vec![ROOT], 10, 1)?, Answer::Local);
    a.owned.event(Event::Failed, clock(2))?;
    let next = a.owned.clear(false, clock(3))?;
    assert!(next.is_some_and(|owner| owner != a.owner));
    let holder = a.owned.holder();
    assert!(!holder.lost && holder.entries.is_empty() && holder.losses == 1);
    assert_eq!(a.owned.ring().stamps().count(), 0);
    let kept = std::fs::read_dir(&a.folder)?
        .filter_map(Result::ok)
        .filter(|e| {
            e.path()
                .extension()
                .is_some_and(|x| x.to_string_lossy() == format!("lost-{:032x}", a.owner.0))
        })
        .count();
    assert_eq!(kept, 1, "the segment is beside the new log");
    assert_eq!(a.owned.clear(false, clock(4))?, None);
    Ok(())
}
