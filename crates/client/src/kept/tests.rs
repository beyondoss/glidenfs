//! A worker that dies at any write leaves every record as it was or as it was
//! to be. Unit tests: no run can be stopped between two writes of a record.
use super::*;
use crate::nfs::{
    Access, ClientId, Cred, KeptRef, LockOwner, LockState, Locks, OpenId, OpenState, Opened, Range,
    Session, SessionId, Stateid, Store, Unique, Unkept,
};
use std::sync::Mutex;

const GEOMETRY: Geometry = Geometry {
    slots: 2,
    opens: 4,
    locks: 16,
    nodes: 4,
};

/// Memory whose writes stop taking effect after `left` of them; the write it
/// dies in is half done. The aligned 8-byte stores are whole or nothing.
struct Dying(Mutex<(Vec<u8>, usize, usize)>);

impl Dying {
    fn new(left: usize) -> Arc<Self> {
        let length = usize::try_from(Kept::length(GEOMETRY)).unwrap_or(0);
        Arc::new(Self(Mutex::new((vec![0; length], left, 0))))
    }

    /// Writes made so far.
    fn writes(&self) -> usize {
        crate::sync::lock(&self.0).2
    }

    /// The same memory, for a successor.
    fn revive(&self) {
        crate::sync::lock(&self.0).1 = usize::MAX;
    }
}

impl Medium for Dying {
    fn read_at(&self, into: &mut [u8], at: u64) -> io::Result<()> {
        let memory = crate::sync::lock(&self.0);
        let at = usize::try_from(at).map_err(io::Error::other)?;
        let from = memory.0.get(at..at + into.len());
        into.copy_from_slice(from.ok_or(io::ErrorKind::UnexpectedEof)?);
        Ok(())
    }

    fn write_at(&self, from: &[u8], at: u64) -> io::Result<()> {
        let memory = &mut *crate::sync::lock(&self.0);
        let at = usize::try_from(at).map_err(io::Error::other)?;
        memory.2 += 1;
        let done = match memory.1 {
            0 => 0,
            1 if from.len() > 8 => from.len() / 2,
            1 => 0,
            _ => from.len(),
        };
        memory.1 = memory.1.saturating_sub(1);
        let to = memory.0.get_mut(at..at + done);
        to.ok_or(io::ErrorKind::UnexpectedEof)?
            .copy_from_slice(from.get(..done).unwrap_or_default());
        Ok(())
    }
}

const CRED: fn() -> Cred = || Cred {
    uid: 1,
    gid: 2,
    groups: vec![3, 4],
};

fn range(lo: u64, hi: u64) -> Range {
    Range {
        lo,
        hi,
        write: true,
    }
}

fn opened(id: u64) -> Opened {
    Opened {
        since: 0,
        id: OpenId(id),
        unique: Unique(id + 100),
        handle: Vec::new(),
        cred: CRED(),
        access: Access::Both,
        state: OpenState::Pending,
        locks: Vec::new(),
    }
}

fn locked(open: &mut Opened, stateid: u8, held: &[Range]) {
    open.locks = vec![Locks {
        owner: LockOwner(9),
        state: LockState::Server(Stateid([stateid; 16])),
        held: held.to_vec(),
    }];
}

type Step = fn(&NfsStore) -> Result<(), Unkept>;

fn script() -> [Step; 10] {
    [
        |s| {
            s.set_session(Session {
                client: ClientId(1),
                id: SessionId([1; 16]),
                slots: 2,
                reclaim: crate::nfs::Reclaim::Done,
                limits: None,
            })
        },
        |s| {
            let cred = CRED();
            let kept = KeptRef {
                unique: Unique(5),
                cred: &cred,
                request: b"rename",
            };
            s.set_slot(1, 1, Some(kept))
        },
        |s| s.add_open(opened(1)).map(drop),
        |s| {
            s.change_open(OpenId(1), &mut |open| {
                open.handle = vec![7; 16];
                open.state = OpenState::Open(Stateid([2; 16]));
            })
            .map(drop)
        },
        |s| {
            s.change_open(OpenId(1), &mut |open| locked(open, 3, &[range(0, 29)]))
                .map(drop)
        },
        // The middle unlocked: one range becomes two.
        |s| {
            s.change_open(OpenId(1), &mut |open| {
                locked(open, 4, &[range(0, 9), range(20, 29)]);
            })
            .map(drop)
        },
        |s| s.set_slot(1, 2, None),
        |s| {
            s.set_session(Session {
                client: ClientId(1),
                id: SessionId([2; 16]),
                slots: 2,
                reclaim: crate::nfs::Reclaim::Opens,
                limits: None,
            })
        },
        |s| s.add_open(opened(2)).map(drop),
        |s| {
            s.drop_open(OpenId(1));
            Ok(())
        },
    ]
}

#[derive(Debug, PartialEq)]
struct Seen {
    session: Option<Session>,
    sequence: u32,
    kept: usize,
    opens: Vec<Opened>,
}

fn seen(store: &NfsStore) -> Seen {
    Seen {
        session: store.session(),
        sequence: store.sequence(1),
        kept: store.kept().len(),
        opens: store.opens(),
    }
}

/// Whether byte `at` of open 1 is locked.
fn covers(seen: &Seen, at: u64) -> bool {
    let locks = seen.opens.iter().filter(|o| o.id == OpenId(1));
    let mut ranges = locks.flat_map(|o| o.locks.iter().flat_map(|l| &l.held));
    ranges.any(|r| r.lo <= at && at <= r.hi)
}

#[test]
fn a_death_at_any_write_keeps_the_old_or_the_new() -> io::Result<()> {
    // Unbroken: what is seen after each step, and the writes it took.
    let whole = Dying::new(usize::MAX);
    let store = NfsStore::open(&Kept::create(whole.clone(), GEOMETRY)?)?;
    let created = whole.writes();
    let mut after = vec![(whole.writes(), seen(&store))];
    for step in script() {
        let done = step(&store);
        assert!(done.is_ok(), "{done:?}");
        after.push((whole.writes(), seen(&store)));
    }
    let writes = whole.writes();
    for death in created..writes {
        let memory = Dying::new(death + 1);
        let kept = Kept::create(memory.clone(), GEOMETRY)?;
        let store = NfsStore::open(&kept)?;
        // The step the worker dies in, which is its last.
        let steps = after.iter().skip(1).position(|(done, _)| *done > death);
        let dies_in = steps.unwrap_or(after.len() - 2);
        for step in script().iter().take(dies_in + 1) {
            let done = step(&store);
            assert!(done.is_ok(), "{done:?}");
        }
        memory.revive();
        let successor = NfsStore::open(&Kept::open(memory.clone(), GEOMETRY)?)?;
        let found = seen(&successor);
        let (Some((_, before)), Some((_, next))) = (after.get(dies_in), after.get(dies_in + 1))
        else {
            return Err(io::Error::other("no such step"));
        };
        // Locks: never less than both sides hold, never more than either.
        for byte in [0, 9, 10, 19, 20, 29] {
            let (old, new, now) = (
                covers(before, byte),
                covers(next, byte),
                covers(&found, byte),
            );
            assert!(
                now >= (old && new) && now <= (old || new),
                "write {death}, step {dies_in}, byte {byte}"
            );
        }
        // Each record is the old one or the new one.
        assert!(
            found.session == before.session || found.session == next.session,
            "write {death}: {found:?}"
        );
        assert!(
            [before.sequence, next.sequence].contains(&found.sequence),
            "write {death}: {found:?}"
        );
        for open in &found.opens {
            let either = before.opens.iter().chain(&next.opens);
            let mut same = either.filter(|o| o.id == open.id);
            assert!(
                same.any(|o| (o.state, &o.handle) == (open.state, &open.handle)),
                "write {death}: {open:?}"
            );
        }
        // The successor goes on: the step again, and it is as unbroken.
        if let Some(step) = script().get(dies_in) {
            let done = step(&successor);
            assert!(done.is_ok(), "{done:?}");
            let again = seen(&successor);
            for byte in [0, 9, 10, 19, 20, 29] {
                assert_eq!(
                    covers(&again, byte),
                    covers(next, byte),
                    "write {death}: the step run again"
                );
            }
            assert_eq!(again.opens.len(), next.opens.len(), "write {death}");
        }
    }
    Ok(())
}

#[test]
fn another_layout_is_refused() -> io::Result<()> {
    let memory = Dying::new(usize::MAX);
    Kept::create(memory.clone(), GEOMETRY)?;
    let other = Geometry {
        opens: 5,
        ..GEOMETRY
    };
    assert!(Kept::open(memory.clone(), other).is_err());
    memory.write_at(&(VERSION + 1).to_le_bytes(), 8)?;
    let refused = Kept::open(memory, GEOMETRY).err().map(|e| e.to_string());
    assert!(refused.is_some_and(|m| m.contains(&format!("version {VERSION}"))));
    Ok(())
}

/// A full table is told to the call that filled it, as the error a program
/// knows (`mount::attr::error` maps them): a unit test, the mount's tables
/// hold tens of thousands.
#[test]
fn a_full_table_of_opens_or_locks_says_which() -> io::Result<()> {
    let memory = Dying::new(usize::MAX);
    let store = NfsStore::open(&Kept::create(memory, GEOMETRY)?)?;
    for id in 1..=u64::from(GEOMETRY.opens) {
        assert!(matches!(store.add_open(opened(id)), Ok(true)));
    }
    let more = store.add_open(opened(u64::from(GEOMETRY.opens) + 1));
    assert!(matches!(more, Err(Unkept::Opens)), "{more:?}");
    let ranges: Vec<Range> = (0..=u64::from(GEOMETRY.locks))
        .map(|i| range(2 * i, 2 * i))
        .collect();
    let locked = store.change_open(OpenId(1), &mut |open| locked(open, 3, &ranges));
    assert!(matches!(locked, Err(Unkept::Locks)), "{locked:?}");
    Ok(())
}

/// Every worker of a mount goes to the server under the first one's name,
/// whatever it would offer itself. A unit test: the file alone keeps it.
#[test]
fn the_name_at_the_server_is_the_first_workers() -> io::Result<()> {
    let memory = Dying::new(usize::MAX);
    assert_eq!(Kept::create(memory.clone(), GEOMETRY)?.named(7)?, 7);
    assert_eq!(Kept::open(memory, GEOMETRY)?.named(8)?, 7);
    Ok(())
}
