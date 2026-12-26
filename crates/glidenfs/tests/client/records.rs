//! What the client writes down: for the threads that share an open, for the
//! process that follows one that died, and when the server takes state away.
use crate::{
    FIRST_BYTES, Outcome, refused,
    rig::{Ask, Faults, Memory, Server, ShortLease, client, client_on, me, relay, settled, volume},
};
use glidenfs_client::nfs::{
    Access, Error, How, Kept, KeptRef, LockOwner, OpenId, OpenState, Opened, Range, Session,
    Special, Store, Unique, Unkept,
};
use glidenfs_wire::status::{NOENT, STALE};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

/// A store whose reads are slow, so that whatever reads an open and writes it
/// back later has time to lose another's change.
#[derive(Default)]
struct Slow(Memory);

impl Store for Slow {
    fn session(&self) -> Option<Session> {
        self.0.session()
    }
    fn set_session(&self, session: Session) -> Result<(), Unkept> {
        self.0.set_session(session)
    }
    fn sequence(&self, slot: u32) -> u32 {
        self.0.sequence(slot)
    }
    fn set_slot(&self, slot: u32, sequence: u32, kept: Option<KeptRef<'_>>) -> Result<(), Unkept> {
        self.0.set_slot(slot, sequence, kept)
    }
    fn kept(&self) -> Vec<(u32, Kept)> {
        self.0.kept()
    }
    fn opens_if(&self, wanted: &mut dyn FnMut(OpenState, &[u8]) -> bool) -> Vec<Opened> {
        self.0.opens_if(wanted)
    }
    fn with_open(&self, id: OpenId, look: &mut dyn FnMut(&Opened)) -> bool {
        let found = self.0.with_open(id, look);
        std::thread::sleep(Duration::from_millis(20));
        found
    }
    fn add_open(&self, open: Opened) -> Result<bool, Unkept> {
        self.0.add_open(open)
    }
    fn change_open(&self, id: OpenId, change: &mut dyn FnMut(&mut Opened)) -> Result<bool, Unkept> {
        self.0.change_open(id, change)
    }
    fn drop_open(&self, id: OpenId) {
        self.0.drop_open(id);
    }
}

// Audit M7: every lock the server granted is on the record a restart reclaims
// from, however many were taken at once.
#[test]
fn locks_taken_at_once_are_all_recorded() -> Outcome {
    let server = Server::new("atonce")?;
    let store = Arc::new(Slow::default());
    let patience = Duration::from_secs(60);
    let one = client_on(server.address(), "atonce", store.clone(), &[], patience)?;
    let me = me();
    let root = volume(&one)?;
    let (open, _) = one
        .ask()
        .open(&me, &root, b"f", Access::Both, How::Create(0o600))?;
    std::thread::scope(|scope| -> Outcome {
        let locking: Vec<_> = (0..8)
            .map(|n| {
                let one = &one;
                let range = Range {
                    lo: n * 10,
                    hi: n * 10 + 9,
                    write: true,
                };
                scope.spawn(move || one.ask().lock(open, LockOwner(n), range))
            })
            .collect();
        for thread in locking {
            thread.join().map_err(|_| "a lock panicked")??;
        }
        Ok(())
    })?;
    let recorded = store.0.opens().into_iter().find(|o| o.id == open);
    let recorded = recorded.ok_or("no open")?;
    assert_eq!(recorded.locks.len(), 8, "{:?}", recorded.locks);
    Ok(())
}

/// The next reply is lost and no connection is taken after it: the process
/// waiting for it gives up as one that died would, with its records as they
/// are.
fn lose_the_server(faults: &Faults) {
    faults.drop_replies.store(1, Ordering::SeqCst);
    faults.down.store(true, Ordering::SeqCst);
}

// RFC 8881 §2.10.6: the successor sends the same bytes under the same slot and
// sequence, so it is answered from the reply cache. Run again as a new request,
// this MKDIR would answer EXIST.
#[test]
fn a_successor_gets_the_reply_its_predecessor_lost() -> Outcome {
    let server = Server::new("successor")?;
    let (address, faults) = relay(server.address())?;
    let store = Arc::new(Memory::default());
    let patience = Duration::from_secs(3);
    let first = client_on(address, "successor", store.clone(), &[], patience)?;
    let me = me();
    let root = volume(&first)?;
    let asked = Unique(7);
    lose_the_server(&faults);
    let made = first
        .request(asked, &|| ())
        .make(&me, &root, b"d", Special::Directory, 0o755);
    let made = made.err();
    assert!(
        matches!(made, Some(Error::Unreachable(Some(_)))),
        "{made:?}"
    );
    drop(first);
    let other = client(server.address(), "onlooker")?;
    let there = other.lookup(&me, &root, b"d")?;

    faults.down.store(false, Ordering::SeqCst);
    let second = client_on(address, "successor", store, &[asked], patience)?;
    // Another request first: it must not take the kept one's slot.
    second.getattr(&me, &root)?;
    let made = second
        .request(asked, &|| ())
        .make(&me, &root, b"d", Special::Directory, 0o755)?;
    assert_eq!(made.handle, there.handle);
    Ok(())
}

// RFC 8881 §2.10.6.1: a retry is told from a new request by its sequence, and
// the server answers NFS4ERR_SEQ_FALSE_RETRY to a sequence it used for another
// request. One given up on may still arrive: the next on its slot is refused
// as misordered, steps back, and finds the sequence taken. It did not run, and
// goes under the next.
#[test]
fn a_request_that_arrives_late_does_not_fail_the_next_one() -> Outcome {
    let server = Server::new("late")?;
    let (address, faults) = relay(server.address())?;
    let store = Arc::new(Memory::default());
    // Gives up before the socket does.
    let patience = Duration::from_secs(3);
    let one = client_on(address, "late", store, &[], patience)?;
    let me = me();
    let root = volume(&one)?;
    faults.hold_next.store(true, Ordering::SeqCst);
    // No new connection, or it would be sent again on one and answered.
    faults.down.store(true, Ordering::SeqCst);
    let given_up = one.getattr(&me, &root).err();
    assert!(
        matches!(given_up, Some(Error::Unreachable(Some(_)))),
        "{given_up:?}"
    );
    faults.down.store(false, Ordering::SeqCst);
    assert!(refused(&one.lookup(&me, &root, b"nothing").err(), NOENT));
    Ok(())
}

// Design section 3: an open is written down before OPEN is sent, and a
// successor closes one that has no reply and that nobody waits for.
#[test]
fn a_successor_closes_an_open_nobody_was_told_of() -> Outcome {
    let server = Server::new("orphan")?;
    let (address, faults) = relay(server.address())?;
    let store = Arc::new(Memory::default());
    let patience = Duration::from_secs(3);
    let first = client_on(address, "orphan", store.clone(), &[], patience)?;
    let me = me();
    let root = volume(&first)?;
    lose_the_server(&faults);
    let opened = first
        .ask()
        .open(&me, &root, b"f", Access::Both, How::Create(0o600));
    let opened = opened.err();
    assert!(
        matches!(opened, Some(Error::Unreachable(Some(_)))),
        "{opened:?}"
    );
    drop(first);
    assert!(
        matches!(&store.opens()[..], [open] if open.state == OpenState::Pending),
        "{:?}",
        store.opens()
    );
    // A removed file lives on only while it is open.
    let other = client(server.address(), "onlooker")?;
    let file = other.lookup(&me, &root, b"f")?;
    other.ask().remove(&me, &root, b"f")?;
    other.getattr(&me, &file.handle)?;

    faults.down.store(false, Ordering::SeqCst);
    let second = client_on(address, "orphan", store.clone(), &[], patience)?;
    assert_eq!(second.counts.orphans.load(Ordering::Relaxed), 1);
    assert_eq!(store.opens(), []);
    assert!(refused(&other.getattr(&me, &file.handle).err(), STALE));
    Ok(())
}

// RFC 8881 §18.46.3: SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED, after which "the
// client should use TEST_STATEID to find what stateids have been revoked and
// use FREE_STATEID to acknowledge loss" (§8.5).
#[test]
fn revoked_state_is_marked_lost_when_the_server_says_so() -> Outcome {
    let server = ShortLease::new("revoked", 3)?;
    let one = client(server.address(), "lapses")?;
    let me = me();
    let root = volume(&one)?;
    let (open, file) = one
        .ask()
        .open(&me, &root, b"f", Access::Both, How::Create(0o600))?;
    one.ask().lock(open, LockOwner(1), FIRST_BYTES)?;
    std::thread::sleep(Duration::from_secs(5));
    let two = client(server.address(), "takes")?;
    let mut opening = two.ask();
    let (other, _) = settled(|| opening.open_handle(&me, &file.handle, Access::Both))?;
    let mut locking = two.ask();
    settled(|| locking.lock(other, LockOwner(2), FIRST_BYTES))?;

    one.renew()?;
    assert_eq!(one.counts.lost.load(Ordering::Relaxed), 1);
    let lock = one.ask().lock(open, LockOwner(1), FIRST_BYTES);
    assert!(matches!(lock, Err(Error::Lost)), "{lock:?}");
    one.renew()?;
    assert_eq!(one.counts.lost.load(Ordering::Relaxed), 1);
    Ok(())
}

// RFC 8881 §§8.4.2.1, 8.4.3: a client the server ended for a conflict has
// nothing to reclaim. An open with no lock is asked for anew, as a new open
// of the same file; one with a lock is lost, as is one whose file is gone.
#[test]
fn a_conflict_costs_a_client_its_locks_and_not_its_other_opens() -> Outcome {
    let server = ShortLease::new("reopen", 3)?;
    let one = client(server.address(), "lapses")?;
    let me = me();
    let root = volume(&one)?;
    let open = |name: &[u8]| {
        one.ask()
            .open(&me, &root, name, Access::Both, How::Create(0o600))
    };
    let (locked, file) = open(b"f")?;
    one.ask().lock(locked, LockOwner(1), FIRST_BYTES)?;
    let (plain, _) = open(b"g")?;
    one.write(plain, 0, b"kept")?;
    let (removed, _) = open(b"h")?;
    let (unused, _) = open(b"i")?;
    std::thread::sleep(Duration::from_secs(5));
    let two = client(server.address(), "takes")?;
    let mut opening = two.ask();
    let (other, _) = settled(|| opening.open_handle(&me, &file.handle, Access::Both))?;
    let mut locking = two.ask();
    settled(|| locking.lock(other, LockOwner(2), FIRST_BYTES))?;
    let mut removing = two.ask();
    settled(|| removing.remove(&me, &root, b"h"))?;

    one.renew()?;
    // The locked one and the removed one, both at the reclaim: the server
    // answers PUTFH of a file that is gone with STALE, so it does not wait.
    assert_eq!(one.counts.lost.load(Ordering::Relaxed), 2);
    let mut back = [0; 4];
    assert_eq!(one.read(plain, 0, &mut back)?, 4);
    assert_eq!(&back, b"kept");
    one.write(plain, 4, b" and more")?;
    assert_eq!(one.counts.reopened.load(Ordering::Relaxed), 1);
    one.ask().lock(plain, LockOwner(3), FIRST_BYTES)?;

    let read = one.read(locked, 0, &mut back);
    assert!(matches!(read, Err(Error::Lost)), "{read:?}");
    let read = one.read(removed, 0, &mut back);
    assert!(matches!(read, Err(Error::Lost)), "{read:?}");
    assert_eq!(one.counts.lost.load(Ordering::Relaxed), 2);
    // Never used since: there is nothing of it at the server to close.
    one.ask().unlock(unused, LockOwner(1), FIRST_BYTES)?;
    one.ask().close(unused)?;
    for open in [plain, locked, removed] {
        one.ask().close(open)?;
    }
    assert_eq!(one.counts.reopened.load(Ordering::Relaxed), 1);
    Ok(())
}

// A copy goes on under a name of its own, to which the server owes nothing:
// the opens it inherited are opened again, but for the locked ones. The first
// call after the copy is a LOCK, whose stateid must be the new client's.
#[test]
fn a_copy_keeps_its_unlocked_opens() -> Outcome {
    let server = Server::new("copied")?;
    let one = client(server.address(), "original")?;
    let me = me();
    let root = volume(&one)?;
    let open = |name: &[u8]| {
        one.ask()
            .open(&me, &root, name, Access::Both, How::Create(0o600))
    };
    let (locked, _) = open(b"f")?;
    one.ask().lock(locked, LockOwner(1), FIRST_BYTES)?;
    let (plain, _) = open(b"g")?;
    one.write(plain, 0, b"kept")?;
    let (closed, _) = open(b"h")?;

    one.copied(b"the-copy".to_vec())?;
    let mut locking = one.ask();
    settled(|| locking.lock(plain, LockOwner(2), FIRST_BYTES))?;
    let mut back = [0; 4];
    assert_eq!(one.read(plain, 0, &mut back)?, 4);
    assert_eq!(&back, b"kept");
    let lock = one.ask().lock(locked, LockOwner(1), FIRST_BYTES);
    assert!(matches!(lock, Err(Error::Lost)), "{lock:?}");
    one.ask().close(closed)?;
    for open in [plain, locked] {
        one.ask().close(open)?;
    }
    assert_eq!(one.counts.copies.load(Ordering::Relaxed), 1);
    assert_eq!(one.counts.lost.load(Ordering::Relaxed), 1);
    assert_eq!(one.counts.reopened.load(Ordering::Relaxed), 1);
    Ok(())
}

/// A store that takes `left` more changes of an open and then nothing, as the
/// records of a worker that died there, and that refuses every change of the
/// open `refused`, as a full one refuses a range cut in two.
struct Torn {
    records: Memory,
    left: AtomicU32,
    refused: AtomicU64,
}

impl Default for Torn {
    fn default() -> Self {
        Self {
            records: Memory::default(),
            left: AtomicU32::new(u32::MAX),
            refused: AtomicU64::new(u64::MAX),
        }
    }
}

impl Torn {
    fn alive(&self) -> Result<(), Unkept> {
        match self.left.load(Ordering::SeqCst) {
            0 => Err(Unkept::Write(std::io::Error::other("the worker died"))),
            _ => Ok(()),
        }
    }

    /// What is held under `open`, as its records say.
    fn held(&self, open: OpenId) -> Vec<Range> {
        let of = self.records.opens().into_iter().filter(|o| o.id == open);
        of.flat_map(|o| o.locks).flat_map(|l| l.held).collect()
    }
}

impl Store for Torn {
    fn session(&self) -> Option<Session> {
        self.records.session()
    }
    fn set_session(&self, session: Session) -> Result<(), Unkept> {
        self.alive()?;
        self.records.set_session(session)
    }
    fn sequence(&self, slot: u32) -> u32 {
        self.records.sequence(slot)
    }
    fn set_slot(&self, slot: u32, sequence: u32, kept: Option<KeptRef<'_>>) -> Result<(), Unkept> {
        self.alive()?;
        self.records.set_slot(slot, sequence, kept)
    }
    fn kept(&self) -> Vec<(u32, Kept)> {
        self.records.kept()
    }
    fn opens_if(&self, wanted: &mut dyn FnMut(OpenState, &[u8]) -> bool) -> Vec<Opened> {
        self.records.opens_if(wanted)
    }
    fn with_open(&self, id: OpenId, look: &mut dyn FnMut(&Opened)) -> bool {
        self.records.with_open(id, look)
    }
    fn add_open(&self, open: Opened) -> Result<bool, Unkept> {
        self.alive()?;
        self.records.add_open(open)
    }
    fn change_open(&self, id: OpenId, change: &mut dyn FnMut(&mut Opened)) -> Result<bool, Unkept> {
        self.alive()?;
        if self.refused.load(Ordering::SeqCst) == id.0 {
            return Err(Unkept::Locks);
        }
        self.left.fetch_sub(1, Ordering::SeqCst);
        self.records.change_open(id, change)
    }
    fn drop_open(&self, id: OpenId) {
        if self.alive().is_ok() {
            self.records.drop_open(id);
        }
    }
}

const LOW: Range = Range {
    lo: 0,
    hi: 9,
    write: true,
};

// Audit 9 crash, Later 1: an owner's locks of a file are cut from every open
// that records them. A worker that dies between two of those writes leaves a
// successor, which makes the CLOSE again, able to cut the rest.
#[test]
fn a_successor_finishes_a_cut_its_predecessor_died_in() -> Outcome {
    let server = Server::new("torncut")?;
    let store = Arc::new(Torn::default());
    let patience = Duration::from_secs(60);
    let first = client_on(server.address(), "torncut", store.clone(), &[], patience)?;
    let me = me();
    let root = volume(&first)?;
    let (one, file) = first
        .ask()
        .open(&me, &root, b"f", Access::Both, How::Create(0o600))?;
    let (two, _) = first.ask().open_handle(&me, &file.handle, Access::Both)?;
    let high = Range {
        lo: 20,
        hi: 29,
        ..LOW
    };
    first.ask().lock(two, LockOwner(1), LOW)?;
    first.ask().lock(one, LockOwner(1), high)?;

    // One more change of an open is written, of the two the unlock makes.
    store.left.store(1, Ordering::SeqCst);
    let asked = Unique(7);
    let closed = first.request(asked, &|| ()).close(one);
    assert!(matches!(closed, Err(Error::Unkept(_))), "{closed:?}");
    drop(first);
    store.left.store(u32::MAX, Ordering::SeqCst);

    let second = client_on(
        server.address(),
        "torncut",
        store.clone(),
        &[asked],
        patience,
    )?;
    second.request(asked, &|| ()).close(one)?;
    let left = store.held(two);
    assert!(left.is_empty(), "released and still recorded: {left:?}");
    second.ask().close(two)?;
    Ok(())
}

// Audit 9 crash, Later 1: the server gave the lock and it is written down, so
// the program has it, whatever another open's record of the owner can be made
// to say. That failure is counted.
#[test]
fn a_lock_whose_other_record_cannot_be_cut_is_still_had() -> Outcome {
    let server = Server::new("uncut")?;
    let store = Arc::new(Torn::default());
    let patience = Duration::from_secs(60);
    let holder = client_on(server.address(), "uncut", store.clone(), &[], patience)?;
    let asker = client(server.address(), "asker")?;
    let me = me();
    let root = volume(&holder)?;
    let (one, file) = holder
        .ask()
        .open(&me, &root, b"f", Access::Both, How::Create(0o600))?;
    let (two, _) = holder.ask().open_handle(&me, &file.handle, Access::Both)?;
    holder.ask().lock(two, LockOwner(1), LOW)?;

    store.refused.store(two.0, Ordering::SeqCst);
    holder.ask().lock(one, LockOwner(1), LOW)?;
    assert_eq!(holder.counts.uncut.load(Ordering::Relaxed), 1);
    assert_eq!(store.held(one), [LOW]);
    let (other, _) = asker.ask().open_handle(&me, &file.handle, Access::Both)?;
    assert!(asker.test_lock(other, LockOwner(2), LOW)?.is_some());
    Ok(())
}
