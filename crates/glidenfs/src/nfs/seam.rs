//! Test seam: run a closure between two operations of the next COMPOUND on
//! this thread, so a test can do what the host can do mid-COMPOUND (move a
//! directory out of the export between PUTFH and the operation after it).
//! Compiled for tests only; same thread-local arm/disarm pattern as
//! `volume::durable::fault`. The same file holds the hooks a test needs
//! inside one operation, where a concurrent request can be made to interleave
//! deterministically ([`arm_mid_grant`], [`arm_between_rename_locks`]).
use crate::volume::Volume;
use std::cell::RefCell;

type Hook = Box<dyn FnOnce()>;

thread_local! {
    static ARMED: RefCell<Option<(u32, Hook)>> = const { RefCell::new(None) };
    static MID_GRANT: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static BETWEEN_RENAME_LOCKS: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static BEFORE_SETTLE: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static AFTER_WINDOW_SNAPSHOT: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static AFTER_ENTRY_STAT: RefCell<Option<VolumeHook>> = const { RefCell::new(None) };
    static MID_ANONYMOUS_IO: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static AFTER_OPEN_GRANT: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static UNDER_SETATTR_LOCK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static BEFORE_REVOKE: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static SITE: RefCell<Option<SiteHook>> = const { RefCell::new(None) };
}

type VolumeHook = Box<dyn FnOnce(&Volume)>;
type SiteHook = Box<dyn FnMut(Site<'_>)>;

/// A point inside a durable-state operation where a test looks at the
/// descriptors the operation holds, or does what a concurrent process can do
/// there.
pub(crate) enum Site<'a> {
    /// `Directory::stage` checked the temporary name and has not created it.
    StageBefore,
    /// `Directory::stage` created the temporary file and holds it open.
    Staged(std::os::fd::BorrowedFd<'a>),
    /// The export scan read every entry of one directory and has not yet
    /// read another: the host can change the tree here.
    Scanned,
    /// The revocation marker was created and is held open.
    #[cfg(feature = "krb5i")]
    Marker(std::os::fd::BorrowedFd<'a>),
}

/// Which hook an [`Armed`] guard disarms.
#[derive(Clone, Copy)]
enum Slot {
    BetweenOperations,
    MidGrant,
    BetweenRenameLocks,
    BeforeSettle,
    AfterWindowSnapshot,
    AfterEntryStat,
    MidAnonymousIo,
    AfterOpenGrant,
    UnderSetattrLock,
    BeforeRevoke,
    Site,
}

/// Disarms the calling thread's hook when dropped.
#[must_use]
pub(crate) struct Armed(Slot);

impl Drop for Armed {
    fn drop(&mut self) {
        match self.0 {
            Slot::BetweenOperations => ARMED.with(|armed| *armed.borrow_mut() = None),
            Slot::MidGrant => MID_GRANT.with(|armed| *armed.borrow_mut() = None),
            Slot::BetweenRenameLocks => {
                BETWEEN_RENAME_LOCKS.with(|armed| *armed.borrow_mut() = None);
            }
            Slot::BeforeSettle => BEFORE_SETTLE.with(|armed| *armed.borrow_mut() = None),
            Slot::AfterWindowSnapshot => {
                AFTER_WINDOW_SNAPSHOT.with(|armed| *armed.borrow_mut() = None);
            }
            Slot::AfterEntryStat => AFTER_ENTRY_STAT.with(|armed| *armed.borrow_mut() = None),
            Slot::MidAnonymousIo => MID_ANONYMOUS_IO.with(|armed| *armed.borrow_mut() = None),
            Slot::AfterOpenGrant => AFTER_OPEN_GRANT.with(|armed| *armed.borrow_mut() = None),
            Slot::UnderSetattrLock => UNDER_SETATTR_LOCK.with(|armed| *armed.borrow_mut() = None),
            Slot::BeforeRevoke => BEFORE_REVOKE.with(|armed| *armed.borrow_mut() = None),
            Slot::Site => SITE.with(|armed| *armed.borrow_mut() = None),
        }
    }
}

/// Run `hook` once, in the next request on this thread that holds its
/// recovery grant (`Grant::install`), before the request's own work.
pub(crate) fn arm_mid_grant(hook: impl FnOnce() + 'static) -> Armed {
    MID_GRANT.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::MidGrant)
}

/// Called by `Grant::install` before the work it guards.
pub(crate) fn mid_grant() {
    if let Some(hook) = MID_GRANT.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next RENAME on this thread, after the first of
/// the two directory locks is taken and before the second is.
pub(crate) fn arm_between_rename_locks(hook: impl FnOnce() + 'static) -> Armed {
    BETWEEN_RENAME_LOCKS.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::BetweenRenameLocks)
}

/// Run `hook` once, in the next CREATE on this thread, after the new object
/// is published and pinned and before the server settles its mode: the window
/// in which another process of the host can replace the name.
pub(crate) fn arm_before_settle(hook: impl FnOnce() + 'static) -> Armed {
    BEFORE_SETTLE.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::BeforeSettle)
}

/// Called by CREATE before it settles the new object.
pub(crate) fn before_settle() {
    if let Some(hook) = BEFORE_SETTLE.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Called by RENAME between its two directory locks.
pub(crate) fn between_rename_locks() {
    if let Some(hook) = BETWEEN_RENAME_LOCKS.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next SEQUENCE on this thread, right after it read
/// the session's slot window and before it uses it: a concurrent request or
/// recall that moves the window lands exactly there.
pub(crate) fn arm_after_window_snapshot(hook: impl FnOnce() + 'static) -> Armed {
    AFTER_WINDOW_SNAPSHOT.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::AfterWindowSnapshot)
}

/// Called by `Session::begin` after it reads the slot window.
pub(crate) fn after_window_snapshot() {
    if let Some(hook) = AFTER_WINDOW_SNAPSHOT.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next cold read of an object's change attribute on
/// this thread, after the object was statted and before the table is read
/// again: a concurrent request that changes the object lands exactly there.
pub(crate) fn arm_after_entry_stat(hook: impl FnOnce(&Volume) + 'static) -> Armed {
    AFTER_ENTRY_STAT.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::AfterEntryStat)
}

/// Called by `Volume::entry_snapshot` between its stat and its second look.
pub(crate) fn after_entry_stat(volume: &Volume) {
    if let Some(hook) = AFTER_ENTRY_STAT.with(|armed| armed.borrow_mut().take()) {
        hook(volume);
    }
}

/// Run `hook` once, in the next READ, WRITE or size SETATTR on this thread
/// that uses a special stateid, after the share check passed and while the
/// anonymous-I/O gate (`Node::anonymous`) is held for the whole operation:
/// a request that arrives now meets an anonymous operation in flight.
pub(crate) fn arm_mid_anonymous_io(hook: impl FnOnce() + 'static) -> Armed {
    MID_ANONYMOUS_IO.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::MidAnonymousIo)
}

/// Called by `Files::fd` once the anonymous gate is held.
pub(crate) fn mid_anonymous_io() {
    if let Some(hook) = MID_ANONYMOUS_IO.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next OPEN on this thread, after it took its
/// recovery grant and before it locks the parent's `namespace`.
pub(crate) fn arm_after_open_grant(hook: impl FnOnce() + 'static) -> Armed {
    AFTER_OPEN_GRANT.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::AfterOpenGrant)
}

/// Called by OPEN once it holds its grant.
pub(crate) fn after_open_grant() {
    if let Some(hook) = AFTER_OPEN_GRANT.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next SETATTR on this thread, while it holds the
/// object's `namespace` lock and before it changes anything.
pub(crate) fn arm_under_setattr_lock(hook: impl FnOnce() + 'static) -> Armed {
    UNDER_SETATTR_LOCK.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::UnderSetattrLock)
}

/// Called by SETATTR once it holds `namespace`.
pub(crate) fn under_setattr_lock() {
    if let Some(hook) = UNDER_SETATTR_LOCK.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next OPEN on this thread that takes a courtesy
/// client's state, after it chose what to revoke and before it revokes it.
pub(crate) fn arm_before_revoke(hook: impl FnOnce() + 'static) -> Armed {
    BEFORE_REVOKE.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::BeforeRevoke)
}

/// Called by a conflicting OPEN before it revokes.
pub(crate) fn before_revoke() {
    if let Some(hook) = BEFORE_REVOKE.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` at every [`Site`] this thread reaches until the guard drops.
pub(crate) fn arm_site(hook: impl FnMut(Site<'_>) + 'static) -> Armed {
    SITE.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::Site)
}

/// Called by durable-state operations at each [`Site`].
pub(crate) fn site(at: Site<'_>) {
    // The hook may reach another site: run it with the slot empty.
    if let Some(mut hook) = SITE.with(|armed| armed.borrow_mut().take()) {
        hook(at);
        SITE.with(|armed| *armed.borrow_mut() = Some(hook));
    }
}

/// Run `hook` once, after operation `after` (0-based, SEQUENCE is 0) of the
/// next COMPOUND on this thread succeeded and before the next one runs.
pub(crate) fn arm(after: u32, hook: impl FnOnce() + 'static) -> Armed {
    ARMED.with(|armed| *armed.borrow_mut() = Some((after, Box::new(hook))));
    Armed(Slot::BetweenOperations)
}

/// Called before operation `next` runs.
pub(super) fn before(next: u32) {
    let hook = ARMED.with(|armed| {
        let mut armed = armed.borrow_mut();
        match armed.as_ref() {
            Some((after, _)) if after + 1 == next => armed.take().map(|(_, hook)| hook),
            _ => None,
        }
    });
    if let Some(hook) = hook {
        hook();
    }
}

/// What a worker hook returns: held until the operations of its COMPOUND end.
type During = Box<dyn Send>;
type Worker = std::sync::Arc<dyn Fn(u32, u32) -> During + Send + Sync>;

static WORKER: std::sync::Mutex<Vec<(crate::session::SessionId, Worker)>> =
    std::sync::Mutex::new(Vec::new());

/// Disarms the hook of one session when dropped.
#[must_use]
pub(crate) struct WorkerArmed(crate::session::SessionId);

impl Drop for WorkerArmed {
    fn drop(&mut self) {
        if let Ok(mut hooks) = WORKER.lock() {
            hooks.retain(|(id, _)| *id != self.0);
        }
    }
}

/// Run `hook(slot, serial)` at the start of every COMPOUND of `session` that
/// SEQUENCE admitted and whose operations then run (on a worker thread or
/// inline on the reader), until the guard drops. What the hook returns is
/// held until those operations end. Process-wide, keyed by session: a test
/// blocks one request there to hold it in flight while it sends others on
/// the same connection, and counts how many run at once.
pub(crate) fn arm_before_operations(
    session: crate::session::SessionId,
    hook: impl Fn(u32, u32) -> During + Send + Sync + 'static,
) -> WorkerArmed {
    if let Ok(mut hooks) = WORKER.lock() {
        hooks.push((session, std::sync::Arc::new(hook)));
    }
    WorkerArmed(session)
}

/// Called by `Admitted::run` before the operations after SEQUENCE.
pub(super) fn before_operations(
    session: &crate::session::SessionId,
    slot: u32,
    serial: u32,
) -> Option<During> {
    let hook = WORKER.lock().ok().and_then(|hooks| {
        hooks
            .iter()
            .find(|(id, _)| id == session)
            .map(|(_, hook)| std::sync::Arc::clone(hook))
    })?;
    Some(hook(slot, serial))
}

/// A latch a test holds a request on: `wait` returns when it opens or the
/// time is up (so a request that is never released ends the test with a
/// failure, not a hang).
#[derive(Default)]
pub(crate) struct Gate {
    opened: std::sync::Mutex<bool>,
    changed: std::sync::Condvar,
}

impl Gate {
    pub(crate) fn open(&self) {
        if let Ok(mut opened) = self.opened.lock() {
            *opened = true;
        }
        self.changed.notify_all();
    }

    /// Whether the gate opened before `limit` passed.
    pub(crate) fn wait(&self, limit: std::time::Duration) -> bool {
        let Ok(opened) = self.opened.lock() else {
            return false;
        };
        self.changed
            .wait_timeout_while(opened, limit, |opened| !*opened)
            .is_ok_and(|(opened, _)| *opened)
    }

    /// Opens the gate when dropped, so a failing test releases what it held.
    pub(crate) fn opens_on_drop(self: &std::sync::Arc<Self>) -> impl Drop {
        struct Open(std::sync::Arc<Gate>);
        impl Drop for Open {
            fn drop(&mut self) {
                self.0.open();
            }
        }
        Open(std::sync::Arc::clone(self))
    }
}
