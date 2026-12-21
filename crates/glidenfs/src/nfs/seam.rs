//! Test seam: run a closure between two operations of the next COMPOUND on
//! this thread, so a test can do what the host can do mid-COMPOUND (move a
//! directory out of the export between PUTFH and the operation after it).
//! Compiled for tests only; same thread-local arm/disarm pattern as
//! `volume::durable::fault`. The same file holds the hooks a test needs
//! inside one operation, where a concurrent request can be made to interleave
//! deterministically ([`arm_mid_grant`], [`arm_between_rename_locks`]).
use std::cell::RefCell;

type Hook = Box<dyn FnOnce()>;

thread_local! {
    static ARMED: RefCell<Option<(u32, Hook)>> = const { RefCell::new(None) };
    static MID_GRANT: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static BETWEEN_RENAME_LOCKS: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static AFTER_WINDOW_SNAPSHOT: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// Which hook an [`Armed`] guard disarms.
#[derive(Clone, Copy)]
enum Slot {
    BetweenOperations,
    MidGrant,
    BetweenRenameLocks,
    AfterWindowSnapshot,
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
            Slot::AfterWindowSnapshot => {
                AFTER_WINDOW_SNAPSHOT.with(|armed| *armed.borrow_mut() = None);
            }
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
