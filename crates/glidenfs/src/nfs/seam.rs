//! Test seam: run a closure between two operations of the next COMPOUND on
//! this thread, so a test can do what the host can do mid-COMPOUND (move a
//! directory out of the export between PUTFH and the operation after it).
//! Compiled for tests only; same thread-local arm/disarm pattern as
//! `volume::durable::fault`.
use std::cell::RefCell;

type Hook = Box<dyn FnOnce()>;

thread_local! {
    static ARMED: RefCell<Option<(u32, Hook)>> = const { RefCell::new(None) };
}

/// Disarms the calling thread's hook when dropped.
#[must_use]
pub(crate) struct Armed;

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.with(|armed| *armed.borrow_mut() = None);
    }
}

/// Run `hook` once, after operation `after` (0-based, SEQUENCE is 0) of the
/// next COMPOUND on this thread succeeded and before the next one runs.
pub(crate) fn arm(after: u32, hook: impl FnOnce() + 'static) -> Armed {
    ARMED.with(|armed| *armed.borrow_mut() = Some((after, Box::new(hook))));
    Armed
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
