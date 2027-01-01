//! Every wait of a thread has a name: an operator reads it in the metrics of a
//! program's call, and one that lasts is said in the log. What blocks takes a
//! [`Named`], so a wait without one does not compile.
use crate::{fuse::On, log};
use std::{
    cell::Cell,
    sync::{
        Mutex, MutexGuard, TryLockError,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

/// A wait this long is said.
const LONG: Duration = Duration::from_secs(30);

thread_local! {
    /// Where the request this thread has says what it waits on.
    static AT: Cell<Option<&'static AtomicU8>> = const { Cell::new(None) };
}

/// This thread has a program's request until the value is dropped.
pub(crate) struct Serving(Option<&'static AtomicU8>);

pub(crate) fn serving(at: Option<&'static AtomicU8>) -> Serving {
    Serving(AT.replace(at))
}

impl Drop for Serving {
    fn drop(&mut self) {
        AT.set(self.0);
    }
}

/// A wait under way, by name.
pub(crate) struct Named {
    on: On,
    /// What was said before it.
    before: u8,
    since: Instant,
    told: bool,
}

/// Wait on `on` until the value is dropped. A wait inside another says its own
/// name until it ends.
#[must_use]
pub(crate) fn on(on: On) -> Named {
    let before = AT
        .get()
        .map_or(0, |at| at.swap(on as u8, Ordering::Relaxed));
    Named {
        on,
        before,
        since: Instant::now(),
        told: false,
    }
}

impl Named {
    /// The same wait, now on `on`.
    pub(crate) fn becomes(&mut self, on: On) {
        self.on = on;
        if let Some(at) = AT.get() {
            at.store(on as u8, Ordering::Relaxed);
        }
    }

    pub(crate) fn sleep(&mut self, pause: Duration) {
        std::thread::sleep(pause);
        self.look();
    }

    /// The client's own threads have no request to be looked at by: a long
    /// wait of theirs is said here.
    pub(crate) fn look(&mut self) {
        if AT.get().is_none() && !self.told && self.since.elapsed() >= LONG {
            self.told = true;
            log(format_args!(
                "waits_long: the client itself has waited {}s on {}",
                self.since.elapsed().as_secs(),
                self.on.name()
            ));
        }
    }
}

impl Drop for Named {
    fn drop(&mut self) {
        if let Some(at) = AT.get() {
            at.store(self.before, Ordering::Relaxed);
        } else if self.told {
            log(format_args!(
                "waits_long: the client itself waited {}s on {}, and no longer",
                self.since.elapsed().as_secs(),
                self.on.name()
            ));
        }
    }
}

/// `mutex`, waited for under the name `named` if another has it.
pub(crate) fn lock<'a, T>(mutex: &'a Mutex<T>, named: On) -> MutexGuard<'a, T> {
    match mutex.try_lock() {
        Ok(held) => held,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        Err(TryLockError::WouldBlock) => {
            let _waits = on(named);
            crate::sync::lock(mutex)
        }
    }
}
