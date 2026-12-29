//! The one lock policy and the one lock order. A leaf: it imports only other
//! leaves.
//!
//! Every lock of the server is a [`Ranked`] or a [`RankedRw`] at a [`Rank`].
//! A thread that holds one takes only locks of a higher rank, and never the
//! locks of two volumes. Test and fixture builds check both at every
//! acquisition; a release build checks nothing.
use crate::{
    report::{die, report},
    status::SERVERFAULT,
    xdr::Result,
};
use std::{
    io,
    ops::{Deref, DerefMut},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        TryLockError,
    },
    time::Duration,
};

/// Where a lock stands, outermost first: the list of ARCHITECTURE.md, "Lock
/// order".
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Rank {
    /// A listener's accept callback (`rpc/event.rs`), which adds connections.
    Accept,
    /// `Ownership::gate`.
    OwnersGate,
    /// One owner's log (a value of `Ownership::applying`).
    OwnerLog,
    /// A volume's write-out of its own pages (`dirty.rs`).
    WriteOut,
    /// The map `Ownership::applying`.
    OwnerApplying,
    /// `Ownership::store`.
    OwnerStore,
    /// The copy of the grants plain requests look at (`owner/looks.rs`).
    OwnerView,
    /// `Ownership::table`.
    OwnerTable,
    /// One shard of the requests noted on that copy.
    OwnerNoted,
    /// The known folders of files (`owner/parents.rs`).
    OwnerParents,
    /// Where each owner reached a file (`owner/parents.rs`).
    OwnerReached,
    /// `Core::state`.
    State,
    /// `Backchannels::table`.
    Backchannels,
    /// One session's `Backchannel::routes`.
    Routes,
    /// A connection's outbox.
    Outbox,
    /// A volume's own lock under which nothing of a volume is locked: at most
    /// a [`Self::Shared`] one.
    Leaf,
    /// A lock every volume shares. Nothing is locked under it, and it belongs
    /// to no volume.
    Shared,
}

/// A mutex with its place in the order.
pub(crate) struct Ranked<T> {
    lock: Mutex<T>,
    place: check::Place,
    /// Every volume depends on it: see [`Ranked::vital`].
    vital: bool,
}

/// A reader-writer lock with its place in the order.
pub(crate) struct RankedRw<T> {
    lock: RwLock<T>,
    place: check::Place,
}

/// A held lock: the standard guard, and its entry among what this thread holds.
pub(crate) struct Held<G> {
    guard: G,
    token: check::Token,
}

impl<G: Deref> Deref for Held<G> {
    type Target = G::Target;
    fn deref(&self) -> &G::Target {
        &self.guard
    }
}

impl<G: DerefMut> DerefMut for Held<G> {
    fn deref_mut(&mut self) -> &mut G::Target {
        &mut self.guard
    }
}

/// A lock whose holder panicked. Its guard is not kept: what it guards is
/// never looked at again.
#[derive(Debug)]
pub(crate) struct Poisoned;

impl Poisoned {
    fn of<G>(_: PoisonError<G>) -> Self {
        Self
    }
}

impl std::fmt::Display for Poisoned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a lock holder panicked")
    }
}

/// Why [`Ranked::try_lock`] has no guard.
pub(crate) enum Untaken {
    Busy,
    Poisoned(Poisoned),
}

fn held<G>(
    result: std::result::Result<G, PoisonError<G>>,
    token: check::Token,
) -> std::result::Result<Held<G>, Poisoned> {
    let guard = result.map_err(Poisoned::of)?;
    Ok(Held { guard, token })
}

impl<T> Ranked<T> {
    pub(crate) fn new(rank: Rank, value: T) -> Self {
        Self {
            lock: Mutex::new(value),
            place: check::Place::new(rank),
            vital: false,
        }
    }

    /// A lock without which no volume is served: one whose holder panicked
    /// ends the process, since every later use of it would be skipped with no
    /// one told.
    pub(crate) fn vital(rank: Rank, value: T) -> Self {
        Self {
            vital: true,
            ..Self::new(rank, value)
        }
    }

    fn lost(&self, poisoned: Poisoned) -> Poisoned {
        if self.vital {
            die(&"a lock every volume needs was held through a panic");
        }
        poisoned
    }

    pub(crate) fn lock(&self) -> std::result::Result<Held<MutexGuard<'_, T>>, Poisoned> {
        let token = self.place.take();
        held(self.lock.lock(), token).map_err(|e| self.lost(e))
    }

    /// The guard of a lock every volume needs, for a caller that has nothing
    /// to answer without it: a poisoned one ends the process.
    pub(crate) fn lock_or_die(&self) -> Held<MutexGuard<'_, T>> {
        self.lock()
            .unwrap_or_else(|_| die(&"a lock every volume needs was held through a panic"))
    }

    pub(crate) fn try_lock(&self) -> std::result::Result<Held<MutexGuard<'_, T>>, Untaken> {
        let guard = match self.lock.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return Err(Untaken::Busy),
            Err(TryLockError::Poisoned(e)) => {
                return Err(Untaken::Poisoned(self.lost(Poisoned::of(e))));
            }
        };
        Ok(Held {
            guard,
            token: self.place.take(),
        })
    }
}

impl<T> RankedRw<T> {
    pub(crate) fn new(rank: Rank, value: T) -> Self {
        Self {
            lock: RwLock::new(value),
            place: check::Place::new(rank),
        }
    }

    pub(crate) fn read(&self) -> std::result::Result<Held<RwLockReadGuard<'_, T>>, Poisoned> {
        let token = self.place.take();
        held(self.lock.read(), token)
    }

    pub(crate) fn write(&self) -> std::result::Result<Held<RwLockWriteGuard<'_, T>>, Poisoned> {
        let token = self.place.take();
        held(self.lock.write(), token)
    }
}

impl<'a, T> Held<MutexGuard<'a, T>> {
    /// [`Condvar::wait_timeout`], with whether it timed out. The lock keeps
    /// its place while the thread waits. `None`: a holder panicked.
    pub(crate) fn wait_timeout(self, changed: &Condvar, wait: Duration) -> Option<(Self, bool)> {
        let Self { guard, token } = self;
        match changed.wait_timeout(guard, wait) {
            Ok((guard, timed)) => Some((Self { guard, token }, timed.timed_out())),
            Err(e) => {
                poisoned(&e);
                None
            }
        }
    }
}

/// What [`lock`] takes.
pub(crate) trait Lockable {
    type Guard<'a>
    where
        Self: 'a;
    fn acquire(&self) -> std::result::Result<Self::Guard<'_>, Poisoned>;
}

impl<T> Lockable for Ranked<T> {
    type Guard<'a>
        = Held<MutexGuard<'a, T>>
    where
        T: 'a;
    fn acquire(&self) -> std::result::Result<Self::Guard<'_>, Poisoned> {
        self.lock()
    }
}

impl<T> Lockable for Mutex<T> {
    type Guard<'a>
        = MutexGuard<'a, T>
    where
        T: 'a;
    fn acquire(&self) -> std::result::Result<Self::Guard<'_>, Poisoned> {
        self.lock().map_err(Poisoned::of)
    }
}

impl<L: Lockable> Lockable for Arc<L> {
    type Guard<'a>
        = L::Guard<'a>
    where
        L: 'a;
    fn acquire(&self) -> std::result::Result<Self::Guard<'_>, Poisoned> {
        (**self).acquire()
    }
}

/// Lock policy, one for the whole crate: a poisoned mutex means a holder
/// panicked with its invariants half-updated, so nothing may continue on that
/// state. Report it on stderr and fail the request with SERVERFAULT (RFC 8881
/// §15.1.1.4); the panic itself fenced the volume (`fence.rs`). Never recover
/// with `into_inner`. Code that cannot return a status (a `Drop`) calls this
/// and returns, leaving the poisoned state alone: every later `lock` of it
/// fails the same way.
pub(crate) fn lock<L: Lockable>(m: &L) -> Result<L::Guard<'_>> {
    m.acquire().map_err(|e| {
        poisoned(&e);
        SERVERFAULT
    })
}

/// `lock` for code that answers with an `io::Error`, not a status.
pub(crate) fn lock_io<L: Lockable>(m: &L) -> io::Result<L::Guard<'_>> {
    m.acquire().map_err(|e| {
        poisoned(&e);
        io::Error::other("a lock holder panicked")
    })
}

/// Report a poisoned lock met by code that does not take it through [`lock`].
pub(crate) fn poisoned(e: &impl std::fmt::Display) {
    report(format_args!("poisoned lock, failing closed: {e}"));
}

/// Say that this thread serves the volume named `volume` until the answer is
/// dropped: its locks belong to that volume.
pub(crate) use check::serving;

/// The order, watched.
#[cfg(any(test, feature = "fixture"))]
mod check {
    use super::Rank;
    use crate::report::report;
    use std::{
        cell::{Cell, RefCell},
        marker::PhantomData,
        sync::atomic::{AtomicUsize, Ordering},
    };

    /// No volume.
    const NONE: usize = 0;

    thread_local! {
        /// The locks this thread holds: rank and volume.
        static HELD: RefCell<Vec<(Rank, usize)>> = const { RefCell::new(Vec::new()) };
        /// The volume whose request this thread runs.
        static SERVING: Cell<usize> = const { Cell::new(NONE) };
    }

    /// A lock's rank, and the volume that first took it.
    pub(super) struct Place {
        rank: Rank,
        volume: AtomicUsize,
    }

    /// One entry of [`HELD`], removed when dropped. A guard stays on its
    /// thread, and so does this.
    pub(super) struct Token {
        entry: (Rank, usize),
        thread: PhantomData<*const ()>,
    }

    impl Place {
        pub(super) fn new(rank: Rank) -> Self {
            Self {
                rank,
                volume: AtomicUsize::new(NONE),
            }
        }

        /// Note that this thread takes the lock. A wrong order is reported
        /// and unwinds: the request's fence then ends its volume, so the test
        /// that ran it fails.
        pub(super) fn take(&self) -> Token {
            let serving = SERVING.get();
            let volume = if self.rank == Rank::Shared {
                NONE
            } else {
                let first = self.volume.compare_exchange(
                    NONE,
                    serving,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
                first.map_or_else(|owner| owner, |_| serving)
            };
            let wrong = HELD.with_borrow(|held| wrong(held, serving, (self.rank, volume)));
            if let Some(wrong) = wrong {
                report(format_args!("lock order: {wrong}"));
                if !std::thread::panicking() {
                    std::panic::resume_unwind(Box::new(wrong));
                }
            }
            let entry = (self.rank, volume);
            HELD.with_borrow_mut(|held| held.push(entry));
            Token {
                entry,
                thread: PhantomData,
            }
        }
    }

    fn wrong(held: &[(Rank, usize)], serving: usize, next: (Rank, usize)) -> Option<String> {
        let (rank, volume) = next;
        if let Some((above, _)) = held.iter().find(|(above, _)| *above >= rank) {
            return Some(format!("{rank:?} taken while {above:?} is held"));
        }
        let mut others = held.iter().map(|(_, other)| *other).chain([serving]);
        (volume != NONE && others.any(|other| other != NONE && other != volume))
            .then(|| format!("{rank:?} of a second volume"))
    }

    impl Drop for Token {
        fn drop(&mut self) {
            HELD.with_borrow_mut(|held| {
                if let Some(at) = held.iter().rposition(|entry| *entry == self.entry) {
                    held.swap_remove(at);
                }
            });
        }
    }

    /// Restores what the thread served before.
    pub(crate) struct Serving(usize);

    pub(crate) fn serving(volume: usize) -> Serving {
        Serving(SERVING.replace(volume))
    }

    impl Drop for Serving {
        fn drop(&mut self) {
            SERVING.set(self.0);
        }
    }
}

#[cfg(not(any(test, feature = "fixture")))]
mod check {
    use super::Rank;

    pub(super) struct Place;
    pub(super) struct Token;

    impl Place {
        pub(super) fn new(_rank: Rank) -> Self {
            Self
        }

        pub(super) fn take(&self) -> Token {
            Token
        }
    }

    pub(crate) struct Serving;

    pub(crate) fn serving(_volume: usize) -> Serving {
        Serving
    }
}

#[cfg(test)]
mod tests;
