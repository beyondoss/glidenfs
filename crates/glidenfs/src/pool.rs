//! One rule for every machine-wide pool the volumes share
//! (verify/isolation-design.md 3.3, M4). The decision is
//! [`glidenfs_kernels::budget`]; this only keeps the counts. Connections,
//! writeback permits and volumes' descriptors each draw on a [`Pool`]: no
//! volume has a share of it, none exceeds its ceiling, the last units go only
//! to a volume holding nothing, and a request beyond either is refused, never
//! queued.
use crate::sync::{Rank, Ranked};
use glidenfs_kernels::budget;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// How much a pool holds.
#[derive(Clone, Copy)]
pub(crate) struct Shape {
    /// Names the pool in its refusal count.
    pub(crate) name: &'static str,
    /// Units in the whole process.
    pub(crate) total: usize,
    /// Most one volume may hold.
    pub(crate) ceiling: usize,
    /// Units only a volume that holds nothing takes.
    pub(crate) reserve: usize,
}

pub(crate) struct Pool {
    /// Units nobody holds. Every change of it and of a holder's count is made
    /// under this lock.
    free: Ranked<usize>,
    /// Requests refused because the volume or the process was at its cap.
    refused: crate::report::Counter,
    shape: Shape,
}

/// One volume's handle on a pool: what it holds of it.
#[derive(Clone)]
pub(crate) struct Share {
    pool: Arc<Pool>,
    held: Arc<AtomicUsize>,
}

/// One unit held. Dropped, it returns to the pool.
pub(crate) struct Permit(Share);

impl Pool {
    pub(crate) fn new(shape: Shape) -> Arc<Self> {
        Arc::new(Self {
            free: Ranked::new(Rank::Shared, shape.total),
            refused: crate::report::Counter::new(),
            shape,
        })
    }

    /// The handle of a volume, which holds nothing yet.
    pub(crate) fn share(self: &Arc<Self>) -> Share {
        Share {
            pool: Arc::clone(self),
            held: Arc::default(),
        }
    }

    /// Units nobody holds now.
    #[cfg(test)]
    pub(crate) fn free(&self) -> usize {
        self.free.lock().map_or(0, |free| *free)
    }
}

impl Share {
    /// Refuse, never queue. A poisoned pool refuses too: `lock` poisoning
    /// means a panic was reported.
    pub(crate) fn acquire(&self) -> Option<Permit> {
        let held = {
            let mut free = self.pool.free.lock().ok()?;
            let held = self.held.load(Ordering::Relaxed);
            let shape = self.pool.shape;
            if budget::acquire(held, shape.ceiling, *free, shape.reserve) {
                *free = free.saturating_sub(1);
                self.held.store(held.saturating_add(1), Ordering::Relaxed);
                return Some(Permit(self.clone()));
            }
            held
        };
        // Every volume shares this lock, and a report may block on stderr: it
        // is made after the lock is released.
        self.pool
            .refused
            .bump(self.pool.shape.name, &format_args!("{held} held"));
        None
    }

    /// Units this volume holds now.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }

    /// A pool of one volume, for fixtures that serve nothing else.
    #[cfg(test)]
    pub(crate) fn solo(shape: Shape) -> Self {
        Pool::new(shape).share()
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let Ok(mut free) = self.0.pool.free.lock() else {
            return;
        };
        *free = free.saturating_add(1);
        let held = self.0.held.load(Ordering::Relaxed);
        self.0.held.store(held.saturating_sub(1), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T4.3 (M4): volumes that take all they can leave the reserve, so a
    /// volume holding nothing still gets a unit, and no volume passes its
    /// ceiling. A unit test: 512 live connections would be needed over the
    /// wire, and the decision itself is the proven `budget` kernel.
    #[test]
    fn a_full_pool_still_serves_a_volume_that_holds_nothing() {
        let pool = Pool::new(Shape {
            name: "small_refused",
            total: 20,
            ceiling: 8,
            reserve: 4,
        });
        let hogs: Vec<_> = (0..3).map(|_| pool.share()).collect();
        let held: Vec<_> = hogs
            .iter()
            .flat_map(|hog| std::iter::from_fn(|| hog.acquire()))
            .collect();
        // The third holds nothing and takes one of the reserve, no more.
        assert_eq!((held.len(), pool.free()), (17, 3));
        assert_eq!(hogs.iter().map(Share::held).collect::<Vec<_>>(), [8, 8, 1]);
        let late = pool.share();
        let first = late.acquire();
        assert!(first.is_some(), "a holder of nothing");
        assert!(late.acquire().is_none(), "the reserve is not for a second");
        drop((held, first));
        assert_eq!(pool.free(), 20);
        assert_eq!(late.held(), 0);
    }
}
