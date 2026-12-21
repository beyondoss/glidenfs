//! One rule for every process-wide pool shared by exports
//! (verify/isolation-design.md 3.3, M4). The decision is
//! [`glidenfs_kernels::budget`]; this only keeps the counts. Connections,
//! writeback permits and lock-owner memory all draw on a [`Pool`] of their
//! own shape: each export keeps a floor no neighbour can take, none exceeds
//! its ceiling, and a request beyond either is refused, never queued.
use crate::sync::lock;
use glidenfs_kernels::budget;
use std::{io, sync::Arc, sync::Mutex};

// Test seam: runs on this thread when a permit has just returned to the pool.
#[cfg(test)]
thread_local! {
    pub(crate) static RELEASED: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Most exports one process serves.
const MAX_EXPORTS: usize = 256;

/// How much a pool holds and how it is divided.
#[derive(Clone, Copy)]
pub(crate) struct Shape {
    /// Names the pool in its refusal count.
    pub(crate) name: &'static str,
    /// Units in the whole process.
    pub(crate) total: usize,
    /// Most one export may hold.
    pub(crate) ceiling: usize,
    /// Least an export's floor may be, however many exports share the pool.
    pub(crate) min_floor: usize,
}

struct Counts {
    held: Vec<usize>,
    /// Units no export's floor covers (see `glidenfs_kernels::budget`).
    shared: usize,
}

pub(crate) struct Pool {
    counts: Mutex<Counts>,
    /// Requests refused because the export or the process was at its cap.
    refused: crate::report::Counter,
    name: &'static str,
    ceiling: usize,
    /// Units each export may always take, whatever the others hold.
    floor: usize,
}

/// One unit held by an export. Dropped, it returns to the pool.
pub(crate) struct Permit {
    pool: Arc<Pool>,
    export: usize,
}

/// One export's handle on a pool.
#[derive(Clone)]
pub(crate) struct Share {
    pool: Arc<Pool>,
    export: usize,
}

impl Pool {
    pub(crate) fn new(shape: Shape, exports: usize) -> io::Result<Arc<Self>> {
        if !(1..=MAX_EXPORTS).contains(&exports) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected 1 to 256 exports",
            ));
        }
        let floor = Self::floor(shape, exports);
        // Refuse to start rather than starve an export later.
        if !budget::floors_fit(exports, floor, shape.total) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "export floors exceed the process total",
            ));
        }
        Ok(Self::build(shape, exports))
    }

    /// Units each export may always take, whatever the others hold.
    fn floor(shape: Shape, exports: usize) -> usize {
        (shape.total / exports).clamp(shape.min_floor, shape.ceiling)
    }

    fn build(shape: Shape, exports: usize) -> Arc<Self> {
        let floor = Self::floor(shape, exports);
        Arc::new(Self {
            counts: Mutex::new(Counts {
                held: vec![0; exports],
                shared: shape.total.saturating_sub(exports * floor),
            }),
            refused: crate::report::Counter::new(),
            name: shape.name,
            ceiling: shape.ceiling,
            floor,
        })
    }

    /// One export's handle, or `None` for an export the pool was not sized for.
    pub(crate) fn share(self: &Arc<Self>, export: usize) -> Option<Share> {
        let known = lock(&self.counts).ok()?.held.get(export).is_some();
        known.then(|| Share {
            pool: Arc::clone(self),
            export,
        })
    }

    /// Refuse, never queue, and never take another export's floor. A
    /// poisoned table refuses too: a panic already stops the server.
    pub(crate) fn acquire(self: &Arc<Self>, export: usize) -> Option<Permit> {
        let refused = {
            let mut counts = lock(&self.counts).ok()?;
            let Counts { held, shared } = &mut *counts;
            let n = held.get_mut(export)?;
            if budget::acquire(*n, self.floor, self.ceiling, *shared) {
                *shared = budget::shared_after_acquire(*n, self.floor, *shared);
                *n += 1;
                return Some(Permit {
                    pool: Arc::clone(self),
                    export,
                });
            }
            *n
        };
        // Every export shares this lock, and a report may block on stderr: it
        // is made after the lock is released.
        self.refused
            .bump(self.name, &format_args!("export {export} holds {refused}"));
        None
    }
}

impl Share {
    /// Refusals this pool has counted.
    #[cfg(test)]
    pub(crate) fn refused(&self) -> u64 {
        self.pool.refused.get()
    }

    pub(crate) fn acquire(&self) -> Option<Permit> {
        self.pool.acquire(self.export)
    }

    /// Units this export holds now.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        lock(&self.pool.counts)
            .ok()
            .and_then(|counts| counts.held.get(self.export).copied())
            .unwrap_or(0)
    }

    /// A pool of one export, for fixtures that serve nothing else.
    #[cfg(test)]
    pub(crate) fn solo(shape: Shape) -> Self {
        Self {
            pool: Pool::build(shape, 1),
            export: 0,
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        // A poisoned table stays poisoned: every later acquire refuses.
        let Ok(mut counts) = lock(&self.pool.counts) else {
            return;
        };
        let Counts { held, shared } = &mut *counts;
        if let Some(n) = held.get_mut(self.export) {
            *shared = budget::shared_after_release(*n, self.pool.floor, *shared);
            *n -= 1;
        }
        #[cfg(test)]
        RELEASED.with(|hook| {
            if let Some(hook) = hook.borrow().as_ref() {
                hook();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const CONNECTIONS: Shape = Shape {
        name: "connections_refused",
        total: 512,
        ceiling: 256,
        min_floor: 2,
    };

    fn take(pool: &Arc<Pool>, export: usize) -> io::Result<Permit> {
        pool.acquire(export)
            .ok_or_else(|| io::Error::other("missing permit"))
    }

    /// T4.3 (M4): neighbours that fill their share cannot take an export's
    /// floor, whichever order they arrive in. The last row is two exports,
    /// one of them hammering: the hammerer stops at what the floors leave it
    /// (`hammer` holds) and the other still gets its floor.
    // Kept as a unit test: per-export connection arithmetic over a 512-unit pool; a wire test would need 512 live sockets, and the decision itself is the proven `budget` kernel.
    #[test]
    fn a_full_process_leaves_every_export_its_floor() -> io::Result<()> {
        let small = Shape {
            name: "small_refused",
            total: 10,
            ceiling: 10,
            min_floor: 1,
        };
        let mut cases = vec![(small, 2, Some(5))];
        cases.extend(
            [1, 3, 12, 200, MAX_EXPORTS]
                .into_iter()
                .map(|exports| (CONNECTIONS, exports, None)),
        );
        for (shape, exports, hammer) in cases {
            let pool = Pool::new(shape, exports)?;
            // Every export but the last takes all it can get.
            let mut held = Vec::new();
            for export in 0..exports - 1 {
                held.extend(std::iter::from_fn(|| pool.acquire(export)));
            }
            assert!(held.len() <= shape.total, "{exports} exports");
            if let Some(hammer) = hammer {
                assert_eq!(held.len(), hammer);
            }
            // The last export still opens its floor (fore, back, spare).
            let last = exports - 1;
            let floor = (shape.total / exports).clamp(shape.min_floor, shape.ceiling);
            let own = (0..floor)
                .map(|_| take(&pool, last))
                .collect::<io::Result<Vec<_>>>()?;
            assert_eq!(own.len(), floor);
            drop((held, own));
            let counts = crate::sync::lock_io(&pool.counts)?;
            assert_eq!(counts.shared, shape.total - exports * floor);
            assert!(counts.held.iter().all(|n| *n == 0));
        }
        Ok(())
    }

    // Kept as a unit test: per-export connection arithmetic over a 512-unit pool; a wire test would need 512 live sockets, and the decision itself is the proven `budget` kernel.
    #[test]
    fn no_export_exceeds_its_ceiling_and_a_released_slot_is_reusable() -> io::Result<()> {
        let shape = CONNECTIONS;
        let pool = Pool::new(shape, 1)?;
        let held: Vec<_> = (0..shape.ceiling).filter_map(|_| pool.acquire(0)).collect();
        assert_eq!(held.len(), shape.ceiling);
        let before = pool.refused.get();
        assert!(pool.acquire(0).is_none());
        assert_eq!(pool.refused.get(), before + 1, "a cap refusal is counted");
        drop(held);
        assert!(pool.acquire(0).is_some());
        assert!(Pool::new(shape, 0).is_err() && Pool::new(shape, MAX_EXPORTS + 1).is_err());
        Ok(())
    }

    // Kept as a unit test: per-export connection arithmetic over a 512-unit pool; a wire test would need 512 live sockets, and the decision itself is the proven `budget` kernel.
    #[test]
    fn concurrent_reservations_and_cancelled_spawns_release_capacity() -> io::Result<()> {
        let pool = Pool::new(CONNECTIONS, 8)?;
        let ready = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for i in 0..8 {
                let (pool, ready) = (&pool, &ready);
                scope.spawn(move || {
                    let permits: Vec<_> = (0..64).filter_map(|_| pool.acquire(i)).collect();
                    ready.wait();
                    let full = pool.acquire(i).is_none();
                    ready.wait();
                    assert_eq!(permits.len(), 64);
                    assert!(full);
                    // A failed thread spawn drops the closure without running it.
                    let cancelled = move || drop(permits);
                    drop(cancelled);
                });
            }
        });
        assert_eq!(
            crate::sync::lock_io(&pool.counts)?.shared,
            CONNECTIONS.total - 8 * pool.floor
        );
        Ok(())
    }
}
