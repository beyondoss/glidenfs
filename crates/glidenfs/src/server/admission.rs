//! One guaranteed admission slot per listener. Remaining slots are shared.
//! The lock covers counter updates only, never thread creation or RPCs.
use std::{
    io,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Connections per listener that have not yet made an authenticated RPC.
/// They hold a thread and a descriptor, so they get their own small pool
/// (verify/isolation-design.md 3.3, M4): a flood of silent peers on one
/// export cannot fill the export's connection slots or any other export's.
pub(super) const PRE_AUTH: usize = 16;

/// A listener's pre-authentication count.
#[derive(Default)]
pub(super) struct PreAuth(AtomicUsize);

/// One pre-authentication connection. Dropped when it authenticates or ends.
pub(crate) struct PreAuthSlot<'a>(&'a AtomicUsize);

impl PreAuth {
    /// Refuse, rather than queue, once the pool is full.
    pub(super) fn acquire(&self) -> Option<PreAuthSlot<'_>> {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < PRE_AUTH).then_some(n + 1)
            })
            .ok()
            .map(|_| PreAuthSlot(&self.0))
    }
}

impl Drop for PreAuthSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) const PER_EXPORT: usize = 256;
const MAX_EXPORTS: usize = 256;
const TOTAL: usize = 512;

struct Counts {
    connected: Vec<usize>,
    free: usize,
}

pub(super) struct Pool(Mutex<Counts>);

pub(super) struct Permit<'a> {
    pool: &'a Pool,
    export: usize,
}

impl Pool {
    pub(super) fn new(exports: usize) -> io::Result<Self> {
        if !(1..=MAX_EXPORTS).contains(&exports) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected 1 to 256 exports",
            ));
        }
        Ok(Self(Mutex::new(Counts {
            connected: vec![0; exports],
            free: TOTAL - exports,
        })))
    }

    pub(super) fn acquire(&self, export: usize) -> Option<Permit<'_>> {
        let mut counts = self.0.lock().ok()?;
        let Counts { connected, free } = &mut *counts;
        let n = connected.get_mut(export)?;
        if *n >= PER_EXPORT {
            return None;
        }
        if *n > 0 {
            *free = free.checked_sub(1)?;
        }
        *n += 1;
        Some(Permit { pool: self, export })
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut counts = self.pool.0.lock().unwrap_or_else(|e| e.into_inner());
        // The first remaining connection always occupies the reservation,
        // regardless of which worker was first to connect or disconnect.
        if let Some(n) = counts.connected.get_mut(self.export) {
            *n -= 1;
            if *n != 0 {
                counts.free += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_pool_preserves_each_exports_first_slot() -> io::Result<()> {
        assert!(Pool::new(MAX_EXPORTS + 1).is_err());
        let pool = Pool::new(MAX_EXPORTS)?;
        let take = |export| {
            pool.acquire(export)
                .ok_or_else(|| io::Error::other("missing admission"))
        };
        let first = take(0)?;
        let rest = (1..PER_EXPORT)
            .map(|_| take(0))
            .collect::<io::Result<Vec<_>>>()?;
        assert!(pool.acquire(0).is_none());
        let pair = [take(1)?, take(1)?];
        assert!(pool.acquire(1).is_none());
        let other = (2..MAX_EXPORTS).map(take).collect::<io::Result<Vec<_>>>()?;
        assert!(pool.acquire(2).is_none());
        drop(first);
        let replacement = take(1)?;
        assert!(pool.acquire(0).is_none());
        drop((rest, pair, other, replacement));
        let counts = pool.0.lock().map_err(|_| io::Error::other("lock"))?;
        assert_eq!(counts.free, TOTAL - MAX_EXPORTS);
        assert!(counts.connected.iter().all(|n| *n == 0));
        Ok(())
    }

    #[test]
    fn silent_peers_fill_only_their_own_pre_auth_pool() {
        let (a, b) = (PreAuth::default(), PreAuth::default());
        let held: Vec<_> = (0..PRE_AUTH).filter_map(|_| a.acquire()).collect();
        assert_eq!(held.len(), PRE_AUTH);
        assert!(a.acquire().is_none());
        // Another export's pool is untouched.
        assert!(b.acquire().is_some());
        // An authenticated (dropped) slot is reusable at once.
        drop(held);
        assert!(a.acquire().is_some());
    }

    #[test]
    fn concurrent_reservations_and_cancelled_spawns_release_capacity() -> io::Result<()> {
        let pool = Pool::new(8)?;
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
            pool.0.lock().map_err(|_| io::Error::other("lock"))?.free,
            TOTAL - 8
        );
        Ok(())
    }
}
