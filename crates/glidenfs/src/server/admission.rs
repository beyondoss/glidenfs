//! One guaranteed admission slot per listener. Remaining slots are shared.
//! The lock covers counter updates only, never thread creation or RPCs.
use glidenfs_kernels::{admission::may_connect, budget};
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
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

/// The connections each source address holds on one Kerberos listener. The
/// kernel ([`may_connect`]) decides; this only keeps the counts. An entry
/// exists only while its address holds a connection, so the map never holds
/// more entries than the listener has connections.
#[derive(Default)]
pub(super) struct Sources(Mutex<HashMap<IpAddr, usize>>);

/// One connection held by a source address. Dropped when the connection ends.
pub(crate) struct SourceSlot<'a> {
    sources: &'a Sources,
    ip: IpAddr,
}

impl Sources {
    /// Refuse, rather than queue, once the address is at its cap. A
    /// poisoned table refuses too: a panic already stops the server.
    pub(super) fn acquire(&self, ip: IpAddr) -> Option<SourceSlot<'_>> {
        let mut held = self.0.lock().ok()?;
        let n = held.get(&ip).copied().unwrap_or(0);
        if !may_connect(n) {
            return None;
        }
        held.insert(ip, n + 1);
        Some(SourceSlot { sources: self, ip })
    }
}

impl Drop for SourceSlot<'_> {
    fn drop(&mut self) {
        let Ok(mut held) = self.sources.0.lock() else {
            return;
        };
        if let Some(n) = held.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                held.remove(&self.ip);
            }
        }
    }
}

pub(super) const PER_EXPORT: usize = 256;
const MAX_EXPORTS: usize = 256;
const TOTAL: usize = 512;

struct Counts {
    connected: Vec<usize>,
    /// Units no export's floor covers (see `glidenfs_kernels::budget`).
    shared: usize,
}

pub(super) struct Pool {
    counts: Mutex<Counts>,
    /// Connections each export may always open: its fore channel, back
    /// channel and one spare, however full the process is.
    floor: usize,
}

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
        let floor = (TOTAL / exports).clamp(2, PER_EXPORT);
        // Refuse to start rather than starve an export later.
        if !budget::floors_fit(exports, floor, TOTAL) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "export connection floors exceed the process total",
            ));
        }
        Ok(Self {
            counts: Mutex::new(Counts {
                connected: vec![0; exports],
                shared: TOTAL - exports * floor,
            }),
            floor,
        })
    }

    /// Refuse, never queue, and never take another export's floor.
    pub(super) fn acquire(&self, export: usize) -> Option<Permit<'_>> {
        let mut counts = self.counts.lock().ok()?;
        let Counts { connected, shared } = &mut *counts;
        let n = connected.get_mut(export)?;
        if !budget::acquire(*n, self.floor, PER_EXPORT, *shared) {
            return None;
        }
        if *n >= self.floor {
            *shared = shared.checked_sub(1)?;
        }
        *n += 1;
        Some(Permit { pool: self, export })
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let Ok(mut counts) = crate::session::lock(&self.pool.counts) else {
            return;
        };
        let Counts { connected, shared } = &mut *counts;
        if let Some(n) = connected.get_mut(self.export) {
            *n -= 1;
            // A unit above the floor goes back to the shared remainder.
            if *n >= self.pool.floor {
                *shared += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T4.3 (M4): neighbours that fill their share cannot take an export's
    /// floor, whichever order they arrive in.
    #[test]
    fn a_full_process_leaves_every_export_its_floor() -> io::Result<()> {
        fn take(pool: &Pool, export: usize) -> io::Result<Permit<'_>> {
            pool.acquire(export)
                .ok_or_else(|| io::Error::other("missing admission"))
        }
        for exports in [1, 3, 12, 200, MAX_EXPORTS] {
            let pool = Pool::new(exports)?;
            // Every export but the last takes all it can get.
            let mut held = Vec::new();
            for export in 0..exports - 1 {
                while let Some(permit) = pool.acquire(export) {
                    held.push(permit);
                }
            }
            assert!(held.len() <= TOTAL, "{exports} exports");
            // The last export still opens its floor (fore, back, spare).
            let last = exports - 1;
            let floor = (TOTAL / exports).clamp(2, PER_EXPORT);
            let own = (0..floor)
                .map(|_| take(&pool, last))
                .collect::<io::Result<Vec<_>>>()?;
            assert_eq!(own.len(), floor);
            drop((held, own));
            let counts = pool.counts.lock().map_err(|_| io::Error::other("lock"))?;
            assert_eq!(counts.shared, TOTAL - exports * floor);
            assert!(counts.connected.iter().all(|n| *n == 0));
        }
        Ok(())
    }

    #[test]
    fn no_export_exceeds_its_ceiling_and_a_released_slot_is_reusable() -> io::Result<()> {
        let pool = Pool::new(1)?;
        let held: Vec<_> = (0..PER_EXPORT).filter_map(|_| pool.acquire(0)).collect();
        assert_eq!(held.len(), PER_EXPORT);
        assert!(pool.acquire(0).is_none());
        drop(held);
        assert!(pool.acquire(0).is_some());
        assert!(Pool::new(0).is_err() && Pool::new(MAX_EXPORTS + 1).is_err());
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

    /// T2.4 (M4): one source address stops at the kernel's cap, another
    /// address is unaffected, and a closed connection frees its place.
    #[test]
    fn one_source_cannot_hold_more_than_its_cap_on_a_kerberos_listener() {
        use glidenfs_kernels::admission::CONNECTIONS_PER_SOURCE;
        let (a, b) = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]));
        let sources = Sources::default();
        let mut held: Vec<_> = (0..CONNECTIONS_PER_SOURCE)
            .filter_map(|_| sources.acquire(a))
            .collect();
        assert_eq!(held.len(), CONNECTIONS_PER_SOURCE);
        assert!(sources.acquire(a).is_none());
        assert!(sources.acquire(b).is_some());
        held.pop();
        assert!(sources.acquire(a).is_some());
        drop(held);
        let empty = sources.0.lock().map(|m| m.len());
        assert_eq!(empty.ok(), Some(0));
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
            pool.counts
                .lock()
                .map_err(|_| io::Error::other("lock"))?
                .shared,
            TOTAL - 8 * pool.floor
        );
        Ok(())
    }
}
