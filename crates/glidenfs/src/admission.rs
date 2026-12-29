//! Caps on connections per source address and before authentication, and the
//! shape of the connection pool exports share. The locks cover counter updates
//! only, never thread creation or RPCs.
use crate::{
    pool::Shape,
    sync::{Rank, Ranked, lock},
};
use glidenfs_kernels::admission::{may_preauth_from, may_preauth_pool};
use std::{
    collections::HashMap,
    hash::Hash,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// A count per key, refusing at a cap the kernel decides. An entry exists
/// only while its key holds a slot, so the map never outgrows what it counts.
/// The lock covers counter updates only.
pub(crate) struct Counted<K> {
    allow: fn(usize) -> bool,
    held: Arc<Ranked<HashMap<K, usize>>>,
    /// Acquisitions refused because the key was at its cap, counted under
    /// `name`: the limit an operator would look at.
    name: &'static str,
    refused: crate::report::Counter,
}

/// One place held under a key. Dropped when the connection or context ends.
pub(crate) struct Slot<K: Hash + Eq> {
    held: Arc<Ranked<HashMap<K, usize>>>,
    key: K,
}

impl<K: Hash + Eq + Clone> Counted<K> {
    /// `allow` is the kernel's decision for a key already holding `n`.
    pub(crate) fn new(name: &'static str, allow: fn(usize) -> bool) -> Self {
        Self {
            name,
            allow,
            held: Arc::new(Ranked::new(Rank::Shared, HashMap::new())),
            refused: crate::report::Counter::new(),
        }
    }

    /// Refuse, rather than queue, once the key is at its cap. A poisoned
    /// table refuses too, and `lock` reports it: a panic already stops the
    /// server.
    pub(crate) fn acquire(&self, key: &K) -> Option<Slot<K>> {
        let refused = {
            let mut held = lock(&self.held).ok()?;
            let n = held.get(key).copied().unwrap_or(0);
            if (self.allow)(n) {
                held.insert(key.clone(), n.saturating_add(1));
                return Some(Slot {
                    held: Arc::clone(&self.held),
                    key: key.clone(),
                });
            }
            n
        };
        // A report may block on stderr: not under the lock.
        self.refused
            .bump(self.name, &format_args!("{refused} held"));
        None
    }
}

impl<K: Hash + Eq> Drop for Slot<K> {
    fn drop(&mut self) {
        // A poisoned table stays poisoned: `lock` reports it, and every later
        // acquire refuses.
        let Ok(mut held) = lock(&self.held) else {
            return;
        };
        if let Some(n) = held.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                held.remove(&self.key);
            }
        }
    }
}

/// The connections each source address holds on one listener.
pub(super) type Sources = Counted<IpAddr>;

pub(super) fn sources() -> Sources {
    Counted::new(
        "source_connections_refused",
        glidenfs_kernels::admission::may_connect,
    )
}

/// Connections per listener that have not yet made an authenticated RPC.
/// They hold a thread and a descriptor, so they get their own small pool
/// (verify/isolation-design.md 3.3, M4): a flood of silent peers on one
/// export cannot fill the export's connection slots or any other export's.
/// One source address holds at most `PRE_AUTH_PER_SOURCE` of the pool, taken
/// first, so it can never fill the pool for everyone else.
pub(super) struct PreAuth {
    in_pool: Arc<AtomicUsize>,
    /// Attempts refused because the whole pool was full.
    full: &'static str,
    refused: crate::report::Counter,
    sources: Counted<IpAddr>,
}

impl Default for PreAuth {
    fn default() -> Self {
        Self::named("pre_auth_pool_refused", "pre_auth_source_refused")
    }
}

/// One pre-authentication connection. Dropped when it authenticates or ends.
pub(crate) struct PreAuthSlot {
    in_pool: Arc<AtomicUsize>,
    _source: Slot<IpAddr>,
}

impl PreAuth {
    /// An empty pool whose refusals are counted under these names.
    pub(super) fn named(full: &'static str, source: &'static str) -> Self {
        Self {
            in_pool: Arc::default(),
            full,
            refused: crate::report::Counter::new(),
            sources: Counted::new(source, may_preauth_from),
        }
    }

    /// Refuse, rather than queue, once the source or the pool is full. The
    /// source's own cap is taken first: a refused source never touches the pool.
    pub(super) fn acquire(&self, ip: IpAddr) -> Option<PreAuthSlot> {
        let source = self.sources.acquire(&ip)?;
        self.in_pool
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                may_preauth_pool(n).then_some(n.saturating_add(1))
            })
            .map_err(|n| {
                self.refused.bump(self.full, &format_args!("{n} held"));
            })
            .ok()?;
        Some(PreAuthSlot {
            in_pool: Arc::clone(&self.in_pool),
            _source: source,
        })
    }
}

impl Drop for PreAuthSlot {
    fn drop(&mut self) {
        self.in_pool.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Connections one volume may hold.
pub(super) const PER_EXPORT: usize = glidenfs_kernels::descriptors::VOLUME_CONNECTIONS;

/// Connections only a volume that holds none may take: enough for the fore
/// channel, back channel and a spare of 64 volumes.
const CONNECTION_RESERVE: usize = 192;

/// The pool of connections all volumes draw on, of `total`.
pub(super) fn connections(total: usize) -> Shape {
    Shape {
        name: "connections_refused",
        total,
        ceiling: PER_EXPORT,
        reserve: CONNECTION_RESERVE.min(total / 4),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use glidenfs_kernels::admission::{PRE_AUTH_PER_SOURCE, PRE_AUTH_POOL};

    fn ip(n: usize) -> IpAddr {
        IpAddr::from([10, 0, 0, u8::try_from(n).unwrap_or(255)])
    }

    #[test]
    fn silent_peers_fill_only_their_own_pre_auth_pool() {
        let (a, b) = (PreAuth::default(), PreAuth::default());
        // Enough addresses, each at its cap, fill the pool.
        let held: Vec<_> = (0..PRE_AUTH_POOL)
            .filter_map(|i| a.acquire(ip(i / PRE_AUTH_PER_SOURCE)))
            .collect();
        assert_eq!(held.len(), PRE_AUTH_POOL);
        assert!(a.acquire(ip(200)).is_none());
        assert_eq!(a.refused.get(), 1, "the full pool is counted");
        assert_eq!(b.refused.get(), 0);
        // Another export's pool is untouched.
        assert!(b.acquire(ip(200)).is_some());
        // An authenticated (dropped) slot is reusable at once.
        drop(held);
        assert!(a.acquire(ip(200)).is_some());
    }

    #[test]
    fn one_source_cannot_fill_the_pre_auth_pool() {
        let pool = PreAuth::default();
        let held: Vec<_> = (0..PRE_AUTH_POOL)
            .filter_map(|_| pool.acquire(ip(1)))
            .collect();
        assert_eq!(held.len(), PRE_AUTH_PER_SOURCE);
        assert_eq!(
            pool.sources.refused.get(),
            (PRE_AUTH_POOL - PRE_AUTH_PER_SOURCE) as u64,
            "every source-cap refusal is counted"
        );
        // Each limit reports under its own name (audit 7b3490ae finding 18).
        let before = crate::report::reported();
        let one = Counted::new("some_limit_refused", |held| held == 0);
        let _held = one.acquire(&ip(9));
        assert!(one.acquire(&ip(9)).is_none());
        assert_eq!(
            crate::report::reports_since(before),
            ["some_limit_refused=1: 1 held"]
        );
        assert!(pool.acquire(ip(2)).is_some());

        // Fail loud: a table whose holder panicked refuses every new
        // connection, and each refusal and each lost release is reported.
        let poisoned = Counted::new("pre_auth_source_refused", may_preauth_from);
        let table = Arc::clone(&poisoned.held);
        let slot = poisoned.acquire(&ip(3));
        assert!(slot.is_some());
        assert!(
            std::thread::spawn(move || {
                let _held = table.lock();
                std::panic::resume_unwind(Box::new("poison the admission table"));
            })
            .join()
            .is_err()
        );
        let before = crate::report::reported();
        assert!(poisoned.acquire(&ip(3)).is_none());
        assert_eq!(crate::report::reported(), before + 1, "refusal reported");
        drop(slot);
        assert_eq!(crate::report::reported(), before + 2, "lost slot reported");

        // Unit: the poisoned table and the pool counter meet only in
        // `PreAuth`, and no wire client can poison a lock. Fail loud (an
        // operational property, no RFC text): a pre-authentication attempt
        // refused for a poisoned source table is reported and holds no pool
        // place, so refusals cannot drain the pool; the place held before the
        // poison is returned when its connection ends.
        let pool = PreAuth::default();
        let held = pool.acquire(ip(1));
        assert!(held.is_some());
        assert_eq!(pool.in_pool.load(Ordering::Acquire), 1);
        let table = Arc::clone(&pool.sources.held);
        assert!(
            std::thread::spawn(move || {
                let _held = table.lock();
                std::panic::resume_unwind(Box::new("poison the source table"));
            })
            .join()
            .is_err()
        );
        let before = crate::report::reported();
        for n in 1..=PRE_AUTH_POOL + 1 {
            assert!(pool.acquire(ip(2)).is_none(), "refusal {n}");
        }
        assert_eq!(
            crate::report::reported(),
            before + PRE_AUTH_POOL + 1,
            "every refusal is reported"
        );
        assert_eq!(pool.in_pool.load(Ordering::Acquire), 1, "no place leaked");
        drop(held);
        assert_eq!(pool.in_pool.load(Ordering::Acquire), 0, "place returned");
    }
}
