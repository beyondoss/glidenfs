//! One guaranteed admission slot per listener. Remaining slots are shared.
//! The lock covers counter updates only, never thread creation or RPCs.
use crate::pool::Shape;
use glidenfs_kernels::admission::may_connect;
use std::{
    collections::HashMap,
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

/// Connections one export may hold, and the process-wide pool they share.
pub(super) const PER_EXPORT: usize = 256;

/// The shape of the connection pool: each export may always open its fore
/// channel, back channel and one spare, however full the process is.
pub(super) const CONNECTIONS: Shape = Shape {
    total: 512,
    ceiling: PER_EXPORT,
    min_floor: 2,
};

#[cfg(test)]
mod tests {
    use super::*;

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
}
