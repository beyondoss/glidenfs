//! Courtesy clients (RFC 8881 §8.3, §8.4.3). A client whose lease lapsed
//! while it held state keeps it until another client's request conflicts
//! with it, the hold time runs out, or the pool of courtesy clients needs
//! room. The decisions are `glidenfs_kernels::courtesy`; this keeps the table
//! they act on and never decides anything itself.
//!
//! The table also remembers what each client lost: a stateid revoked by a
//! conflict stays here, so the client's next SEQUENCE reports it
//! (SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED) and operations on it fail with
//! NFS4ERR_EXPIRED until FREE_STATEID acknowledges the loss.
//!
//! In memory only. A server restart discards it and recovery goes through
//! grace and reclaim as for any other client, except that a client whose
//! state a conflict took has already lost its reclaim authority, durably, in
//! the grace book (`Grant::forfeit`).
use super::*;
use crate::pool::{Permit, Shape, Share};
use glidenfs_kernels::courtesy::{Action, Event, Standing, oldest, step};
use std::time::{Duration, Instant};

/// Courtesy clients per process, and the most one export may hold. Each is
/// state a live client of the export could have held anyway; the cap bounds
/// how long a dead one keeps the export's room, never the live clients.
pub(super) const SHAPE: Shape = Shape {
    name: "courtesy_refused",
    total: 4096,
    ceiling: 1024,
    min_floor: 16,
};

struct Held {
    /// Seconds after the table was made at which the lease lapsed.
    since: u64,
    /// This client's unit of the courtesy pool, returned on drop.
    _permit: Permit,
}

#[derive(Default)]
struct Inner {
    held: HashMap<ClientId, Held>,
    /// Stateids revoked from a client and not yet freed by it.
    revoked: HashMap<ClientId, HashSet<Other>>,
}

/// Lock order: rank 6 with `reclaimed` (volume.rs). Only pool counts are
/// taken under it.
pub(super) struct Table {
    /// Seconds are counted from here, the kernel's clock.
    base: Instant,
    share: Share,
    /// Whether `inner.revoked` has an entry. Every stateid decode asks, so
    /// the common answer, no, costs one load and no lock.
    losses: AtomicBool,
    /// Whether `inner.held` has an entry: some client's state may be taken
    /// by the next conflicting request, which must then forfeit it first.
    occupied: AtomicBool,
    inner: Mutex<Inner>,
}

/// Who to discard after a scan, and when the next one is due.
pub(crate) struct Settled {
    pub(crate) discard: Vec<ClientId>,
    pub(crate) next: Option<Instant>,
}

impl Table {
    pub(super) fn new(share: Share) -> Self {
        Self {
            base: Instant::now(),
            share,
            losses: AtomicBool::new(false),
            occupied: AtomicBool::new(false),
            inner: Mutex::default(),
        }
    }

    fn secs(&self, t: Instant) -> u64 {
        t.saturating_duration_since(self.base).as_secs()
    }

    fn standing(inner: &Inner, client: ClientId) -> Standing {
        inner
            .held
            .get(&client)
            .map_or(Standing::Active, |h| Standing::Courtesy { since: h.since })
    }

    fn publish_occupied(&self, inner: &Inner) {
        self.occupied
            .store(!inner.held.is_empty(), Ordering::Release);
    }

    /// Whether any client is a courtesy client now. One load, no lock.
    pub(super) fn occupied(&self) -> bool {
        self.occupied.load(Ordering::Acquire)
    }

    /// Whether `client` is a courtesy client now.
    pub(super) fn holds(&self, client: ClientId) -> Result<bool> {
        Ok(lock(&self.inner)?.held.contains_key(&client))
    }

    /// Leases lapsed, oldest first: each client in `lapsed` holds state.
    /// Returns who to discard: a client the pool had no room for, and the
    /// oldest courtesy client when a newer one needs its room.
    pub(crate) fn lapse(&self, lapsed: &[(ClientId, Instant)]) -> Result<Vec<ClientId>> {
        let mut inner = lock(&self.inner)?;
        let mut discard = Vec::new();
        for &(client, at) in lapsed {
            if inner.held.contains_key(&client) {
                continue;
            }
            let at = self.secs(at);
            let mut permit = self.share.acquire();
            if permit.is_none() {
                // Existing clients first, so a tie expires the older entry.
                let order: Vec<(ClientId, u64)> =
                    inner.held.iter().map(|(&c, h)| (c, h.since)).collect();
                let mut sinces: Vec<u64> = order.iter().map(|&(_, s)| s).collect();
                sinces.push(at);
                if let Some(victim) = oldest(&sinces).and_then(|i| order.get(i)) {
                    inner.held.remove(&victim.0);
                    discard.push(victim.0);
                    permit = self.share.acquire();
                }
            }
            let room = permit.is_some();
            let out = step(Standing::Active, Event::Lapse { at, room }, at);
            match (out.action, permit) {
                (Action::Keep, Some(_permit)) => {
                    inner.held.insert(client, Held { since: at, _permit });
                }
                _ => discard.push(client),
            }
        }
        self.publish_occupied(&inner);
        Ok(discard)
    }

    /// The periodic scan: expire courtesy clients past the hold time.
    pub(crate) fn age(&self, now: Instant) -> Result<Settled> {
        let inner = lock(&self.inner)?;
        let secs = self.secs(now);
        let mut settled = Settled {
            discard: Vec::new(),
            next: None,
        };
        for (&client, held) in &inner.held {
            let out = step(Standing::Courtesy { since: held.since }, Event::Tick, secs);
            if out.action == Action::Discard {
                settled.discard.push(client);
            } else {
                let due = self.base
                    + Duration::from_secs(held.since)
                    + Duration::from_secs(glidenfs_kernels::courtesy::MAX_HOLD);
                settled.next = Some(settled.next.map_or(due, |n: Instant| n.min(due)));
            }
        }
        Ok(settled)
    }

    /// A SEQUENCE succeeded for `client`: back to service, nothing dropped.
    pub(crate) fn resume(&self, client: ClientId) -> Result<bool> {
        let mut inner = lock(&self.inner)?;
        let out = step(Self::standing(&inner, client), Event::Renewed, 0);
        let resumed = out.action == Action::Resume;
        if resumed {
            inner.held.remove(&client);
            self.publish_occupied(&inner);
        }
        Ok(resumed)
    }

    /// Whether `holder`'s state gives way to another client's conflicting
    /// request (§8.4.3). False for a client with a current lease.
    pub(super) fn yields(&self, holder: ClientId) -> Result<bool> {
        let inner = lock(&self.inner)?;
        let out = step(Self::standing(&inner, holder), Event::Conflict, 0);
        Ok(out.action == Action::Revoke)
    }

    /// Remember stateids taken from `client` by a conflict.
    pub(super) fn revoke(
        &self,
        client: ClientId,
        others: impl IntoIterator<Item = Other>,
    ) -> Result<()> {
        let mut inner = lock(&self.inner)?;
        inner.revoked.entry(client).or_default().extend(others);
        self.losses.store(true, Ordering::Release);
        Ok(())
    }

    /// Whether `other` was revoked from `client` and not yet freed.
    pub(super) fn revoked(&self, client: ClientId, other: Other) -> Result<bool> {
        if !self.losses.load(Ordering::Acquire) {
            return Ok(false);
        }
        Ok(lock(&self.inner)?
            .revoked
            .get(&client)
            .is_some_and(|set| set.contains(&other)))
    }

    /// FREE_STATEID of a revoked stateid acknowledges the loss (§18.38).
    pub(super) fn acknowledge(&self, client: ClientId, other: Other) -> Result<bool> {
        let mut inner = lock(&self.inner)?;
        let Some(set) = inner.revoked.get_mut(&client) else {
            return Ok(false);
        };
        let found = set.remove(&other);
        if set.is_empty() {
            inner.revoked.remove(&client);
            self.losses
                .store(!inner.revoked.is_empty(), Ordering::Release);
        }
        Ok(found)
    }

    /// SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED: the client lost some state to
    /// a conflict and has not freed all of it (§18.46.3).
    pub(crate) fn some_revoked(&self, client: ClientId) -> Result<bool> {
        if !self.losses.load(Ordering::Acquire) {
            return Ok(false);
        }
        Ok(lock(&self.inner)?.revoked.contains_key(&client))
    }

    /// Clients that are gone take their courtesy slot and losses with them.
    pub(super) fn retire(&self, retired: impl Fn(ClientId) -> bool) -> Result<()> {
        let mut inner = lock(&self.inner)?;
        inner.held.retain(|&c, _| !retired(c));
        self.publish_occupied(&inner);
        inner.revoked.retain(|&c, _| !retired(c));
        self.losses
            .store(!inner.revoked.is_empty(), Ordering::Release);
        Ok(())
    }
}

impl Volume {
    /// See [`Table::lapse`].
    pub(crate) fn courtesy_lapse(&self, lapsed: &[(ClientId, Instant)]) -> Result<Vec<ClientId>> {
        self.courtesy.lapse(lapsed)
    }
    /// See [`Table::age`].
    pub(crate) fn courtesy_age(&self, now: Instant) -> Result<Settled> {
        self.courtesy.age(now)
    }
    /// See [`Table::resume`]. True when the client was a courtesy client.
    pub(crate) fn courtesy_resume(&self, client: ClientId) -> Result<bool> {
        self.courtesy.resume(client)
    }
    /// See [`Table::holds`].
    pub(crate) fn courtesy_holds(&self, client: ClientId) -> Result<bool> {
        self.courtesy.holds(client)
    }
    /// See [`Table::some_revoked`].
    pub(crate) fn some_state_revoked(&self, client: ClientId) -> Result<bool> {
        self.courtesy.some_revoked(client)
    }
}
