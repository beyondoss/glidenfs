//! RFC 8881 §§8.3, 8.4.3. One renewable lease across all a client's sessions.
use super::*;
use crate::status::BAD_SESSION;
use std::collections::HashSet;
use std::time::{Duration, Instant};

pub(crate) const LEASE_SECONDS: u32 = 90;

/// A test's lease in seconds, 0 for the real one. Only the `fixture` feature
/// can set it, so a release build always leases for [`LEASE_SECONDS`].
#[cfg(feature = "fixture")]
static FIXTURE_LEASE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Shorten the lease of every export in this process, so a wire test can
/// outlive one in seconds. Zero restores [`LEASE_SECONDS`]. Fixture builds only.
#[cfg(feature = "fixture")]
pub fn set_fixture_lease_seconds(seconds: u32) {
    FIXTURE_LEASE.store(seconds, std::sync::atomic::Ordering::Release);
}

/// The lease in force (RFC 8881 §8.3).
pub(crate) fn lease() -> Duration {
    #[cfg(feature = "fixture")]
    {
        let short = FIXTURE_LEASE.load(std::sync::atomic::Ordering::Acquire);
        if short != 0 {
            return Duration::from_secs(u64::from(short));
        }
    }
    Duration::from_secs(u64::from(LEASE_SECONDS))
}

// The registry owns exactly one reference. Only admission, under the
// registry mutex, can create another. Pins outlive session destruction.
pub(crate) struct Pin {
    last: Arc<Mutex<Instant>>,
    accepted: bool,
}

impl Pin {
    pub(crate) fn accept(&mut self) {
        self.accepted = true;
    }
    fn renew(&mut self, now: Instant) {
        if self.accepted {
            let Ok(mut last) = super::lock(&self.last) else {
                return;
            };
            *last = now.max(*last);
            self.accepted = false;
        }
    }
    #[cfg(test)]
    pub(super) fn finish(mut self, now: Instant) {
        self.renew(now);
    }
}

impl Drop for Pin {
    fn drop(&mut self) {
        self.renew(Instant::now());
    }
}

impl Client {
    pub(super) fn pinned(&self) -> bool {
        Arc::strong_count(&self.last_renewal) != 1
    }
}

impl Registry {
    pub(super) fn deadline(&mut self, now: Instant) {
        let due = now + lease();
        self.next_expiry = Some(self.next_expiry.map_or(due, |next| next.min(due)));
    }

    pub(super) fn expire(&mut self, volume: &Volume, now: Instant) -> Result<()> {
        // An operation can span the deadline. Only re-examine those late
        // clients until a pin drops or the next independent lease comes due.
        if self.next_expiry.is_none_or(|next| now < next)
            && self
                .overdue
                .iter()
                .all(|id| self.clients.get(id).is_some_and(Client::pinned))
        {
            return Ok(());
        }
        // A failed withdrawal must leave the scan due. This also covers
        // scans triggered solely by a previously pinned overdue client.
        self.next_expiry = Some(now);
        self.overdue.clear();
        let mut lapsed = Vec::new();
        let mut next = None;
        for (&id, c) in &self.clients {
            // A final pin writes its renewal *before* releasing its reference.
            // Never sample last_renewal before checking for in-flight calls.
            let active = c.pinned();
            let due = *lock(&c.last_renewal)? + lease();
            if due <= now {
                if active {
                    self.overdue.push(id);
                } else {
                    lapsed.push((id, due));
                }
            } else {
                next = Some(next.map_or(due, |t: Instant| t.min(due)));
            }
        }
        let (expired, kept) = self.settle(volume, lapsed, now)?;
        next = [next, kept].into_iter().flatten().min();
        self.discard(volume, expired)?;
        self.next_expiry = next;
        Ok(())
    }

    /// RFC 8881 §8.3, §8.4.3. A lapsed client that holds state stays a
    /// courtesy client (`glidenfs_kernels::courtesy`); any other lapsed
    /// client, and any courtesy client past its hold time or its pool slot,
    /// is expired. Returns those to expire and when courtesy next ends.
    fn settle(
        &self,
        volume: &Volume,
        lapsed: Vec<(ClientId, Instant)>,
        now: Instant,
    ) -> Result<(HashSet<ClientId>, Option<Instant>)> {
        let mut expired = HashSet::new();
        let mut keep = Vec::new();
        for (id, due) in lapsed {
            let stateful = self.clients.get(&id).is_some_and(|c| c.confirmed)
                && (volume.courtesy_holds(id)? || volume.has_state(id)?);
            if stateful {
                keep.push((id, due));
            } else {
                expired.insert(id);
            }
        }
        // Oldest first, so a full pool expires the client that lapsed first.
        keep.sort_by_key(|&(_, due)| due);
        expired.extend(volume.courtesy_lapse(&keep)?);
        let aged = volume.courtesy_age(now)?;
        expired.extend(aged.discard);
        Ok((expired, aged.next))
    }

    fn discard(&mut self, volume: &Volume, mut expired: HashSet<ClientId>) -> Result<()> {
        if !expired.is_empty() {
            volume.withdraw(|id| expired.contains(&id))?;
            // Invalidate first. A later metadata error during handle cleanup
            // must never resurrect a client whose locks have been removed.
            self.sessions.retain(|_, s| !expired.contains(&s.client));
            expired.retain(|id| self.clients.remove(id).is_some_and(|c| c.confirmed));
            if !expired.is_empty() {
                volume.release_clients(|id| expired.contains(&id))?;
            }
        }
        Ok(())
    }
}

impl Sessions {
    /// A courtesy client's SEQUENCE succeeded: its lease runs again, so the
    /// next scan may be due before the courtesy hold time ends.
    pub(crate) fn rearm(&self, now: Instant) -> Result<()> {
        lock(&self.table)?.deadline(now);
        Ok(())
    }
    pub(crate) fn expire(&self, volume: &Volume, now: Instant) -> Result<()> {
        lock(&self.table)?.expire(volume, now)
    }
    pub(crate) fn admit(&self, id: SessionId, volume: &Volume) -> Result<(Arc<Session>, Pin)> {
        let mut table = lock(&self.table)?;
        table.expire(volume, Instant::now())?;
        let session = table.sessions.get(&id).ok_or(BAD_SESSION)?;
        let client = table.clients.get(&session.client).ok_or(BAD_SESSION)?;
        let pin = Pin {
            last: Arc::clone(&client.last_renewal),
            accepted: false,
        };
        Ok((Arc::clone(session), pin))
    }
}
