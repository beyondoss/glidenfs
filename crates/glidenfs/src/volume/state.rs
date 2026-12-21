//! The opaque identity survives upgrades. Its serial describes one version
//! of the open or lock state (RFC 8881 §§8.2.2–3).
use super::*;
use crate::status::{BAD_STATE, DELAY, EXPIRED, INVAL, OLD_STATEID};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Other(pub(super) [u8; 12]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StateId {
    pub(super) seq: u32,
    pub(super) other: Other,
}
impl StateId {
    // RFC 8881 8.2.4: an "other" is never reused within a client ID. The
    // volume hands out one 64-bit counter value per allocation, so no two
    // opens or lock owners of this volume instance ever share one. The boot
    // nonce keeps a restarted instance's values apart from the last one's.
    pub(super) fn new(boot: [u8; 4], counter: u64) -> Result<Self> {
        // All-ones is reserved (RFC 8881 8.2.3) and the counter starts at 1.
        if counter == 0 || counter == u64::MAX {
            return Err(DELAY);
        }
        let mut other = [0; 12];
        other[..4].copy_from_slice(&boot);
        other[4..].copy_from_slice(&counter.to_be_bytes());
        Ok(Self {
            seq: 1,
            other: Other(other),
        })
    }
    pub(crate) fn decode(x: &mut Input<'_>) -> Result<Self> {
        Ok(Self {
            seq: x.word()?,
            other: Other(x.fixed()?),
        })
    }
    pub(super) fn encode(self, out: &mut Output) {
        out.word(self.seq);
        out.0.extend_from_slice(&self.other.0);
    }
    pub(super) fn next(self) -> Self {
        Self {
            seq: self.seq.wrapping_add(1).max(1),
            ..self
        }
    }
    pub(super) fn check(self, current: Self) -> Result<()> {
        if self.other != current.other {
            return Err(BAD_STATE);
        }
        match self.seq {
            0 => Ok(()),
            n if n == current.seq => Ok(()),
            n if current.seq.wrapping_sub(n) < 1 << 31 => Err(OLD_STATEID),
            _ => Err(BAD_STATE),
        }
    }
}

// Record which access and deny masks were granted. A downgrade can retain a
// union of earlier grants but cannot split a single READ|WRITE grant.
#[derive(Clone, Copy, Default)]
pub(super) struct Grants {
    access: u8,
    deny: u8,
}
impl Grants {
    pub(super) fn add(&mut self, access: u32, deny: u32) {
        self.access |= 1 << access;
        self.deny |= 1 << deny;
    }
    fn retain(masks: u8, requested: u32) -> Result<u8> {
        let mut keep = 0;
        let mut union = 0;
        for mask in 0..=3 {
            if masks & (1 << mask) != 0 && mask & !requested == 0 {
                keep |= 1 << mask;
                union |= mask;
            }
        }
        if union == requested {
            Ok(keep)
        } else {
            Err(INVAL)
        }
    }
    fn downgrade(self, access: u32, deny: u32) -> Result<Self> {
        Ok(Self {
            access: Self::retain(self.access, access)?,
            deny: Self::retain(self.deny, deny)?,
        })
    }
}
impl Volume {
    pub(super) fn fresh_stateid(&self) -> Result<StateId> {
        // `fetch_update` stops at u64::MAX: a wrapped counter would reuse ids.
        let counter = self
            .stateids
            .fetch_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |n| n.checked_add(1),
            )
            // discard: an exhausted counter: DELAY is the whole cause
            .or(Err(DELAY))?
            + 1;
        StateId::new(self.boot, counter)
    }
}
impl Files<'_> {
    /// The stateid an operation names: the special current stateid stands for
    /// the one the COMPOUND last produced (RFC 8881 §16.2.3.1.2). Refused as
    /// EXPIRED when a conflict revoked it from this client and the client has
    /// not freed it (RFC 8881 §8.4.3).
    pub(super) fn resolve(&self, id: StateId, exact: bool) -> Result<StateId> {
        let id = self.resolve_unrevoked(id, exact)?;
        if self.volume.courtesy.revoked(self.client, id.other)? {
            return Err(EXPIRED);
        }
        Ok(id)
    }

    /// What to answer when a lookup under a table lock finds no state for
    /// `other`. A conflicting request may have revoked it after `resolve`
    /// looked: it records the loss before it removes the state, under that
    /// lock, so the loss shows here and the answer is EXPIRED (§8.4.3).
    pub(super) fn missing(&self, other: Other) -> Status {
        match self.volume.courtesy.revoked(self.client, other) {
            Ok(true) => EXPIRED,
            Ok(false) => BAD_STATE,
            Err(status) => status,
        }
    }

    /// `resolve` without the revocation check: FREE_STATEID acknowledges a
    /// revoked stateid, so it has to name one.
    pub(super) fn resolve_unrevoked(&self, id: StateId, exact: bool) -> Result<StateId> {
        if id.seq == 1 && id.other.0 == [0; 12] {
            let current = self.state.ok_or(BAD_STATE)?;
            return Ok(if exact {
                current
            } else {
                StateId { seq: 0, ..current }
            });
        }
        Ok(id)
    }

    pub(super) fn downgrade(
        &mut self,
        args: &args::DowngradeArgs,
        out: &mut Output,
        budget: crate::nfs::Budget,
    ) -> Result<()> {
        let id = self.resolve(args.stateid, true)?;
        let access = args.access & !0xff00;
        let deny = args.deny;
        if !(1..=3).contains(&access) || deny > 3 {
            return Err(INVAL);
        }
        let node = self.stateid_node()?;
        let mut opens = lock(&self.volume.opens)?;
        let open = opens.get(&id.other).ok_or_else(|| self.missing(id.other))?;
        if open.client != self.client || !Arc::ptr_eq(&node, &open.node) {
            return Err(BAD_STATE);
        }
        id.check(open.id)?;
        let remaining = open.grants.downgrade(access, deny)?;
        budget.check(16)?;
        let replacement = if open.access != access {
            let compatible = opens
                .values()
                .find(|o| Arc::ptr_eq(&o.node, &node) && o.access == access)
                .map(|o| &o.fd);
            Some(self.volume.data_slots.retain(
                reopen(&node, access)?,
                compatible,
                Some(&open.fd),
            )?)
        } else {
            None
        };
        let open = opens.get_mut(&id.other).ok_or(BAD_STATE)?;
        if let Some(fd) = replacement {
            open.fd = fd;
        }
        open.grants = remaining;
        open.access = access;
        open.deny = deny;
        open.id = open.id.next();
        self.state = Some(open.id);
        open.id.encode(out);
        Ok(())
    }

    /// `ids` is TEST_STATEID's stateid list, a whole number of stateids.
    pub(super) fn test_stateids(&self, ids: &[u8], out: &mut Output) -> Result<()> {
        let count = u32::try_from(ids.len() / 16).ok().ok_or(BAD_XDR)?;
        let mut ids = Input(ids);
        let opens = lock(&self.volume.opens)?;
        let locks = lock(&self.volume.locks)?;
        out.word(count);
        for _ in 0..count {
            let id = StateId::decode(&mut ids)?;
            if self.volume.courtesy.revoked(self.client, id.other)? {
                out.word(EXPIRED.0);
                continue;
            }
            let current = opens
                .get(&id.other)
                .filter(|o| o.client == self.client)
                .map(|o| o.id)
                .or_else(|| locks.iter().find_map(|o| o.matching(self.client, id.other)));
            let status = current
                .ok_or(BAD_STATE)
                .and_then(|current| id.check(current));
            out.word(status.err().map_or(0, |e| e.0));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{BAD_STATE, DELAY, OLD_STATEID};
    #[test]
    fn serial_wrap_skips_zero() {
        let last = StateId {
            seq: u32::MAX,
            other: Other([7; 12]),
        };
        let next = last.next();
        assert_eq!(next.seq, 1);
        assert_eq!(last.check(next), Err(OLD_STATEID));
        assert_eq!(next.check(last), Err(BAD_STATE));
        assert_eq!(StateId { seq: 0, ..last }.check(last), Ok(()));
    }
    // RFC 8881 8.2.3: the all-zero and all-ones `other` are reserved, so a
    // stateid counter that would reach them (zero) or wrap (u64::MAX) is
    // refused with DELAY and never mints one. Kept as a unit test: the 64-bit
    // counter cannot be driven to its limit over the wire. The distinct and
    // never-special rows (LK-62) run in
    // `nfs::tests::volume::state::lk_62_other_values_are_distinct_and_never_special`.
    #[test]
    fn a_stateid_counter_at_its_limits_is_refused() {
        assert_eq!(StateId::new([0; 4], 0), Err(DELAY));
        assert_eq!(StateId::new([0xff; 4], u64::MAX), Err(DELAY));
    }
    #[test]
    fn downgrade_cannot_split_or_restore_grants() -> Result<()> {
        let mut single = Grants::default();
        single.add(3, 0);
        assert!(single.downgrade(1, 0).is_err());
        let mut combined = Grants::default();
        combined.add(1, 0);
        combined.add(2, 2);
        let read = combined.downgrade(1, 0)?;
        assert!(read.downgrade(3, 2).is_err());
        Ok(())
    }
}
