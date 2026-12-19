//! The opaque identity survives upgrades. Its serial describes one version
//! of the open or lock state (RFC 8881 §§8.2.2–3).
use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Other(pub(super) [u8; 12]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StateId {
    pub(super) seq: u32,
    pub(super) other: Other,
}
impl StateId {
    pub(super) fn new() -> Result<Self> {
        let other = random()?;
        if other == [0; 12] || other == [0xff; 12] {
            return Err(DELAY);
        }
        Ok(Self {
            seq: 1,
            other: Other(other),
        })
    }
    pub(super) fn decode(x: &mut Input<'_>) -> Result<Self> {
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
            n if current.seq.wrapping_sub(n) < 1 << 31 => Err(Status(10024)),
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
impl Files<'_> {
    pub(super) fn stateid(&self, x: &mut Input<'_>, exact: bool) -> Result<StateId> {
        let id = StateId::decode(x)?;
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
        x: &mut Input<'_>,
        out: &mut Output,
        budget: crate::nfs::Budget,
    ) -> Result<()> {
        let id = self.stateid(x, true)?;
        x.word()?;
        let access = x.word()? & !0xff00;
        let deny = x.word()?;
        if !(1..=3).contains(&access) || deny > 3 {
            return Err(INVAL);
        }
        let node = self.node()?;
        let mut opens = lock(&self.volume.opens)?;
        let open = opens.get(&id.other).ok_or(BAD_STATE)?;
        if open.client != self.client || !Arc::ptr_eq(&node, &open.node) {
            return Err(BAD_STATE);
        }
        id.check(open.id)?;
        let remaining = open.grants.downgrade(access, deny)?;
        budget.check(x, 16)?;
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

    pub(super) fn test_stateids(&self, x: &mut Input<'_>, out: &mut Output) -> Result<()> {
        let count = x.word()?;
        let mut ids = Input(x.take((count as usize).checked_mul(16).ok_or(BAD_XDR)?)?);
        let opens = lock(&self.volume.opens)?;
        let locks = lock(&self.volume.locks)?;
        out.word(count);
        for _ in 0..count {
            let id = StateId::decode(&mut ids)?;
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
    #[test]
    fn serial_wrap_skips_zero() {
        let last = StateId {
            seq: u32::MAX,
            other: Other([7; 12]),
        };
        let next = last.next();
        assert_eq!(next.seq, 1);
        assert_eq!(last.check(next), Err(Status(10024)));
        assert_eq!(next.check(last), Err(BAD_STATE));
        assert_eq!(StateId { seq: 0, ..last }.check(last), Ok(()));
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
