//! Room for one more unconfirmed client record (RFC 8881 18.35.4). An
//! unconfirmed record has no state and SHOULD be dropped when not confirmed
//! within a lease, so a full table drops one instead of refusing every later
//! owner. Whose record goes is `glidenfs_kernels::principal::pending_victim`:
//! the oldest record of the principal holding the most. One principal's flood
//! therefore never evicts a record of a principal that holds fewer.
use super::*;
use glidenfs_kernels::principal::pending_victim;

impl Registry {
    /// Make room for one more unconfirmed record.
    pub(super) fn make_room(&mut self) -> Result<()> {
        // One entry per distinct principal: how many unconfirmed records it holds.
        let mut holders: Vec<(&Principal, usize)> = Vec::new();
        let mut total = 0;
        for c in self.clients.values().filter(|c| !c.confirmed) {
            total += 1;
            match holders
                .iter_mut()
                .find(|(held, _)| same_principal(held, &c.principal))
            {
                Some((_, count)) => *count += 1,
                None => holders.push((&c.principal, 1)),
            }
        }
        let counts: Vec<usize> = holders.iter().map(|(_, count)| *count).collect();
        let Some(largest) = pending_victim(&counts, total) else {
            return Ok(());
        };
        let victim = holders.get(largest).ok_or(SERVERFAULT)?.0.clone();
        // The victim holds at least one, so a missing record is a bug: fail loud.
        let id = self.oldest_pending(&victim)?.ok_or(SERVERFAULT)?;
        self.clients.remove(&id);
        Ok(())
    }

    /// The unconfirmed record of `principal` that was renewed longest ago.
    fn oldest_pending(&self, principal: &Principal) -> Result<Option<ClientId>> {
        let mut oldest = None;
        for (&id, c) in self
            .clients
            .iter()
            .filter(|(_, c)| !c.confirmed && same_principal(&c.principal, principal))
        {
            let at = *lock(&c.last_renewal)?;
            if oldest.is_none_or(|(_, first)| at < first) {
                oldest = Some((id, at));
            }
        }
        Ok(oldest.map(|(id, _)| id))
    }
}
