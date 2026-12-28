//! A grant asked back and still held says why, long before the server calls
//! its owner overdue: nothing else tells which of the things a give back waits
//! for never came.
use super::Talk;
use crate::{log, owner::Owner};
use glidenfs_kernels::ownership::{
    GrantId, Millis,
    holder::{Held, Holder},
    overlaps,
};

/// Said this often in a lease, from this long after it was asked back.
const SAID_IN_A_LEASE: u64 = 3;

impl Talk {
    pub(super) fn say_late(&mut self, owner: &Owner, now: Millis) {
        let out = self.on.applies_out;
        let releasing = &self.releasing;
        let said = &mut self.late;
        owner.holder(|h| {
            said.retain(|number, _| h.grants.iter().any(|g| g.number == *number));
            let every = h.lease.0 / SAID_IN_A_LEASE;
            for grant in &h.grants {
                let Some(since) = grant.recalled else {
                    continue;
                };
                let last = said.get(&grant.number).copied().unwrap_or(since);
                if now.0.saturating_sub(last.0) < every {
                    continue;
                }
                said.insert(grant.number, now);
                log(format_args!(
                    "lent: grant {} still held {} ms after it was asked back: {}, {out} changes on the wire, releasing {releasing:?}",
                    grant.number.0,
                    now.0.saturating_sub(since.0),
                    why(h, grant, now),
                ));
            }
        });
    }
}

/// Everything a give back waits for, as it stands.
fn why(h: &Holder, grant: &Held, now: Millis) -> String {
    let number: GrantId = grant.number;
    let under: Vec<u64> = h
        .crossings
        .iter()
        .filter(|c| c.names.iter().any(|name| overlaps(name, &grant.node)))
        .map(|c| c.id.0)
        .collect();
    format!(
        "drained {} opens {} unsent {} adopted {} lent {} ms ago, requests at the server under it {under:?}, locks {}, log base/applied/written {}/{}/{}, lost {}",
        grant.drained,
        grant.opens,
        h.entries.iter().filter(|e| e.number == number).count(),
        grant.adopted,
        now.0.saturating_sub(grant.lent_at.0),
        h.locks.iter().filter(|l| l.number == number).count(),
        h.base.0,
        h.applied.0,
        h.written.0,
        h.lost,
    )
}
