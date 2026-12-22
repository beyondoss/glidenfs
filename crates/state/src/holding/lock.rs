//! Byte-range locks: LOCK, LOCKT and LOCKU (§§9, 18.10 to 18.12). The range
//! arithmetic is the `range` kernel's. A lock never blocks I/O.

use super::{Claimants, Held, Holding, Named, Wants};
use crate::op::{Locker, MAX_OWNER, StateId};
use crate::reply::{Res, Status};
use crate::room::Room;
use crate::session::Next;
use crate::state::{Ctx, State};
use crate::types::{ClientId, Key, Types};
use alloc::vec::Vec;
use glidenfs_kernels::{
    range::{Range, conflicts, denied, overlaps, range, subtract},
    stateid::next,
};

/// The lock a LOCK names: under which open, for which owner, and its lock
/// stateid when it has one.
struct Target {
    open: u64,
    owner: Vec<u8>,
    state: Option<u64>,
}

/// The `other` of a lock state a grant has yet to make: none is issued as 0.
const NEW: u64 = 0;

/// Ranges to take out of the table and ranges to put in, by lock state.
#[derive(Default)]
struct Change {
    remove: Vec<(u64, u64)>,
    add: Vec<(u64, Range)>,
}

impl Change {
    /// Whether one of `states` would hold more ranges than one may.
    fn over<T: Types>(&self, state: &State<T>, states: &[u64]) -> bool {
        states.iter().any(|&id| {
            let gone = self.remove.iter().filter(|(s, _)| *s == id).count();
            let came = self.add.iter().filter(|(s, _)| *s == id).count();
            // Only a change that adds can pass the bound.
            came > gone && state.ranges_of(id).count() + came - gone > state.limits.ranges_per_state
        })
    }

    /// Whether the export's table has room for what the change adds.
    fn fits<T: Types>(
        &self,
        state: &State<T>,
        who: &glidenfs_kernels::admission::Principal,
    ) -> bool {
        let mut more = self.add.len().saturating_sub(self.remove.len());
        if cfg!(feature = "mut_ranges_worst_case") && !self.add.is_empty() {
            more = 2;
        }
        state.ranges.fits(who, more, more * size_of::<Range>())
    }
}

/// The arguments of a LOCK.
#[derive(Clone, Copy)]
pub(crate) struct Wanted<'a> {
    pub locker: &'a Locker,
    pub offset: u64,
    pub length: u64,
    pub write: bool,
    pub reclaim: bool,
}

impl<T: Types> State<T> {
    /// The ranges under one lock stateid, lowest first.
    pub(crate) fn ranges_of(&self, id: u64) -> impl Iterator<Item = Range> {
        self.ranges.range((id, 0)..=(id, u64::MAX)).map(|(_, r)| *r)
    }

    /// The ranges of `id` that reach into `lo..=hi`, highest first. A state's
    /// ranges do not overlap, so they end in the order they start, and the
    /// ones below `lo` are never looked at.
    fn reaching(&self, id: u64, lo: u64, hi: u64) -> impl Iterator<Item = Range> {
        self.ranges
            .range((id, 0)..=(id, hi))
            .rev()
            .map(|(_, r)| *r)
            .take_while(move |r| r.hi >= lo)
    }

    pub(crate) fn unlock_all(&mut self, id: u64) {
        let keys: Vec<u64> = self.ranges_of(id).map(|r| r.lo).collect();
        for lo in keys {
            self.ranges.remove((id, lo));
        }
    }

    /// The lock stateids of one lock-owner on one file, under any open.
    fn siblings(&self, client: ClientId, owner: &[u8], file: T::Object) -> Vec<u64> {
        self.on_file(file)
            .filter(|(_, h)| {
                h.client == client && h.owner == owner && matches!(h.held, Held::Lock { .. })
            })
            .map(|(id, _)| id)
            .collect()
    }

    /// Lock states of other owners holding something that conflicts, with the
    /// first such range.
    fn lock_holders(
        &self,
        (client, owner): (ClientId, &[u8]),
        file: T::Object,
        want: Range,
    ) -> Vec<(u64, Range)> {
        self.on_file(file)
            .filter(|(_, h)| matches!(h.held, Held::Lock { .. }))
            .filter(|(_, h)| h.client != client || h.owner != owner)
            .filter_map(|(id, _)| {
                // The lowest one that conflicts.
                let held = self
                    .reaching(id, want.lo, want.hi)
                    .filter(|r| conflicts(*r, want))
                    .last()?;
                Some((id, held))
            })
            .collect()
    }

    fn denial(&self, id: u64, held: Range, want: Range) -> Next<T> {
        let Some(h) = self.states.get(id) else {
            return Next::fail(Status::ServerFault);
        };
        let (offset, length) = denied(held, want);
        Next::Done(Res::Denied {
            client: h.client,
            owner: h.owner.clone(),
            offset,
            length,
            write: held.write,
        })
    }

    fn lock_target(&self, key: Key, locker: &Locker, file: T::Object) -> Result<Target, Status> {
        match locker {
            Locker::New { open, owner } => {
                if owner.len() > MAX_OWNER {
                    return Err(Status::Inval);
                }
                let open = self.resolve_open(key, *open, file)?;
                let client = self.client_of(key).ok_or(Status::BadStateid)?;
                let state = self
                    .siblings(client, owner, file)
                    .into_iter()
                    .find(|id| self.open_behind(*id) == Some(open));
                Ok(Target {
                    open,
                    owner: owner.clone(),
                    state,
                })
            }
            Locker::Existing(id) => {
                let Named::Entry(id) = self.resolve(key, *id, file, Wants::Lock)? else {
                    return Err(Status::BadStateid);
                };
                match self.states.get(id) {
                    Some(Holding {
                        held: Held::Lock { open },
                        owner,
                        ..
                    }) => Ok(Target {
                        open: *open,
                        owner: owner.clone(),
                        state: Some(id),
                    }),
                    _ => Err(Status::BadStateid),
                }
            }
        }
    }

    pub(crate) fn lock(&mut self, ctx: &mut Ctx<T>, key: Key, wanted: Wanted<'_>) -> Next<T> {
        let (Some(file), Some(client)) = (self.current(key), self.client_of(key)) else {
            return Next::fail(Status::NoFileHandle);
        };
        if let Some(next) = self.refused_by_grace(ctx.now, client, wanted.reclaim) {
            return next;
        }
        let Some(want) = range(wanted.offset, wanted.length, wanted.write) else {
            return Next::fail(Status::Inval);
        };
        let target = match self.lock_target(key, wanted.locker, file) {
            Ok(target) => target,
            Err(status) => return Next::fail(status),
        };
        let need = if want.write { 2 } else { 1 };
        match self.states.get(target.open).map(|h| &h.held) {
            Some(Held::Open { modes, .. }) if modes.access & need != 0 => {}
            _ => return Next::fail(Status::OpenMode),
        }
        let holders = self.lock_holders((client, &target.owner), file, want);
        let ids = holders.iter().map(|(id, _)| *id).collect();
        let claimants = self.claimants(ids, ctx.now);
        // Faulty: put the client on record before knowing it gets anything.
        #[cfg(feature = "mut_record_for_refused_lock")]
        if let Some(next) = self.record_eligible(ctx, key, client, wanted.reclaim) {
            return next;
        }
        if let Claimants::Refuse(id) = claimants {
            if wanted.reclaim {
                return Next::fail(Status::ReclaimConflict);
            }
            let held = holders.iter().find(|(h, _)| *h == id).map(|(_, r)| *r);
            return self.denial(id, held.unwrap_or(want), want);
        }
        if let Some(next) = self.record_eligible(ctx, key, client, wanted.reclaim) {
            return next;
        }
        match claimants {
            Claimants::Refuse(_) => return Next::fail(Status::ServerFault),
            Claimants::Record(loser) => return self.record_first(ctx, key, loser),
            Claimants::Revoke(ids) => self.revoke(ctx, ids),
        }
        let next = self.grant_lock(ctx, key, (client, file), target, want);
        if wanted.reclaim && matches!(next, Next::Done(Res::Stateid(_))) {
            self.book.progress(ctx.now);
        }
        next
    }

    /// Room for everything the grant adds, then the change: it cannot fail
    /// half way. A lock state at its own range bound answers DELAY: its
    /// owner's unlocks make the room. A full table of the export answers
    /// SERVERFAULT, as for OPEN (§15.1.1.6: "An error occurred on the server
    /// that does not map to any of the specific legal NFSv4.1 protocol error
    /// values").
    fn grant_lock(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        (client, file): (ClientId, T::Object),
        target: Target,
        want: Range,
    ) -> Next<T> {
        let Some(who) = self.requests.get(key).map(|r| r.caller.principal.clone()) else {
            return Next::Wait;
        };
        let mut siblings = self.siblings(client, &target.owner, file);
        let new = target.state.is_none();
        if new {
            siblings.push(NEW);
        }
        let held = target.state.unwrap_or(NEW);
        let change = self.change(&siblings, want, Some(held));
        // One owner's next range never frees one by waiting, so DELAY would be
        // answered for ever. §15.1.1.6: SERVERFAULT is for an error "that does
        // not map to any of the specific legal NFSv4.1 protocol error values".
        if change.over(self, &siblings) && !cfg!(feature = "mut_no_range_bound") {
            return Next::fail(Status::ServerFault);
        }
        let weight = Holding::<T>::weight_of(&target.owner);
        let states = !new
            || (cfg!(feature = "mut_no_lock_cap")
                || !self.at_cap(self.limits.lock_states, |h| matches!(h, Held::Lock { .. })))
                && self.states.fits(&who, 1, weight);
        let ranges = change.fits(self, &who);
        if !states || !ranges {
            let room = if states { Room::Ranges } else { Room::States };
            return self.make_room(ctx, key, room).unwrap_or(Next::fail(
                if cfg!(feature = "mut_full_lock_delays") {
                    Status::Delay
                } else {
                    Status::ServerFault
                },
            ));
        }
        let stateid = match target.state {
            Some(id) => {
                let Some(holding) = self.states.get_mut(id) else {
                    return Next::fail(Status::BadStateid);
                };
                holding.seq = next(holding.seq);
                StateId {
                    seq: holding.seq,
                    other: id,
                }
            }
            None => {
                let stateid = self.fresh_stateid();
                let holding = Holding {
                    client,
                    file,
                    seq: stateid.seq,
                    owner: target.owner,
                    held: Held::Lock { open: target.open },
                };
                if self.states.insert(stateid.other, &who, holding).is_err() {
                    return Next::fail(Status::ServerFault);
                }
                stateid
            }
        };
        self.apply_change(change, &who, stateid.other);
        Next::Done(Res::Stateid(stateid))
    }

    /// What taking `cut` out of `states` does to their ranges. `into` is the
    /// state that then holds `cut`, joined with the neighbours of its own kind
    /// that it touches.
    fn change(&self, states: &[u64], cut: Range, into: Option<u64>) -> Change {
        let touches = |r: Range| {
            r.write == cut.write
                && (r.hi.checked_add(1) == Some(cut.lo) || cut.hi.checked_add(1) == Some(r.lo))
        };
        let mut change = Change::default();
        let mut joined = cut;
        for &id in states {
            let target = into == Some(id);
            let hit = self
                .reaching(id, cut.lo.saturating_sub(1), cut.hi.saturating_add(1))
                .filter(|r| overlaps(*r, cut) || target && touches(*r));
            for held in hit {
                change.remove.push((id, held.lo));
                let left = if overlaps(held, cut) {
                    subtract(held, cut)
                } else {
                    (Some(held), None)
                };
                for part in [left.0, left.1].into_iter().flatten() {
                    if target && touches(part) {
                        joined.lo = joined.lo.min(part.lo);
                        joined.hi = joined.hi.max(part.hi);
                    } else {
                        change.add.push((id, part));
                    }
                }
            }
        }
        if let Some(id) = into {
            change.add.push((id, joined));
        }
        change
    }

    /// Make a change whose room was checked. `new` names the state that had
    /// none yet.
    fn apply_change(
        &mut self,
        change: Change,
        who: &glidenfs_kernels::admission::Principal,
        new: u64,
    ) {
        for key in change.remove {
            self.ranges.remove(key);
        }
        for (id, range) in change.add {
            let id = if id == NEW { new } else { id };
            let kept = self.ranges.insert((id, range.lo), who, range);
            debug_assert!(kept.is_ok(), "room was checked");
        }
    }

    /// §18.11.3: would a lock be granted? It takes nothing from anyone, and a
    /// lapsed holder does not stand in the way.
    pub(crate) fn lock_test(&mut self, ctx: &mut Ctx<T>, key: Key, wanted: Wanted<'_>) -> Next<T> {
        let (Some(file), Some(client)) = (self.current(key), self.client_of(key)) else {
            return Next::fail(Status::NoFileHandle);
        };
        let Locker::New { owner, .. } = wanted.locker else {
            return Next::fail(Status::Inval);
        };
        if self.book.waiting() {
            return Next::fail(Status::Grace);
        }
        let Some(want) = range(wanted.offset, wanted.length, wanted.write) else {
            return Next::fail(Status::Inval);
        };
        for (id, held) in self.lock_holders((client, owner), file, want) {
            if matches!(self.claimants([id].into(), ctx.now), Claimants::Refuse(_)) {
                return self.denial(id, held, want);
            }
        }
        Next::Done(Res::Ok)
    }

    /// §18.12: release bytes, whichever of the lock-owner's stateids on this
    /// file holds them.
    pub(crate) fn unlock(&mut self, key: Key, id: StateId, offset: u64, length: u64) -> Next<T> {
        let (Some(file), Some(client)) = (self.current(key), self.client_of(key)) else {
            return Next::fail(Status::NoFileHandle);
        };
        let named = match self.resolve(key, id, file, Wants::Lock) {
            Ok(Named::Entry(id)) => id,
            Ok(Named::Anonymous) => return Next::fail(Status::BadStateid),
            Err(status) => return Next::fail(status),
        };
        let owner = match self.states.get(named) {
            Some(h) if matches!(h.held, Held::Lock { .. }) => h.owner.clone(),
            _ => return Next::fail(Status::BadStateid),
        };
        let Some(cut) = range(offset, length, false) else {
            return Next::fail(Status::Inval);
        };
        let Some(who) = self.requests.get(key).map(|r| r.caller.principal.clone()) else {
            return Next::Wait;
        };
        let siblings = self.siblings(client, &owner, file);
        let change = self.change(&siblings, cut, None);
        let over = change.over(self, &siblings) && !cfg!(feature = "mut_unlock_past_bound");
        let full = !change.fits(self, &who) && !cfg!(feature = "mut_unlock_past_table");
        if over || full {
            // §18.12.4: the client keeps every lock and can release a whole one.
            return Next::fail(Status::LockRange);
        }
        self.apply_change(change, &who, NEW);
        let Some(holding) = self.states.get_mut(named) else {
            return Next::fail(Status::BadStateid);
        };
        holding.seq = next(holding.seq);
        let stateid = StateId {
            seq: holding.seq,
            other: named,
        };
        Next::Done(Res::Stateid(stateid))
    }
}
