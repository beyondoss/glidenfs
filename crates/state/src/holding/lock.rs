//! Byte-range locks: LOCK, LOCKT and LOCKU (§§9, 18.10 to 18.12). The range
//! arithmetic is the `range` kernel's. A lock never blocks I/O.

use super::{Claimants, Held, Holding, Kind, Named, Wants};
use crate::bounded::Weigh;
use crate::op::{Locker, MAX_OWNER, StateId};
use crate::plan::Table;
use crate::recovery::asked;
use crate::reply::{Res, Status};
use crate::room::Room;
use crate::session::Next;
use crate::state::{Ctx, State};
use crate::types::{ClientId, Key, Types};
use alloc::vec::Vec;
use glidenfs_kernels::{
    range::{Range, conflicts, denied, lowest_start, overlaps, range, span, subtract},
    stateid::next,
};

/// A locked range, on the file it is locked on.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Locked<T: Types> {
    pub file: T::Object,
    pub range: Range,
}

/// A file's ranges by kind, by how long they are and by first byte.
pub(crate) type Place<F> = (F, bool, u64, u64);

impl<T: Types> Weigh for Locked<T> {
    type By = Place<T::Object>;
    fn weight(&self) -> usize {
        size_of::<Self>()
    }
    fn by(&self) -> [Option<Self::By>; 2] {
        let r = self.range;
        [Some((self.file, r.write, span(r), r.lo)), None]
    }
}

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
            came > gone
                && state
                    .ranges_of(id)
                    .count()
                    .saturating_add(came.saturating_sub(gone))
                    > state.limits.ranges_per_state
        })
    }

    /// Whether the export's table has room for what the change adds.
    fn fits<T: Types>(
        &self,
        state: &State<T>,
        who: &glidenfs_kernels::admission::Principal,
    ) -> bool {
        let more = self.add.len().saturating_sub(self.remove.len());
        state
            .ranges
            .fits(who, more, more.saturating_mul(size_of::<Locked<T>>()))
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
    pub held: bool,
}

impl<T: Types> State<T> {
    /// The ranges under one lock stateid, lowest first.
    pub(crate) fn ranges_of(&self, id: u64) -> impl Iterator<Item = Range> {
        self.ranges
            .range((id, 0)..=(id, u64::MAX))
            .map(|(_, l)| l.range)
    }

    /// The ranges of `id` that reach into `lo..=hi`, highest first. A state's
    /// ranges do not overlap, so they end in the order they start, and the
    /// ones below `lo` are never looked at.
    fn reaching(&self, id: u64, lo: u64, hi: u64) -> impl Iterator<Item = Range> {
        self.ranges
            .range((id, 0)..=(id, hi))
            .rev()
            .map(|(_, l)| l.range)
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
        self.of_owner(file, Kind::Lock, client, owner)
            .filter(|(_, h)| matches!(h.held, Held::Lock { .. }))
            .map(|(id, _)| id)
            .collect()
    }

    /// The ranges of `file` of one kind that share a byte with `want`, with
    /// their lock stateids. Each length class is searched from the lowest
    /// start that could reach `want`, so what lies elsewhere in the file is
    /// not passed over.
    fn over(
        &self,
        file: T::Object,
        write: bool,
        want: Range,
    ) -> impl Iterator<Item = (u64, Range)> {
        let next_class = move |from: u64| {
            let (&(f, w, class, _), _) = self.ranges.from((file, write, from, 0)).next()?;
            (f == file && w == write).then_some(class)
        };
        core::iter::successors(next_class(0), move |class| {
            next_class(class.checked_add(1)?)
        })
        .flat_map(move |class| {
            self.ranges
                .from((file, write, class, lowest_start(want, class)))
                .take_while(move |((f, w, c, lo), _)| {
                    (*f, *w, *c) == (file, write, class) && *lo <= want.hi
                })
                .filter_map(move |(_, key)| Some((key.0, self.ranges.get(key)?.range)))
                .filter(move |(_, r)| overlaps(*r, want))
        })
    }

    /// Other owners' ranges that conflict with `want`, with their lock
    /// stateids.
    fn lock_holders<'a>(
        &'a self,
        (client, owner): (ClientId, &'a [u8]),
        file: T::Object,
        want: Range,
    ) -> impl Iterator<Item = (u64, Range)> + 'a {
        // Read ranges stand in the way of a write alone.
        let reads = want.write.then(|| self.over(file, false, want));
        self.over(file, true, want)
            .chain(reads.into_iter().flatten())
            .filter(move |(_, held)| conflicts(*held, want))
            .filter(move |(id, _)| {
                self.states
                    .get(*id)
                    .is_some_and(|h| h.client != client || h.owner != owner)
            })
    }

    /// The holder that refuses `want`, if one does, or what must be done with
    /// those that do not.
    fn contest(
        &self,
        by: (ClientId, &[u8]),
        file: T::Object,
        want: Range,
        now: u64,
    ) -> (Claimants, Range) {
        let mut held = want;
        let holders = self.lock_holders(by, file, want).map(|(id, range)| {
            held = range;
            id
        });
        let claimants = self.claimants(holders, now);
        (claimants, held)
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
        if let Some(next) =
            self.refused_by_grace(ctx.now, client, asked(wanted.reclaim, wanted.held))
        {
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
        let (claimants, held) = self.contest((client, &target.owner), file, want, ctx.now);
        if let Claimants::Refuse(id) = claimants {
            if wanted.reclaim {
                return Next::fail(Status::ReclaimConflict);
            }
            return self.denial(id, held, want);
        }
        if let Some(next) =
            self.record_eligible(ctx, key, client, asked(wanted.reclaim, wanted.held))
        {
            return next;
        }
        match claimants {
            Claimants::Clear => {}
            Claimants::Refuse(_) => return Next::fail(Status::ServerFault),
            Claimants::End(loser) => return self.end_first(ctx, key, loser),
        }
        let next = self.grant_lock(ctx, key, (client, file), target, want);
        if wanted.reclaim && matches!(next, Next::Done(Res::Stateid(_))) {
            self.book.progress(ctx.now);
        }
        next
    }

    /// Room for everything the grant adds, then the change: it cannot fail
    /// half way. A lock state at its own range bound and a full table of the
    /// export both answer SERVERFAULT, as for OPEN (§15.1.1.6: "An error occurred on the server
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
        let Some(who) = self.payer(key) else {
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
        if change.over(self, &siblings) {
            return Next::fail(Status::ServerFault);
        }
        let weight = Holding::<T>::weight_of(&target.owner);
        let grows = self.growth.memory;
        let states = !new
            || grows
                && self.tally.locks < self.limits.lock_states
                && self.states.fits(&who, 1, weight);
        // Only a LOCK asks: an unlock that cuts a range in two is never refused
        // for the machine's sake.
        let ranges = change.fits(self, &who) && (grows || change.add.len() <= change.remove.len());
        if !states || !ranges {
            let (room, table) = if states {
                (Room::Ranges, Table::Ranges)
            } else {
                (Room::States, Table::LockStates)
            };
            let status = self.full(Status::ServerFault);
            return self.make_room(ctx, key, room).unwrap_or_else(|| {
                ctx.out.full = Some(table);
                Next::fail(status)
            });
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
                self.count(&Held::Lock { open: target.open });
                stateid
            }
        };
        self.apply_change(change, (&who, file), stateid.other);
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
    #[allow(clippy::disallowed_macros, reason = "debug_assert: debug builds only")]
    fn apply_change(
        &mut self,
        change: Change,
        (who, file): (&glidenfs_kernels::admission::Principal, T::Object),
        new: u64,
    ) {
        for key in change.remove {
            self.ranges.remove(key);
        }
        for (id, range) in change.add {
            let id = if id == NEW { new } else { id };
            let locked = Locked { file, range };
            let kept = self.ranges.insert((id, range.lo), who, locked);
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
        if let (Claimants::Refuse(id), held) = self.contest((client, owner), file, want, ctx.now) {
            return self.denial(id, held, want);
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
        let Some(who) = self.payer(key) else {
            return Next::Wait;
        };
        let siblings = self.siblings(client, &owner, file);
        let change = self.change(&siblings, cut, None);
        let over = change.over(self, &siblings);
        let full = !change.fits(self, &who);
        if over || full {
            // §18.12.4: the client keeps every lock and can release a whole one.
            return Next::fail(Status::LockRange);
        }
        self.apply_change(change, (&who, file), NEW);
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
