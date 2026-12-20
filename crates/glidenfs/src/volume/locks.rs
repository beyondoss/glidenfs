//! Export-local NFS byte-range locks. All remote access must go through this
//! instance. Lock ranges use inclusive ends so EOF needs no sentinel arithmetic.
use super::*;
use crate::status::{
    BAD_STATE, DELAY, DENIED, INVAL, ISDIR, LOCK_RANGE, LOCKS_HELD, OPENMODE, RECLAIM_CONFLICT,
    SYMLINK, WRONG_TYPE,
};

/// Most lock-owner records one export holds.
const MAX_OWNERS: usize = 4096;
/// Lock-owner records in the process. Each keeps a client-chosen name of up
/// to 1024 bytes and its ranges, so this bounds the process's lock memory.
const PROCESS_OWNERS: usize = 16_384;
/// How the process pool is divided (floor per export, `MAX_OWNERS` ceiling).
pub(super) const SHAPE: crate::pool::Shape = crate::pool::Shape {
    total: PROCESS_OWNERS,
    ceiling: MAX_OWNERS,
    min_floor: 1,
};
const MAX_RANGES_PER_STATE: usize = 4096;
// Bound the committed interval data to ~1.5 MiB on 64-bit targets. A
// transition can temporarily stage a second copy while checking this limit.
const MAX_RANGES: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq)]
struct Region {
    lo: u64,
    hi: u64,
    write: bool,
}
impl Region {
    #[cfg(test)]
    fn parse(x: &mut Input<'_>, kind: u32) -> Result<Self> {
        let (lo, length) = (x.quad()?, x.quad()?);
        Self::new(lo, length, kind)
    }
    fn new(lo: u64, length: u64, kind: u32) -> Result<Self> {
        let hi = match length {
            0 => return Err(INVAL),
            u64::MAX => u64::MAX,
            // RFC 8881 §18.10.3 bounds offset + length, *before*
            // conversion to our inclusive end. Only EOF can include MAX.
            n => lo.checked_add(n).ok_or(INVAL)? - 1,
        };
        Ok(Self {
            lo,
            hi,
            write: kind & 1 == 0,
        })
    }
    /// The (offset, length) of this conflict on the wire. A length of
    /// 2^64-1 means "to end of file", so a finite range `[0, 2^64-2]` cannot
    /// be named. Report the part of it that still conflicts with `request`:
    /// §18.11.4 lets the server return any range it cannot name exactly.
    fn denied(self, request: Self) -> (u64, u64) {
        if self.hi == u64::MAX {
            return (self.lo, u64::MAX);
        }
        let length = self.hi - self.lo + 1;
        if length != u64::MAX {
            return (self.lo, length);
        }
        if request.lo < self.hi {
            (self.lo, length - 1)
        } else {
            (self.hi, 1)
        }
    }
    fn overlaps(self, b: Self) -> bool {
        self.lo <= b.hi && b.lo <= self.hi
    }
    fn subtract(self, b: Self, into: &mut Vec<Self>) {
        if !self.overlaps(b) {
            into.push(self);
            return;
        }
        if self.lo < b.lo {
            into.push(Self {
                hi: b.lo - 1,
                ..self
            });
        }
        if self.hi > b.hi {
            into.push(Self {
                lo: b.hi + 1,
                ..self
            });
        }
    }
}
pub(super) struct Owner {
    state: StateId,
    open: Other,
    node: Arc<Node>,
    client: ClientId,
    name: Vec<u8>,
    held: Vec<Region>,
    /// This record's unit of the process lock-memory pool, returned on drop.
    _charge: crate::pool::Permit,
}
impl Owner {
    // Drop every lock owner under one open. Infallible: callers hold the guard.
    pub(super) fn release(owners: &mut Vec<Owner>, open: &Other) {
        owners.retain(|l| l.open != *open);
    }
    /// The lock stateids under one open.
    pub(super) fn under(owners: &[Owner], open: &Other) -> Vec<Other> {
        owners
            .iter()
            .filter(|l| l.open == *open)
            .map(|l| l.state.other)
            .collect()
    }
    pub(super) fn has_key(&self, other: Other) -> bool {
        self.state.other == other
    }
    pub(super) fn matching(&self, client: ClientId, other: Other) -> Option<StateId> {
        (self.client == client && self.has_key(other)).then_some(self.state)
    }
    fn changed_ranges(&self, range: Region, acquire: bool) -> Vec<Region> {
        let mut next = Vec::with_capacity(self.held.len() + 2);
        for &region in &self.held {
            region.subtract(range, &mut next);
        }
        if acquire {
            let pos = next.partition_point(|r| r.lo < range.lo);
            next.insert(pos, range);
            next.dedup_by(|r, prev| {
                if prev.write == r.write && prev.hi.checked_add(1) == Some(r.lo) {
                    prev.hi = r.hi;
                    true
                } else {
                    false
                }
            });
        }
        next.into_boxed_slice().into_vec()
    }

    // RFC 8881 §9.5. A lock-owner can span several opens. Transactions
    // change the covered bytes across all of them but only advance the
    // stateid used for the operation. No partial changes on a quota error.
    fn modify(owners: &mut [Self], active: usize, range: Region, acquire: bool) -> Result<StateId> {
        let (before, tail) = owners.split_at_mut_checked(active).ok_or(BAD_STATE)?;
        let (current, after) = tail.split_first_mut().ok_or(BAD_STATE)?;
        // Only a strict subrange unlock can grow the interval set.
        // RFC 8881 §18.12.4 permits LOCK_RANGE for a non-exact unlock.
        // Retain every lock and stateid so an exact release remains possible.
        let full = if acquire { DELAY } else { LOCK_RANGE };
        let held = current.changed_ranges(range, acquire);
        if held.len() > MAX_RANGES_PER_STATE {
            return Err(full);
        }
        let mut total = held.len();
        let mut changes = Vec::new();
        for sibling in before.iter_mut().chain(after) {
            if sibling.client == current.client
                && Arc::ptr_eq(&sibling.node, &current.node)
                && sibling.name == current.name
                && sibling.held.iter().any(|r| r.overlaps(range))
            {
                let remaining = sibling.changed_ranges(range, false);
                if remaining.len() > MAX_RANGES_PER_STATE {
                    return Err(full);
                }
                total += remaining.len();
                changes.push((sibling, remaining));
            } else {
                total += sibling.held.len();
            }
        }
        if total > MAX_RANGES {
            return Err(full);
        }
        for (sibling, remaining) in changes {
            sibling.held = remaining;
        }
        current.held = held;
        current.state = current.state.next();
        Ok(current.state)
    }
}
impl Volume {
    pub(crate) fn has_state(&self, client: ClientId) -> Result<bool> {
        let opens = lock(&self.opens)?;
        Ok(opens.values().any(|o| o.client == client)
            || lock(&self.locks)?.iter().any(|l| l.client == client))
    }

    // Only called while the registry blocks admission and all in-flight
    // operations for the superseded client have drained.
    pub(crate) fn release_clients(&self, retired_client: impl Fn(ClientId) -> bool) -> Result<()> {
        self.courtesy.retire(&retired_client)?;
        let mut opens = lock(&self.opens)?;
        let mut locks = lock(&self.locks)?;
        // Acquire all fallible guards before changing any client state.
        let mut handles = lock(&self.handles)?;
        let mut reclaimed = lock(&self.reclaimed)?;
        reclaimed.retain(|c| !retired_client(*c));
        locks.retain(|l| !retired_client(l.client));
        let retired: Vec<_> = opens
            .extract_if(|_, o| retired_client(o.client))
            .map(|(_, o)| o)
            .collect();
        let mut detached: HashMap<_, _> = retired
            .iter()
            .filter(|o| o.node.detached())
            .map(|o| (o.node.key, &o.node))
            .collect();
        if !detached.is_empty() {
            for open in opens.values() {
                detached.remove(&open.node.key);
            }
            for node in detached.values() {
                handles.forget(node);
            }
        }
        drop(handles);
        drop(reclaimed);
        drop(locks);
        drop(opens);
        drop(retired);
        Ok(())
    }
}
impl Files<'_> {
    /// §18.10.3, §18.11.3, §18.12.3: only an ordinary file takes byte-range
    /// locks. The pseudo root is a directory.
    fn lockable(&self) -> Result<Arc<Node>> {
        match self.handle()? {
            Handle::Pseudo => Err(ISDIR),
            Handle::Real(node) => match node.kind {
                fs::FileType::RegularFile => Ok(node.clone()),
                fs::FileType::Directory => Err(ISDIR),
                fs::FileType::Symlink => Err(SYMLINK),
                _ => Err(WRONG_TYPE),
            },
        }
    }

    // The open a lock stateid belongs to and the lock state's current id.
    // The caller checks the seqid after the filehandle (RFC 8881 8.2.4).
    pub(super) fn lock_entry(&self, id: StateId) -> Result<(Other, StateId)> {
        let owners = lock(&self.volume.locks)?;
        let owner = owners
            .iter()
            .find(|l| l.client == self.client && l.has_key(id.other))
            .ok_or(BAD_STATE)?;
        Ok((owner.open, owner.state))
    }
    #[cfg(test)]
    pub(super) fn lock_open(&self, id: StateId) -> Result<Other> {
        let (open, state) = self.lock_entry(id)?;
        id.check(state)?;
        Ok(open)
    }
    // FREE_STATEID of a lock stateid that holds no locks (RFC 8881 18.38).
    // Freeing a stateid a conflict revoked acknowledges the loss (§8.4.3).
    pub(super) fn free_lock_stateid(&mut self, id: StateId, budget: Budget) -> Result<()> {
        let id = self.resolve_unrevoked(id, false)?;
        if self.volume.courtesy.revoked(self.client, id.other)? {
            budget.check(0)?;
            self.volume.courtesy.acknowledge(self.client, id.other)?;
            return Ok(());
        }
        let opens = lock(&self.volume.opens)?;
        if let Some(open) = opens.get(&id.other).filter(|o| o.client == self.client) {
            id.check(open.id)?;
            return Err(LOCKS_HELD);
        }
        let mut owners = lock(&self.volume.locks)?;
        let p = owners
            .iter()
            .position(|l| l.has_key(id.other) && l.client == self.client)
            .ok_or(BAD_STATE)?;
        let owner = owners.get(p).ok_or(BAD_STATE)?;
        id.check(owner.state)?;
        if !owner.held.is_empty() {
            return Err(LOCKS_HELD);
        }
        budget.check(0)?;
        owners.swap_remove(p);
        Ok(())
    }

    pub(super) fn unlock(
        &mut self,
        args: &args::UnlockArgs,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let node = self.lockable()?;
        let state = self.resolve(args.stateid, false)?;
        let region = Region::new(args.offset, args.length, args.kind)?;
        let mut owners = lock(&self.volume.locks)?;
        let index = owners
            .iter()
            .position(|l| {
                l.has_key(state.other) && l.client == self.client && Arc::ptr_eq(&l.node, &node)
            })
            .ok_or(BAD_STATE)?;
        state.check(owners.get(index).ok_or(BAD_STATE)?.state)?;
        budget.check(16)?;
        let updated = Owner::modify(&mut owners, index, region, false)?;
        updated.encode(out);
        self.state = Some(updated);
        Ok(())
    }

    // The (open, lock-owner name) a LOCK or LOCKT names: a new lock owner
    // through its open stateid, or an existing one through its lock stateid.
    fn lock_owner(
        &self,
        named: &args::LockOwner<'_>,
        node: &Arc<Node>,
        opens: &HashMap<Other, Open>,
        owners: &[Owner],
    ) -> Result<(Other, Vec<u8>)> {
        match *named {
            args::LockOwner::Named(name) => Ok((Other([0; 12]), name.to_vec())),
            args::LockOwner::New { open: id, name } => {
                let id = self.resolve(id, false)?;
                let open = opens
                    .get(&id.other)
                    .filter(|o| o.client == self.client && Arc::ptr_eq(&o.node, node))
                    .ok_or(BAD_STATE)?;
                id.check(open.id)?;
                Ok((id.other, name.to_vec()))
            }
            args::LockOwner::Existing(id) => {
                let id = self.resolve(id, false)?;
                let owner = owners
                    .iter()
                    .find(|l| l.has_key(id.other) && l.client == self.client)
                    .ok_or(BAD_STATE)?;
                id.check(owner.state)?;
                Ok((owner.open, owner.name.clone()))
            }
        }
    }

    // The owner's existing entry for this open, or the first conflicting
    // holder's range reported through `out` (RFC 8881 18.10.4).
    fn scan_conflicts(
        &self,
        owners: &[Owner],
        node: &Arc<Node>,
        region: Region,
        (key, name): (Other, &[u8]),
        grant: &Option<grace::Grant<'_>>,
        out: &mut Output,
    ) -> Result<Option<usize>> {
        let mut prior = None;
        for (i, other) in owners.iter().enumerate() {
            if !Arc::ptr_eq(&other.node, node) {
                continue;
            }
            if other.name == name && other.client == self.client {
                if other.open == key {
                    prior = Some(i);
                }
                continue;
            }
            if let Some(conflict) = other
                .held
                .iter()
                .find(|r| r.overlaps(region) && (r.write || region.write))
            {
                // A holder under an expired lease never blocks (§8.4.3). A
                // LOCK has already revoked it; LOCKT only asks.
                if self.volume.courtesy.yields(other.client)? {
                    continue;
                }
                if matches!(grant, Some(grace::Grant::Reclaim(..))) {
                    // §15.1.9.5: the reclaim, not an ordinary request, lost.
                    return Err(RECLAIM_CONFLICT);
                }
                let (offset, length) = conflict.denied(region);
                out.quad(offset);
                out.quad(length);
                out.word(if conflict.write { 2 } else { 1 });
                out.quad(other.client.0);
                out.opaque(&other.name)?;
                return Err(DENIED);
            }
        }
        Ok(prior)
    }

    // RFC 8881 §8.4.3: locks under an expired lease "MUST be revoked as
    // necessary so as to avoid interfering with such conflicting requests".
    // "It must revoke all locks associated with a given stateid, even if the
    // conflict is with only a subset": the whole lock state goes.
    fn revoke_yielding_locks(
        &self,
        owners: &mut Vec<Owner>,
        node: &Arc<Node>,
        region: Region,
    ) -> Result<()> {
        let mut gone = Vec::new();
        for other in owners.iter().filter(|o| {
            o.client != self.client
                && Arc::ptr_eq(&o.node, node)
                && o.held
                    .iter()
                    .any(|r| r.overlaps(region) && (r.write || region.write))
        }) {
            if self.volume.courtesy.yields(other.client)? {
                gone.push((other.client, other.state.other));
            }
        }
        for &(client, state) in &gone {
            self.volume.courtesy.revoke(client, [state])?;
        }
        owners.retain(|o| !gone.iter().any(|&(_, state)| o.has_key(state)));
        Ok(())
    }

    /// LOCK, or LOCKT when the owner is named rather than a stateid.
    pub(super) fn locks(
        &mut self,
        args: &args::LockArgs<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let node = self.lockable()?;
        let test = matches!(args.owner, args::LockOwner::Named(_));
        if test {
            // A LOCKT answered before reclaims finish can hide unreclaimed
            // locks (§8.4.2.1). The RFC lists NFS4ERR_GRACE for LOCKT.
            self.volume.ordinary_io()?;
        }
        let grant = if test {
            None
        } else {
            match self.volume.grant(self.client, args.reclaim)? {
                // A LOCK needs an OPEN. Its first grant can only be OPEN.
                Some(grace::Grant::First(..)) => return Err(BAD_STATE),
                grant => grant,
            }
        };
        let region = Region::new(args.offset, args.length, args.kind)?;
        let opens = lock(&self.volume.opens)?;
        let mut owners = lock(&self.volume.locks)?;
        let (key, name) = self.lock_owner(&args.owner, &node, &opens, &owners)?;
        if !test {
            let open = opens.get(&key).ok_or(BAD_STATE)?;
            if open.client != self.client || !Arc::ptr_eq(&node, &open.node) {
                return Err(BAD_STATE);
            }
            let need = if region.write { 2 } else { 1 };
            if open.access & need == 0 {
                return Err(OPENMODE);
            }
        }
        if !test {
            self.revoke_yielding_locks(&mut owners, &node, region)?;
        }
        let prior = self.scan_conflicts(&owners, &node, region, (key, &name), &grant, out)?;
        if test {
            return Ok(());
        }
        budget.check(16)?;
        let active = if let Some(index) = prior {
            index
        } else {
            if owners.len() >= MAX_OWNERS {
                return Err(DELAY);
            }
            // Refuse, never queue, once the process pool leaves this export
            // only its floor: another export's records are never evicted.
            let charge = self.volume.lock_share.acquire().ok_or(DELAY)?;
            let mut state = self.volume.fresh_stateid()?;
            state.seq = 0;
            let index = owners.len();
            owners.push(Owner {
                state,
                open: key,
                node,
                client: self.client,
                name,
                held: Vec::new(),
                _charge: charge,
            });
            index
        };
        let change =
            grace::Grant::install(grant, || Owner::modify(&mut owners, active, region, true));
        if change.is_err() && prior.is_none() {
            owners.pop();
        }
        let updated = change?;
        updated.encode(out);
        self.state = Some(updated);
        Ok(())
    }
}

#[cfg(test)]
mod rfc_gaps;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{
        BAD_STATE, DELAY, DENIED, GRACE, INVAL, LOCK_RANGE, LOCKS_HELD, OLD_STATEID,
        RECLAIM_CONFLICT, STALE, WRONG_TYPE,
    };
    #[test]
    fn finite_ranges_check_the_exclusive_end() -> Result<()> {
        let parse = |start, len| {
            let mut x = Output::default();
            x.quad(start);
            x.quad(len);
            Region::parse(&mut Input(&x.0), 1)
        };
        assert_eq!(parse(0, 0), Err(INVAL));
        assert_eq!(parse(u64::MAX - 5, 5)?.hi, u64::MAX - 1);
        assert_eq!(parse(u64::MAX - 5, 6), Err(INVAL));
        assert_eq!(parse(u64::MAX, 1), Err(INVAL));
        assert_eq!(parse(u64::MAX, u64::MAX)?.hi, u64::MAX);
        Ok(())
    }

    fn open(files: &mut Files<'_>, owner: &[u8]) -> Result<StateId> {
        let mut args = Output::default();
        args.words(&[0, 3, 0]);
        args.quad(0);
        args.opaque(owner)?;
        args.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
        let mut out = Output::default();
        files.reclaimed()?;
        files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
        StateId::decode(&mut Input(&out.0))
    }

    fn acquire(
        files: &mut Files<'_>,
        open: StateId,
        kind: u32,
        lo: u64,
        len: u64,
    ) -> Result<StateId> {
        let mut args = Output::default();
        args.words(&[kind, 0]);
        args.quad(lo);
        args.quad(len);
        args.words(&[1, 0]);
        open.encode(&mut args);
        args.word(0);
        args.quad(0);
        args.opaque(b"shared")?;
        let mut out = Output::default();
        files.operation(12, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
        StateId::decode(&mut Input(&out.0))
    }

    fn probe(files: &mut Files<'_>, kind: u32, byte: u64) -> Result<()> {
        let mut args = Output::default();
        args.word(kind);
        args.quad(byte);
        args.quad(1);
        args.quad(0);
        args.opaque(b"shared")?;
        files.operation(
            13,
            &mut Input(&args.0),
            &mut Output::default(),
            Budget::UNLIMITED,
        )
    }

    fn fixture(test: impl FnOnce(&Volume, Arc<Node>) -> Result<()>) -> Result<()> {
        let path = std::env::temp_dir().join(format!(
            "glidenfs-locks-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&path)?;
        let run = || -> Result<()> {
            std::fs::write(path.join("item"), b"")?;
            std::fs::create_dir(path.join("dir"))?;
            std::os::unix::fs::symlink("item", path.join("link"))?;
            let made = std::process::Command::new("mkfifo")
                .arg(path.join("fifo"))
                .status()?;
            assert!(made.success());
            let volume = Volume::new(&path)?;
            let node = volume.open_child(&volume.root, b"item")?;
            test(&volume, node)
        };
        let result = run();
        std::fs::remove_dir_all(path)?;
        result
    }

    #[test]
    fn last_change_wins_across_open_owners() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node.clone()));
            let mut other = volume.compound(ClientId(2));
            other.set(Handle::Real(node));
            let a = open(&mut files, b"a")?;
            let b = open(&mut files, b"b")?;
            let left = acquire(&mut files, a, 2, 0, 10)?;
            let right = acquire(&mut files, b, 1, 2, 4)?;
            assert_ne!(left.other, right.other);
            assert_eq!(files.lock_open(left)?, a.other);
            assert_eq!(files.lock_open(right)?, b.other);
            assert_eq!(probe(&mut other, 1, 1), Err(DENIED));
            probe(&mut other, 1, 2)?;
            assert_eq!(probe(&mut other, 2, 2), Err(DENIED));
            assert_eq!(probe(&mut other, 1, 6), Err(DENIED));
            probe(&mut files, 2, 6)?;

            // Unlocking via A also removes B's byte 3. Only A advances.
            let mut args = Output::default();
            args.words(&[2, 0]);
            left.encode(&mut args);
            args.quad(3);
            args.quad(1);
            files.operation(
                14,
                &mut Input(&args.0),
                &mut Output::default(),
                Budget::UNLIMITED,
            )?;
            assert_eq!(files.state, Some(left.next()));
            assert_eq!(files.lock_open(right)?, b.other);
            probe(&mut other, 2, 3)?;
            assert_eq!(probe(&mut other, 2, 4), Err(DENIED));

            let mut args = Output::default();
            args.word(0);
            b.encode(&mut args);
            files.operation(
                4,
                &mut Input(&args.0),
                &mut Output::default(),
                Budget::UNLIMITED,
            )?;
            probe(&mut other, 2, 4)?;
            assert_eq!(probe(&mut other, 1, 6), Err(DENIED));
            Ok(())
        })
    }

    #[test]
    fn rejected_transfer_preserves_all_ranges_and_owner_slots() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let a = open(&mut files, b"a")?;
            let b = open(&mut files, b"b")?;
            let state = acquire(&mut files, a, 2, 0, 3)?;
            // Model an existing fragmented allocation at the per-state cap.
            let full: Vec<_> = (0_u64..)
                .take(MAX_RANGES_PER_STATE)
                .map(|i| Region {
                    lo: 4 * i,
                    hi: 4 * i + 2,
                    write: true,
                })
                .collect();
            lock(&volume.locks)?.first_mut().ok_or(BAD_STATE)?.held = full.clone();
            // Transferring the middle byte would split A's first range.
            assert_eq!(acquire(&mut files, b, 2, 1, 1), Err(DELAY));
            // A LOCKU in the middle also needs an extra range. Waiting
            // cannot help a single owner blocked on its own unlock.
            let mut args = Output::default();
            args.words(&[2, 0]);
            state.encode(&mut args);
            args.quad(1);
            args.quad(1);
            assert_eq!(
                files.operation(
                    14,
                    &mut Input(&args.0),
                    &mut Output::default(),
                    Budget::UNLIMITED
                ),
                Err(LOCK_RANGE)
            );
            {
                let owners = lock(&volume.locks)?;
                assert_eq!(owners.len(), 1);
                let owner = owners.first().ok_or(BAD_STATE)?;
                assert_eq!(owner.state, state);
                assert_eq!(owner.held, full);
            }
            // Bridging two adjacent ranges frees room for the same unlock.
            assert_eq!(acquire(&mut files, a, 2, 3, 1)?, state.next());
            let owners = lock(&volume.locks)?;
            let owner = owners.first().ok_or(BAD_STATE)?;
            assert_eq!(owner.held.len(), MAX_RANGES_PER_STATE - 1);
            assert_eq!(
                owner.held.first(),
                Some(&Region {
                    lo: 0,
                    hi: 6,
                    write: true
                })
            );
            drop(owners);
            let mut args = Output::default();
            args.words(&[2, 0]);
            state.next().encode(&mut args);
            args.quad(1);
            args.quad(1);
            files.operation(
                14,
                &mut Input(&args.0),
                &mut Output::default(),
                Budget::UNLIMITED,
            )?;
            assert_eq!(files.state, Some(state.next().next()));
            Ok(())
        })
    }

    fn remove_item(volume: &Volume) -> Result<()> {
        let mut dir = volume.compound(ClientId(3));
        dir.set(Handle::Real(volume.root.clone()));
        let mut arg = Output::default();
        arg.opaque(b"item")?;
        dir.operation(
            28,
            &mut Input(&arg.0),
            &mut Output::default(),
            Budget::UNLIMITED,
        )
    }

    #[test]
    fn retirement_failure_preserves_opens_and_locks() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let id = open(&mut files, b"owner")?;
            let state = acquire(&mut files, id, 2, 0, 3)?;
            remove_item(volume)?;
            // Simulate failed access to the final cleanup table.
            let failure = std::panic::catch_unwind(|| {
                let _guard = volume.handles.lock();
                std::panic::resume_unwind(Box::new(()));
            });
            assert!(failure.is_err());
            assert!(volume.release_clients(|_| true).is_err());
            assert!(lock(&volume.opens)?.contains_key(&id.other));
            assert_eq!(files.lock_open(state)?, id.other);
            Ok(())
        })
    }

    #[test]
    fn close_failure_preserves_opens_and_locks() -> Result<()> {
        // RFC 8881 18.2.4: CLOSE either releases all state or returns an error.
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let id = open(&mut files, b"owner")?;
            let state = acquire(&mut files, id, 2, 0, 3)?;
            remove_item(volume)?;
            let failure = std::panic::catch_unwind(|| {
                let _guard = volume.handles.lock();
                std::panic::resume_unwind(Box::new(()));
            });
            assert!(failure.is_err());
            let mut args = Output::default();
            args.word(0);
            id.encode(&mut args);
            for _ in 0..2 {
                assert!(
                    files
                        .operation(
                            4,
                            &mut Input(&args.0),
                            &mut Output::default(),
                            Budget::UNLIMITED
                        )
                        .is_err()
                );
                assert!(lock(&volume.opens)?.contains_key(&id.other));
                assert_eq!(files.lock_open(state)?, id.other);
            }
            Ok(())
        })
    }

    // Encode the argument bytes of an op that takes a stateid first.
    fn with_stateid(id: StateId, rest: impl FnOnce(&mut Output)) -> Output {
        let mut args = Output::default();
        id.encode(&mut args);
        rest(&mut args);
        args
    }

    fn free(files: &mut Files<'_>, id: StateId) -> Result<Output> {
        let args = with_stateid(id, |_| {});
        let mut out = Output::default();
        files.operation(45, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
        Ok(out)
    }

    fn release(files: &mut Files<'_>, state: StateId, lo: u64, len: u64) -> Result<StateId> {
        let mut args = Output::default();
        args.words(&[2, 0]);
        state.encode(&mut args);
        args.quad(lo);
        args.quad(len);
        let mut out = Output::default();
        files.operation(14, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
        StateId::decode(&mut Input(&out.0))
    }

    fn test_ids(files: &Files<'_>, ids: &[StateId]) -> Result<Vec<u32>> {
        let mut args = Output::default();
        args.word(u32::try_from(ids.len()).map_err(|_| BAD_STATE)?);
        for id in ids {
            id.encode(&mut args);
        }
        let mut out = Output::default();
        files.test_stateids_wire(&mut Input(&args.0), &mut out)?;
        let mut x = Input(&out.0);
        let count = x.word()?;
        (0..count).map(|_| x.word()).collect()
    }

    fn special(seq: u32, byte: u8) -> StateId {
        StateId {
            seq,
            other: Other([byte; 12]),
        }
    }

    // RFC 8881 8.2.3 and 15.2: the pseudo-root holds no open, so a stateid
    // there matches no entry for the current filehandle (BAD_STATEID). ROFS
    // and ISDIR are not in the CLOSE or OPEN_DOWNGRADE error lists.
    #[test]
    fn close_and_downgrade_on_the_pseudo_root_are_bad_stateid() -> Result<()> {
        fixture(|volume, _| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Pseudo);
            let id = special(1, 7);
            let close = with_stateid(id, |a| a.word(0));
            // OPEN_DOWNGRADE4args: stateid, seqid, share_access, share_deny.
            let mut downgrade = Output::default();
            id.encode(&mut downgrade);
            downgrade.words(&[0, 1, 0]);
            for (op, args) in [(4, close), (21, downgrade)] {
                let r = files.operation(
                    op,
                    &mut Input(&args.0),
                    &mut Output::default(),
                    Budget::UNLIMITED,
                );
                assert_eq!(r, Err(BAD_STATE), "op {op}");
            }
            Ok(())
        })
    }

    // RFC 8881 18.16.3: CLAIM_DELEGATE_CUR and CLAIM_DELEG_CUR_FH are valid
    // during and after the grace period, so RECLAIM_COMPLETE state never
    // turns them into NFS4ERR_GRACE. No delegation is ever granted, so the
    // delegation stateid they present designates nothing: BAD_STATEID, which
    // is in the OPEN error list (NFS4ERR_NOTSUPP is not).
    #[test]
    fn delegation_current_claims_are_never_grace() -> Result<()> {
        fixture(|volume, node| {
            for complete in [false, true] {
                if complete {
                    volume.complete(ClientId(1))?;
                }
                for claim in [2_u32, 5] {
                    let mut files = volume.compound(ClientId(1));
                    files.set(Handle::Real(node.clone()));
                    let mut args = Output::default();
                    args.words(&[0, 3, 0]);
                    args.quad(0);
                    args.opaque(b"owner")?;
                    args.words(&[0, claim]);
                    special(1, 9).encode(&mut args);
                    if claim == 2 {
                        args.opaque(b"item")?;
                    }
                    let r = files.open(
                        &mut Input(&args.0),
                        &mut Output::default(),
                        Budget::UNLIMITED,
                    );
                    assert_eq!(r, Err(BAD_STATE), "claim {claim} complete {complete}");
                }
            }
            assert!(!volume.has_state(ClientId(1))?);
            Ok(())
        })
    }

    // RFC 8881 18.38.3: an open stateid is state "of any kind": LOCKS_HELD,
    // and "will not be freed": the open and its seqid are untouched.
    #[test]
    fn free_stateid_of_an_open_is_locks_held_and_changes_nothing() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let id = open(&mut files, b"owner")?;
            assert_eq!(free(&mut files, id).err(), Some(LOCKS_HELD));
            assert_eq!(test_ids(&files, &[id])?, [0]);
            let mut close = Output::default();
            close.word(0);
            id.encode(&mut close);
            files.operation(
                4,
                &mut Input(&close.0),
                &mut Output::default(),
                Budget::UNLIMITED,
            )
        })
    }

    #[test]
    fn free_stateid_with_held_ranges_is_locks_held_then_succeeds_after_locku() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let id = open(&mut files, b"owner")?;
            let state = acquire(&mut files, id, 2, 0, 3)?;
            // ST-F04 and ST-F07: refused, still valid, same seqid.
            assert_eq!(free(&mut files, state).err(), Some(LOCKS_HELD));
            assert_eq!(files.lock_open(state)?, id.other);
            // ST-F14: LOCKU leaves the stateid valid, and FREE_STATEID takes it.
            let unlocked = release(&mut files, state, 0, 3)?;
            assert_eq!(files.lock_open(unlocked)?, id.other);
            // ST-F02: success has no body.
            assert!(free(&mut files, unlocked)?.0.is_empty());
            // ST-F10: any later use is BAD_STATEID.
            assert_eq!(files.lock_open(unlocked), Err(BAD_STATE));
            assert_eq!(free(&mut files, unlocked).err(), Some(BAD_STATE));
            assert_eq!(test_ids(&files, &[unlocked])?, [10025]);
            assert_eq!(release(&mut files, unlocked, 0, 3), Err(BAD_STATE));
            Ok(())
        })
    }

    // RFC 8881 8.2.3: stateids that designate nothing are BAD_STATEID.
    #[test]
    fn free_stateid_rejects_special_and_unknown_stateids() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            for id in [
                special(0, 0),
                special(0, 0xff),
                special(u32::MAX, 0xff),
                special(1, 0), // current stateid, none yet
                StateId {
                    seq: 0,
                    other: Other([0; 12]),
                },
                special(0, 5),
                StateId {
                    seq: u32::MAX,
                    other: Other([0; 12]),
                },
            ] {
                assert_eq!(free(&mut files, id).err(), Some(BAD_STATE), "{id:?}");
            }
            Ok(())
        })
    }

    // RFC 8881 8.2.4 validation: other client or wrong seqid.
    #[test]
    fn free_stateid_validates_client_and_seqid() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let id = open(&mut files, b"owner")?;
            acquire(&mut files, id, 2, 10, 3)?;
            let state = acquire(&mut files, id, 2, 20, 3)?;
            assert!(state.seq >= 2);
            let first = release(&mut files, state, 10, 3)?;
            let second = release(&mut files, first, 20, 3)?;
            let mut other = volume.compound(ClientId(2));
            assert_eq!(free(&mut other, second).err(), Some(BAD_STATE));
            assert_eq!(test_ids(&other, &[second])?, [10025]);
            assert_eq!(free(&mut files, second.next()).err(), Some(BAD_STATE));
            assert_eq!(free(&mut files, state).err(), Some(OLD_STATEID));
            // Seqid zero means "current" and is accepted.
            let zero = StateId { seq: 0, ..second };
            assert!(free(&mut files, zero).is_ok());
            Ok(())
        })
    }

    // RFC 8881 18.38 needs no filehandle, and its error list has no
    // NOFILEHANDLE; short arguments are BADXDR.
    #[test]
    fn free_stateid_needs_no_filehandle_and_checks_its_arguments() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let id = open(&mut files, b"owner")?;
            let state = acquire(&mut files, id, 2, 0, 3)?;
            let state = release(&mut files, state, 0, 3)?;
            let mut bare = volume.compound(ClientId(1));
            assert!(!bare.has_handle());
            let mut out = Output::default();
            let full = with_stateid(state, |_| {});
            let short = full.0.get(..8).ok_or(BAD_STATE)?;
            assert_eq!(
                bare.operation(45, &mut Input(short), &mut out, Budget::UNLIMITED),
                Err(BAD_XDR)
            );
            assert_eq!(files.lock_open(state)?, id.other);
            assert!(free(&mut bare, state)?.0.is_empty());
            Ok(())
        })
    }

    // RFC 8881 8.2.3 and 16.2.3.1.2 (refutes audit bug B1): the (1, 0)
    // special stateid designates the current stateid in every operation that
    // takes a stateid, and "uses a stateid but returns none" leaves the
    // current stateid unchanged. FREE_STATEID takes a stateid, so it frees
    // the current one; with none established it is BAD_STATEID.
    #[test]
    fn free_stateid_current_stateid_follows_the_rfc() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node.clone()));
            assert_eq!(free(&mut files, special(1, 0)).err(), Some(BAD_STATE));
            let id = open(&mut files, b"owner")?;
            files.state = Some(id);
            assert_eq!(free(&mut files, special(1, 0)).err(), Some(LOCKS_HELD));
            let state = acquire(&mut files, id, 2, 0, 3)?;
            assert_eq!(free(&mut files, special(1, 0)).err(), Some(LOCKS_HELD));
            let state = release(&mut files, state, 0, 3)?;
            assert_eq!(files.state, Some(state));
            assert!(free(&mut files, special(1, 0)).is_ok());
            assert_eq!(files.state, Some(state));
            assert_eq!(files.lock_open(state), Err(BAD_STATE));
            // A new filehandle clears it.
            files.set(Handle::Real(node));
            assert_eq!(free(&mut files, special(1, 0)).err(), Some(BAD_STATE));
            Ok(())
        })
    }

    // RFC 8881 18.48: one status per stateid in order, open and lock
    // stateids alike, specials always BAD_STATEID, no error for non-OK codes.
    #[test]
    fn test_stateid_reports_each_stateid_in_order() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let id = open(&mut files, b"owner")?;
            let state = acquire(&mut files, id, 2, 0, 3)?;
            assert_eq!(test_ids(&files, &[])?, Vec::<u32>::new());
            let bad = StateId {
                seq: 1,
                other: Other([3; 12]),
            };
            let ids = [
                id,
                special(0, 0),
                state,
                special(0, 0xff),
                special(1, 0),
                StateId {
                    seq: u32::MAX,
                    other: Other([0; 12]),
                },
                bad,
                StateId { seq: 0, ..state },
                state.next(),
            ];
            assert_eq!(
                test_ids(&files, &ids)?,
                [0, 10025, 0, 10025, 10025, 10025, 10025, 0, 10025]
            );
            let state = acquire(&mut files, id, 2, 10, 3)?;
            assert_eq!(
                test_ids(&files, &[StateId { seq: 1, ..state }, state])?,
                [10024, 0]
            );
            let other = volume.compound(ClientId(2));
            assert_eq!(test_ids(&other, &[id, state])?, [10025, 10025]);
            Ok(())
        })
    }

    #[test]
    fn test_stateid_checks_its_count() -> Result<()> {
        fixture(|volume, _| {
            let files = volume.compound(ClientId(1));
            for count in [u32::MAX, 1, 4] {
                let mut args = Output::default();
                args.word(count);
                let r = files.test_stateids_wire(&mut Input(&args.0), &mut Output::default());
                assert_eq!(r, Err(BAD_XDR), "count {count}");
            }
            Ok(())
        })
    }

    #[test]
    fn final_client_release_retires_unlinked_handle_even_with_stale_claim() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node.clone()));
            open(&mut files, b"first")?;
            let mut other = volume.compound(ClientId(2));
            other.set(Handle::Real(node.clone()));
            open(&mut other, b"second")?;
            remove_item(volume)?;
            volume.release_clients(|id| id == ClientId(1))?;
            volume.lookup(&node.id)?;
            volume.release_clients(|id| id == ClientId(2))?;
            assert!(matches!(volume.lookup(&node.id), Err(STALE)));
            assert_eq!(open(&mut other, b"stale"), Err(STALE));
            Ok(())
        })
    }

    #[test]
    fn unlink_racing_last_close_retires_the_handle() -> Result<()> {
        for _ in 0..16 {
            fixture(|volume, node| {
                let mut files = volume.compound(ClientId(1));
                files.set(Handle::Real(node.clone()));
                let state = open(&mut files, b"closing")?;
                let mut args = Output::default();
                args.word(0);
                state.encode(&mut args);
                let start = std::sync::Barrier::new(2);
                std::thread::scope(|scope| {
                    let unlink = scope.spawn(|| {
                        start.wait();
                        remove_item(volume)
                    });
                    start.wait();
                    files.operation(
                        4,
                        &mut Input(&args.0),
                        &mut Output::default(),
                        Budget::UNLIMITED,
                    )?;
                    unlink.join().map_err(|_| BAD_STATE)?
                })?;
                assert!(matches!(volume.lookup(&node.id), Err(STALE)));
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn all_small_ranges() {
        for lo in 0..8 {
            for hi in lo..8 {
                for a in 0..8 {
                    for b in a..8 {
                        let mut result = Vec::new();
                        Region {
                            lo,
                            hi,
                            write: true,
                        }
                        .subtract(
                            Region {
                                lo: a,
                                hi: b,
                                write: false,
                            },
                            &mut result,
                        );
                        for byte in 0..8 {
                            let actual = result
                                .iter()
                                .filter(|r| (r.lo..=r.hi).contains(&byte))
                                .count();
                            assert_eq!(
                                actual,
                                usize::from((lo..=hi).contains(&byte) && !(a..=b).contains(&byte))
                            );
                        }
                    }
                }
            }
        }
    }

    pub(super) fn lock_args(
        kind: u32,
        reclaim: bool,
        open: StateId,
        lo: u64,
        len: u64,
    ) -> Result<Output> {
        let mut args = Output::default();
        args.words(&[kind, u32::from(reclaim)]);
        args.quad(lo);
        args.quad(len);
        args.words(&[1, 0]);
        open.encode(&mut args);
        args.word(0);
        args.quad(0);
        args.opaque(b"shared")?;
        Ok(args)
    }

    fn lockt_args(kind: u32, lo: u64, len: u64) -> Result<Output> {
        let mut args = Output::default();
        args.word(kind);
        args.quad(lo);
        args.quad(len);
        args.quad(0);
        args.opaque(b"shared")?;
        Ok(args)
    }

    fn locku_args(kind: u32, state: StateId, lo: u64, len: u64) -> Output {
        let mut args = Output::default();
        args.words(&[kind, 0]);
        state.encode(&mut args);
        args.quad(lo);
        args.quad(len);
        args
    }

    pub(super) fn run(files: &mut Files<'_>, op: u32, args: &Output) -> (Result<()>, Vec<u8>) {
        let mut out = Output::default();
        let status = files.operation(op, &mut Input(&args.0), &mut out, Budget::UNLIMITED);
        (status, out.0)
    }

    #[test]
    fn non_regular_files_get_the_type_error_of_rfc_8881_18_10_3() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let open = open(&mut files, b"a")?;
            let cases = [
                (Handle::Pseudo, 21),
                (Handle::Real(volume.root.clone()), 21),
                (Handle::Real(volume.open_child(&volume.root, b"dir")?), 21),
                (
                    Handle::Real(volume.open_child(&volume.root, b"link")?),
                    10029,
                ),
                (
                    Handle::Real(volume.open_child(&volume.root, b"fifo")?),
                    WRONG_TYPE.0,
                ),
            ];
            for (handle, expected) in cases {
                files.set(handle);
                for (op, args) in [
                    (12, lock_args(2, false, open, 0, 1)?),
                    (13, lockt_args(2, 0, 1)?),
                    (14, locku_args(2, open, 0, 1)),
                ] {
                    assert_eq!(
                        run(&mut files, op, &args).0,
                        Err(Status(expected)),
                        "op {op}"
                    );
                }
            }
            Ok(())
        })
    }

    #[test]
    fn an_out_of_range_locktype_is_an_xdr_error() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let open = open(&mut files, b"a")?;
            for kind in [0, 5, u32::MAX] {
                for (op, args) in [
                    (12, lock_args(kind, false, open, 0, 1)?),
                    (13, lockt_args(kind, 0, 1)?),
                    (14, locku_args(kind, open, 0, 1)),
                ] {
                    assert_eq!(
                        run(&mut files, op, &args).0,
                        Err(BAD_XDR),
                        "op {op} kind {kind}"
                    );
                }
            }
            Ok(())
        })
    }

    pub(super) fn denial(out: &[u8]) -> Result<(u64, u64)> {
        let mut x = Input(out);
        Ok((x.quad()?, x.quad()?))
    }

    #[test]
    fn a_finite_lock_ending_below_the_maximum_is_never_reported_as_eof() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node.clone()));
            let mut other = volume.compound(ClientId(2));
            other.set(Handle::Real(node));
            let open = open(&mut files, b"a")?;
            // Two writes merge into the inclusive range [0, 2^64-2].
            let first = acquire(&mut files, open, 2, 0, 10)?;
            assert_eq!(
                acquire(&mut files, open, 2, 10, u64::MAX - 10)?,
                first.next()
            );
            assert_eq!(
                lock(&volume.locks)?.first().map(|o| o.held.clone()),
                Some(vec![Region {
                    lo: 0,
                    hi: u64::MAX - 1,
                    write: true
                }])
            );
            // Length 2^64-1 means "to end of file" on the wire (§18.10.3),
            // so a finite conflict must be narrowed to a range that still
            // conflicts with the request (§18.11.4 allows any such range).
            let (status, out) = run(&mut other, 13, &lockt_args(1, 0, 1)?);
            assert_eq!(status, Err(DENIED));
            let (offset, length) = denial(&out)?;
            assert_ne!(length, u64::MAX);
            assert_eq!(offset, 0);
            let (status, out) = run(&mut other, 13, &lockt_args(1, u64::MAX - 1, 1)?);
            assert_eq!(status, Err(DENIED));
            assert_eq!(denial(&out)?, (u64::MAX - 1, 1));
            // Byte 2^64-1 itself is free.
            run(&mut other, 13, &lockt_args(2, u64::MAX, u64::MAX)?).0?;
            Ok(())
        })
    }

    #[test]
    fn open_does_not_advertise_a_callback_it_never_sends() -> Result<()> {
        fixture(|volume, node| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node));
            let mut args = Output::default();
            args.words(&[0, 3, 0]);
            args.quad(0);
            args.opaque(b"a")?;
            args.words(&[0, 4]);
            let mut out = Output::default();
            files.reclaimed()?;
            files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
            let mut x = Input(&out.0);
            StateId::decode(&mut x)?;
            x.word()?;
            x.quad()?;
            x.quad()?;
            let flags = x.word()?;
            assert_eq!(flags & 0x20, 0, "OPEN4_RESULT_MAY_NOTIFY_LOCK");
            assert_eq!(flags & 0x4, 0x4, "OPEN4_RESULT_LOCKTYPE_POSIX");
            Ok(())
        })
    }

    pub(super) const FIRST: ClientId = ClientId(1);
    pub(super) const SECOND: ClientId = ClientId(2);

    fn recovering(path: &Path) -> Result<Volume> {
        let mut volume = Volume::new(&path.join("v000"))?;
        volume.test_grace(path)?;
        Ok(volume)
    }

    // Both clients were eligible when the previous server stopped.
    pub(super) fn restart(test: impl FnOnce(&Volume, Arc<Node>) -> Result<()>) -> Result<()> {
        let path = std::env::temp_dir().join(format!(
            "glidenfs-lock-grace-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&path)?;
        std::fs::create_dir(path.join("v000"))?;
        std::fs::write(path.join("v000/item"), b"")?;
        let run = || -> Result<()> {
            {
                let before = recovering(&path)?;
                for (client, owner) in [(FIRST, &b"first"[..]), (SECOND, &b"second"[..])] {
                    before.confirm(client, owner, 1, None)?;
                    before.complete(client)?;
                    grace::Grant::install(before.grant(client, false)?, || Ok(()))?;
                }
            }
            let after = recovering(&path)?;
            after.confirm(FIRST, b"first", 1, None)?;
            after.confirm(SECOND, b"second", 1, None)?;
            let node = after.open_child(&after.root, b"item")?;
            test(&after, node)
        };
        let result = run();
        std::fs::remove_dir_all(path)?;
        result
    }

    pub(super) fn reclaim_open(files: &mut Files<'_>, owner: &[u8]) -> Result<StateId> {
        let mut args = Output::default();
        args.words(&[0, 3, 0]);
        args.quad(0);
        args.opaque(owner)?;
        args.words(&[0, 1, 0]); // OPEN4_NOCREATE, CLAIM_PREVIOUS, no delegation
        let mut out = Output::default();
        files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
        StateId::decode(&mut Input(&out.0))
    }

    #[test]
    fn lockt_waits_for_the_grace_period_like_lock() -> Result<()> {
        restart(|volume, node| {
            let mut stranger = volume.compound(ClientId(3));
            stranger.set(Handle::Real(node.clone()));
            // A reclaim is still pending: the table may be missing locks.
            assert_eq!(run(&mut stranger, 13, &lockt_args(2, 0, 1)?).0, Err(GRACE));
            for client in [FIRST, SECOND] {
                volume.complete(client)?;
            }
            run(&mut stranger, 13, &lockt_args(2, 0, 1)?).0?;
            Ok(())
        })
    }

    #[test]
    fn a_reclaim_that_conflicts_with_a_reclaimed_lock_is_reclaim_conflict() -> Result<()> {
        restart(|volume, node| {
            let mut first = volume.compound(FIRST);
            first.set(Handle::Real(node.clone()));
            let mut second = volume.compound(SECOND);
            second.set(Handle::Real(node));
            let a = reclaim_open(&mut first, b"first")?;
            let b = reclaim_open(&mut second, b"second")?;
            run(&mut first, 12, &lock_args(2, true, a, 0, 10)?).0?;
            let (status, _) = run(&mut second, 12, &lock_args(1, true, b, 5, 1)?);
            assert_eq!(status, Err(RECLAIM_CONFLICT));
            // Outside grace the same conflict is an ordinary denial.
            for client in [FIRST, SECOND] {
                volume.complete(client)?;
            }
            let (status, out) = run(&mut second, 12, &lock_args(1, false, b, 5, 1)?);
            assert_eq!(status, Err(DENIED));
            assert_eq!(denial(&out)?, (0, 10));
            Ok(())
        })
    }
}
