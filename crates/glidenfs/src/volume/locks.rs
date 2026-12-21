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
    name: "lock_owners_refused",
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
    fn modify(
        owners: &mut [Self],
        active: usize,
        range: Region,
        acquire: bool,
        refused: &crate::report::Counter,
    ) -> Result<StateId> {
        let (before, tail) = owners.split_at_mut_checked(active).ok_or(BAD_STATE)?;
        let (current, after) = tail.split_first_mut().ok_or(BAD_STATE)?;
        // Only a strict subrange unlock can grow the interval set.
        // RFC 8881 §18.12.4 permits LOCK_RANGE for a non-exact unlock.
        // Retain every lock and stateid so an exact release remains possible.
        let full = if acquire { DELAY } else { LOCK_RANGE };
        let held = current.changed_ranges(range, acquire);
        if held.len() > MAX_RANGES_PER_STATE {
            refused.bump("lock_limit_refused", &"ranges per lock state");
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
                    refused.bump("lock_limit_refused", &"ranges per lock state");
                    return Err(full);
                }
                total += remaining.len();
                changes.push((sibling, remaining));
            } else {
                total += sibling.held.len();
            }
        }
        if total > MAX_RANGES {
            refused.bump("lock_limit_refused", &"ranges per export");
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
            .ok_or_else(|| self.missing(id.other))?;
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
        let held = owners
            .iter()
            .position(|l| l.has_key(id.other) && l.client == self.client);
        // Revoked since the look above: this is its acknowledgement.
        let Some(p) = held else {
            budget.check(0)?;
            return match self.volume.courtesy.acknowledge(self.client, id.other)? {
                true => Ok(()),
                false => Err(BAD_STATE),
            };
        };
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
            .ok_or_else(|| self.missing(state.other))?;
        state.check(owners.get(index).ok_or(BAD_STATE)?.state)?;
        budget.check(16)?;
        let updated = Owner::modify(&mut owners, index, region, false, &self.volume.refused)?;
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
        grant: Option<&mut grace::Grant<'_>>,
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
        // Edge condition 1 of §8.4.3: the loser's reclaim authority is
        // recorded before anything of it is taken.
        let mut grant = grant;
        for &(client, _) in &gone {
            self.volume.forfeit(grant.as_deref_mut(), client)?;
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
        let mut grant = if test {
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
            self.revoke_yielding_locks(grant.as_mut(), &mut owners, &node, region)?;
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
                let refused = &self.volume.refused;
                refused.bump("lock_limit_refused", &"lock owners per export");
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
        let change = grace::Grant::install(grant, || {
            Owner::modify(&mut owners, active, region, true, &self.volume.refused)
        });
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
    use crate::status::STALE;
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

    // Kept: needs a poisoned handle-table lock, internal state with no wire path.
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

    // Kept: needs a poisoned handle-table lock, internal state with no wire path.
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

    // Kept: calls release_clients directly (the lease-expiry driver), which no client COMPOUND reaches.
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

    pub(super) fn run(files: &mut Files<'_>, op: u32, args: &Output) -> (Result<()>, Vec<u8>) {
        let mut out = Output::default();
        let status = files.operation(op, &mut Input(&args.0), &mut out, Budget::UNLIMITED);
        (status, out.0)
    }

    pub(super) fn denial(out: &[u8]) -> Result<(u64, u64)> {
        let mut x = Input(out);
        Ok((x.quad()?, x.quad()?))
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
}
