//! Export-local NFS byte-range locks. All remote access must go through this
//! instance. Lock ranges use inclusive ends so EOF needs no sentinel arithmetic.
use super::*;

const MAX_OWNERS: usize = 4096;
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
    fn parse(x: &mut Input<'_>, kind: u32) -> Result<Self> {
        let lo = x.quad()?;
        let hi = match x.quad()? {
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
}
impl Owner {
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
        let full = if acquire { DELAY } else { Status(10028) };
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
        let mut opens = lock(&self.opens)?;
        let mut locks = lock(&self.locks)?;
        // Acquire all fallible guards before changing any client state.
        let mut handles = lock(&self.handles)?;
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
            Handle::Pseudo => Err(Status(21)),
            Handle::Real(node) => match node.kind {
                fs::FileType::RegularFile => Ok(node.clone()),
                fs::FileType::Directory => Err(Status(21)),
                fs::FileType::Symlink => Err(Status(10029)),
                _ => Err(WRONG_TYPE),
            },
        }
    }

    pub(super) fn lock_open(&self, id: StateId) -> Result<Other> {
        let owners = lock(&self.volume.locks)?;
        let owner = owners
            .iter()
            .find(|l| l.client == self.client && l.has_key(id.other))
            .ok_or(BAD_STATE)?;
        id.check(owner.state)?;
        Ok(owner.open)
    }
    pub(super) fn release_locks(&self, id: &Other) -> Result<()> {
        lock(&self.volume.locks)?.retain(|l| l.open != *id);
        Ok(())
    }
    pub(super) fn locks(
        &mut self,
        op: u32,
        x: &mut Input<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        if op == 45 {
            let id = self.stateid(x, false)?;
            let opens = lock(&self.volume.opens)?;
            if let Some(open) = opens.get(&id.other).filter(|o| o.client == self.client) {
                id.check(open.id)?;
                return Err(Status(10037));
            }
            let mut owners = lock(&self.volume.locks)?;
            let p = owners
                .iter()
                .position(|l| l.has_key(id.other) && l.client == self.client)
                .ok_or(BAD_STATE)?;
            let owner = owners.get(p).ok_or(BAD_STATE)?;
            id.check(owner.state)?;
            if !owner.held.is_empty() {
                return Err(Status(10037));
            }
            budget.check(x, 0)?;
            owners.swap_remove(p);
            return Ok(());
        }
        let target = self.lockable();
        let kind = x.word()?;
        // nfs_lock_type4 is an XDR enum: a value outside 1..=4 does not decode.
        if !(1..=4).contains(&kind) {
            return Err(BAD_XDR);
        }
        let node = target?;
        if op == 13 {
            // A LOCKT answered before reclaims finish can hide unreclaimed
            // locks (§8.4.2.1). The RFC lists NFS4ERR_GRACE for LOCKT.
            self.volume.ordinary_io()?;
        }
        if op == 14 {
            x.word()?;
            let state = self.stateid(x, false)?;
            let region = Region::parse(x, kind)?;
            let mut owners = lock(&self.volume.locks)?;
            let index = owners
                .iter()
                .position(|l| {
                    l.has_key(state.other) && l.client == self.client && Arc::ptr_eq(&l.node, &node)
                })
                .ok_or(BAD_STATE)?;
            state.check(owners.get(index).ok_or(BAD_STATE)?.state)?;
            budget.check(x, 16)?;
            let updated = Owner::modify(&mut owners, index, region, false)?;
            updated.encode(out);
            self.state = Some(updated);
            return Ok(());
        }
        let grant = if op == 12 {
            match self.volume.grant(self.client, x.boolean()?)? {
                // A LOCK needs an OPEN. Its first grant can only be OPEN.
                Some(grace::Grant::First(..)) => return Err(BAD_STATE),
                grant => grant,
            }
        } else {
            None
        };
        let region = Region::parse(x, kind)?;
        let opens = lock(&self.volume.opens)?;
        let mut owners = lock(&self.volume.locks)?;
        let (key, name) = if op == 13 {
            x.quad()?;
            (Other([0; 12]), x.opaque(1024)?.to_vec())
        } else if x.boolean()? {
            x.word()?;
            let id = self.stateid(x, false)?;
            x.word()?;
            x.quad()?;
            let open = opens
                .get(&id.other)
                .filter(|o| o.client == self.client && Arc::ptr_eq(&o.node, &node))
                .ok_or(BAD_STATE)?;
            id.check(open.id)?;
            (id.other, x.opaque(1024)?.to_vec())
        } else {
            let id = self.stateid(x, false)?;
            x.word()?;
            let owner = owners
                .iter()
                .find(|l| l.has_key(id.other) && l.client == self.client)
                .ok_or(BAD_STATE)?;
            id.check(owner.state)?;
            (owner.open, owner.name.clone())
        };
        if op == 12 {
            let open = opens.get(&key).ok_or(BAD_STATE)?;
            if open.client != self.client || !Arc::ptr_eq(&node, &open.node) {
                return Err(BAD_STATE);
            }
            let need = if region.write { 2 } else { 1 };
            if open.access & need == 0 {
                return Err(Status(10038));
            }
        }
        let mut prior = None;
        for (i, other) in owners.iter().enumerate() {
            if !Arc::ptr_eq(&other.node, &node) {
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
                if matches!(grant, Some(grace::Grant::Reclaim(..))) {
                    // §15.1.9.5: the reclaim, not an ordinary request, lost.
                    return Err(Status(10035));
                }
                let (offset, length) = conflict.denied(region);
                out.quad(offset);
                out.quad(length);
                out.word(if conflict.write { 2 } else { 1 });
                out.quad(other.client.0);
                out.opaque(&other.name)?;
                return Err(Status(10010));
            }
        }
        if op == 13 {
            return Ok(());
        }
        budget.check(x, 16)?;
        let active = if let Some(index) = prior {
            index
        } else {
            if owners.len() >= MAX_OWNERS {
                return Err(DELAY);
            }
            let mut state = StateId::new()?;
            if opens.contains_key(&state.other) || owners.iter().any(|o| o.has_key(state.other)) {
                return Err(DELAY);
            }
            state.seq = 0;
            let index = owners.len();
            owners.push(Owner {
                state,
                open: key,
                node,
                client: self.client,
                name,
                held: Vec::new(),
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
mod tests {
    use super::*;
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
        files.open(&mut Input(&args.0), &mut out, true, Budget::UNLIMITED)?;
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
        files.locks(12, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
        StateId::decode(&mut Input(&out.0))
    }

    fn probe(files: &mut Files<'_>, kind: u32, byte: u64) -> Result<()> {
        let mut args = Output::default();
        args.word(kind);
        args.quad(byte);
        args.quad(1);
        args.quad(0);
        args.opaque(b"shared")?;
        files.locks(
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
            assert_eq!(probe(&mut other, 1, 1), Err(Status(10010)));
            probe(&mut other, 1, 2)?;
            assert_eq!(probe(&mut other, 2, 2), Err(Status(10010)));
            assert_eq!(probe(&mut other, 1, 6), Err(Status(10010)));
            probe(&mut files, 2, 6)?;

            // Unlocking via A also removes B's byte 3. Only A advances.
            let mut args = Output::default();
            args.words(&[2, 0]);
            left.encode(&mut args);
            args.quad(3);
            args.quad(1);
            files.locks(
                14,
                &mut Input(&args.0),
                &mut Output::default(),
                Budget::UNLIMITED,
            )?;
            assert_eq!(files.state, Some(left.next()));
            assert_eq!(files.lock_open(right)?, b.other);
            probe(&mut other, 2, 3)?;
            assert_eq!(probe(&mut other, 2, 4), Err(Status(10010)));

            let mut args = Output::default();
            args.word(0);
            b.encode(&mut args);
            files.close(
                &mut Input(&args.0),
                &mut Output::default(),
                Budget::UNLIMITED,
            )?;
            probe(&mut other, 2, 4)?;
            assert_eq!(probe(&mut other, 1, 6), Err(Status(10010)));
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
                files.locks(
                    14,
                    &mut Input(&args.0),
                    &mut Output::default(),
                    Budget::UNLIMITED
                ),
                Err(Status(10028))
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
            files.locks(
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
                    files.close(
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

    const BAD_XDR_STATUS: Status = Status(10036);

    fn lock_args(kind: u32, reclaim: bool, open: StateId, lo: u64, len: u64) -> Result<Output> {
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

    fn run(files: &mut Files<'_>, op: u32, args: &Output) -> (Result<()>, Vec<u8>) {
        let mut out = Output::default();
        let status = files.locks(op, &mut Input(&args.0), &mut out, Budget::UNLIMITED);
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
                (
                    Handle::Real(volume.open_child(&volume.root, b"dir")?),
                    21,
                ),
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
                    assert_eq!(run(&mut files, op, &args).0, Err(Status(expected)), "op {op}");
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
                        Err(BAD_XDR_STATUS),
                        "op {op} kind {kind}"
                    );
                }
            }
            Ok(())
        })
    }

    fn denial(out: &[u8]) -> Result<(u64, u64)> {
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
            assert_eq!(status, Err(Status(10010)));
            let (offset, length) = denial(&out)?;
            assert_ne!(length, u64::MAX);
            assert_eq!(offset, 0);
            let (status, out) = run(&mut other, 13, &lockt_args(1, u64::MAX - 1, 1)?);
            assert_eq!(status, Err(Status(10010)));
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
            files.open(&mut Input(&args.0), &mut out, true, Budget::UNLIMITED)?;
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

    const FIRST: ClientId = ClientId(1);
    const SECOND: ClientId = ClientId(2);

    fn recovering(path: &Path) -> Result<Volume> {
        let mut volume = Volume::new(&path.join("v000"))?;
        volume.test_grace(path)?;
        Ok(volume)
    }

    // Both clients were eligible when the previous server stopped.
    fn restart(test: impl FnOnce(&Volume, Arc<Node>) -> Result<()>) -> Result<()> {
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
                    before.complete(client, || Ok(()))?;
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

    fn reclaim_open(files: &mut Files<'_>, owner: &[u8]) -> Result<StateId> {
        let mut args = Output::default();
        args.words(&[0, 3, 0]);
        args.quad(0);
        args.opaque(owner)?;
        args.words(&[0, 1, 0]); // OPEN4_NOCREATE, CLAIM_PREVIOUS, no delegation
        let mut out = Output::default();
        files.open(&mut Input(&args.0), &mut out, false, Budget::UNLIMITED)?;
        StateId::decode(&mut Input(&out.0))
    }

    #[test]
    fn lockt_waits_for_the_grace_period_like_lock() -> Result<()> {
        restart(|volume, node| {
            let mut stranger = volume.compound(ClientId(3));
            stranger.set(Handle::Real(node.clone()));
            // A reclaim is still pending: the table may be missing locks.
            assert_eq!(
                run(&mut stranger, 13, &lockt_args(2, 0, 1)?).0,
                Err(Status(10013))
            );
            for client in [FIRST, SECOND] {
                volume.complete(client, || Ok(()))?;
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
            assert_eq!(status, Err(Status(10035)));
            // Outside grace the same conflict is an ordinary denial.
            for client in [FIRST, SECOND] {
                volume.complete(client, || Ok(()))?;
            }
            let (status, out) = run(&mut second, 12, &lock_args(1, false, b, 5, 1)?);
            assert_eq!(status, Err(Status(10010)));
            assert_eq!(denial(&out)?, (0, 10));
            Ok(())
        })
    }
}
