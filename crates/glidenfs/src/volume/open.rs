//! OPEN, CLOSE and the stateid-resolved read path of the current handle.
use super::{
    args::{self, Claim},
    namespace::Attributes,
    *,
};
use crate::status::{
    BAD_STATE, DELAY, INVAL, ISDIR, LOCKED, NO_GRACE, NOENT, OPENMODE, RECLAIM_BAD,
    RECLAIM_CONFLICT, SERVERFAULT, SHARE_DENIED, STALE,
};
use std::sync::MutexGuard;

/// OPEN4args past its claim gates (RFC 8881 18.16.1).
struct OpenArgs<'x> {
    requested: u32,
    access: u32,
    want: u32,
    deny: u32,
    shares: Scan,
    owner: &'x [u8],
    create: Creation,
    attrs: Attributes,
    claim: Claim<'x>,
}

/// Where an OPEN lands: the existing node, or a name to publish a staged file under.
struct Target<'x> {
    current: Option<Arc<Node>>,
    publish: Option<&'x [u8]>,
    sync_parent: Option<File>,
}

/// The open table, locked.
type OpenTable<'o> = MutexGuard<'o, HashMap<Other, Open>>;

/// What the deny scan learned from the existing opens of one node.
struct Scanned<'o> {
    grants: Grants,
    upgrade: Option<(StateId, &'o Arc<data::Descriptor>)>,
    requested_fd: Option<&'o Arc<data::Descriptor>>,
    both_fd: Option<&'o Arc<data::Descriptor>>,
}

impl Files<'_> {
    fn open_args<'x>(
        &self,
        req: &args::OpenRequest<'x>,
    ) -> Result<(OpenArgs<'x>, Option<grace::Grant<'_>>)> {
        let requested = req.requested;
        let access = requested & 3;
        let want = requested & 0xff00;
        if requested & !0x3ff03 != 0 || want > 0x500 {
            return Err(INVAL);
        }
        let deny = req.deny;
        let shares = Scan::new(Modes { access, deny }).ok_or(INVAL)?;
        let (create, attrs) = req.create.as_ref().map_err(|e| *e)?;
        let claim = req.claim.ok_or(SERVERFAULT)?;
        // RFC 8881 18.16.3: CLAIM_DELEGATE_CUR and CLAIM_DELEG_CUR_FH are
        // valid during and after grace, so RECLAIM_COMPLETE state never
        // gates them. No delegation is ever granted, so the stateid they
        // present designates nothing.
        match claim {
            Claim::DelegateCur(file) => {
                component(file)?;
                return Err(BAD_STATE);
            }
            Claim::DelegCurFh => return Err(BAD_STATE),
            _ => {}
        }
        let grant = self
            .volume
            .grant(self.client, matches!(claim, Claim::Previous(_)))?;
        #[cfg(test)]
        crate::nfs::seam::after_open_grant();
        // RFC 8881 18.16.3 lets a server decline CLAIM_DELEGATE_PREV and
        // CLAIM_DELEG_PREV_FH, and 15.2 omits NOTSUPP from OPEN. This server
        // never grants a delegation and CREATE_SESSION purges the previous
        // incarnation's state, so the client "has no current role in
        // reclaiming" one (15.1.9.3): NO_GRACE, after the GRACE gate above.
        match claim {
            Claim::DelegatePrev(file) => {
                component(file)?;
                return Err(NO_GRACE);
            }
            Claim::DelegPrevFh => return Err(NO_GRACE),
            _ => {}
        }
        // 18.16.3: OPEN4_CREATE names the file, so the claim must carry a
        // name: CLAIM_NULL (or a delegation claim). CLAIM_PREVIOUS and
        // CLAIM_FH carry none, so a create with them is INVAL.
        if matches!(claim, Claim::Previous(_) | Claim::Fh) && !matches!(create, Creation::Existing)
        {
            return Err(INVAL);
        }
        // open_delegation_type4 is an XDR enum (RFC 4506 4.3): NONE, READ,
        // WRITE, NONE_EXT. No delegation is ever granted, so claiming one
        // is a reclaim that could not have existed (RFC 8881 15.1.9.4).
        if matches!(claim, Claim::Previous(1..=3)) {
            return Err(RECLAIM_BAD);
        }
        let args = OpenArgs {
            requested,
            access,
            want,
            deny,
            shares,
            owner: req.owner,
            create: *create,
            attrs: attrs.clone(),
            claim,
        };
        Ok((args, grant))
    }

    fn open_target<'x>(&self, parent: &Arc<Node>, args: &mut OpenArgs<'x>) -> Result<Target<'x>> {
        let mut target = Target {
            current: None,
            publish: None,
            sync_parent: None,
        };
        match args.claim {
            Claim::Null(name) => {
                let name = component(name)?;
                match self.volume.open_child(parent, name) {
                    Ok(node) => {
                        args.create.existing(&node, &mut args.attrs)?;
                        if matches!(args.create, Creation::Exclusive(_)) {
                            target.sync_parent = Some(parent.directory()?);
                        }
                        target.current = Some(node);
                    }
                    Err(NOENT) if !matches!(args.create, Creation::Existing) => {
                        target.sync_parent = Some(parent.directory()?);
                        target.publish = Some(name);
                    }
                    Err(e) => return Err(e),
                }
            }
            Claim::Previous(_) | Claim::Fh => target.current = Some(parent.clone()),
            // Delegation claims returned in `open_args`.
            _ => return Err(SERVERFAULT),
        }
        Ok(target)
    }

    // Serialize new denies and truncation with outstanding anonymous I/O,
    // including through hard links. Do not wait with the parent directory
    // locked. A newly staged file has no other users.
    fn open_exclusive<'n>(
        current: &'n Option<Arc<Node>>,
        args: &OpenArgs<'_>,
    ) -> Result<Option<std::sync::RwLockWriteGuard<'n, ()>>> {
        match current {
            Some(node) if args.deny != 0 || args.attrs.size.is_some() => {
                Ok(Some(node.anonymous.try_write().map_err(|e| match e {
                    TryLockError::WouldBlock => DELAY, // DELAY
                    TryLockError::Poisoned(_) => SERVERFAULT,
                })?))
            }
            _ => Ok(None),
        }
    }

    // A union of the requested and previous modes can only be the original
    // request or READ|WRITE, so collect both descriptors in the deny scan.
    fn scan_opens<'o>(
        &self,
        opens: &'o HashMap<Other, Open>,
        current: Option<&Arc<Node>>,
        args: &mut OpenArgs<'_>,
    ) -> Result<Scanned<'o>> {
        let mut scanned = Scanned {
            grants: Grants::default(),
            upgrade: None,
            requested_fd: None,
            both_fd: None,
        };
        scanned.grants.add(args.access, args.deny);
        //= rfc8881.txt#section-9.7
        //# file_state used in the algorithm includes bits that reflect all
        //# current opens, including those for the open-owner making the new OPEN request.
        for other in opens
            .values()
            .filter(|o| current.is_some_and(|n| Arc::ptr_eq(n, &o.node)))
        {
            let same = other.client == self.client && other.owner == args.owner;
            let held = Modes {
                access: other.access,
                deny: other.deny,
            };
            if !args.shares.add(held, same) {
                // A reclaim that collides with another reclaimed share is
                // RECLAIM_CONFLICT (RFC 8881 15.1.9.5), as for LOCK.
                return Err(if matches!(args.claim, Claim::Previous(_)) {
                    RECLAIM_CONFLICT
                } else {
                    SHARE_DENIED
                });
            }
            if other.access == args.access {
                scanned.requested_fd = Some(&other.fd);
            }
            if other.access == 3 {
                scanned.both_fd = Some(&other.fd);
            }
            if same {
                scanned.upgrade = Some((other.id.next(), &other.fd));
                scanned.grants = other.grants;
                scanned.grants.add(args.access, args.deny);
            }
        }
        Ok(scanned)
    }

    // RFC 8881 §8.4.3: state under an expired lease "MUST be revoked as
    // necessary so as to avoid interfering with such conflicting requests".
    // Revoke each open of another client that `conflicts` and whose holder
    // yields, with the lock states under it, and remember them as revoked.
    pub(super) fn revoke_yielding_opens(
        &self,
        mut grant: Option<&mut grace::Grant<'_>>,
        opens: &mut HashMap<Other, Open>,
        node: &Arc<Node>,
        conflicts: impl Fn(&Open) -> bool,
    ) -> Result<()> {
        let mut gone = Vec::new();
        for open in opens
            .values()
            .filter(|o| o.client != self.client && Arc::ptr_eq(&o.node, node) && conflicts(o))
        {
            if self.volume.courtesy.yields(open.client)? {
                gone.push((open.client, open.id.other));
            }
        }
        if gone.is_empty() {
            return Ok(());
        }
        // Edge condition 1 of §8.4.3: record each loser's reclaim authority
        // as gone before anything of it is taken.
        #[cfg(test)]
        crate::nfs::seam::before_revoke();
        for &(client, _) in &gone {
            self.volume.forfeit(grant.as_deref_mut(), client)?;
        }
        // Take every fallible guard before changing state.
        let mut locks = lock(&self.volume.locks)?;
        let mut handles = if node.detached() {
            Some(lock(&self.volume.handles)?)
        } else {
            None
        };
        for &(client, open) in &gone {
            let mut lost = locks::Owner::under(&locks, &open);
            lost.push(open);
            self.volume.courtesy.revoke(client, lost)?;
        }
        for (_, open) in &gone {
            locks::Owner::release(&mut locks, open);
            opens.remove(open);
        }
        if let Some(handles) = handles.as_mut()
            && !opens.values().any(|o| Arc::ptr_eq(node, &o.node))
        {
            handles.forget(node);
        }
        Ok(())
    }

    fn encode_open_reply(
        out: &mut Output,
        args: &OpenArgs<'_>,
        state: StateId,
        change: (u64, u64),
    ) -> Result<()> {
        state.encode(out);
        change_info(out, change.0, change.1);
        // LOCKTYPE_POSIX only: nothing sends CB_NOTIFY_LOCK, so MAY_NOTIFY_LOCK
        // (0x20) would promise a callback that never comes (§18.16.3).
        out.word(0x04);
        attrs::bitmap(out, args.attrs.bits)?;
        match args.want {
            0 if args.requested & 0x30000 == 0 => out.word(0),
            0x400 => out.words(&[3, 0]), // WND4_NOT_WANTED
            0x500 => out.words(&[3, 7]), // WND4_CANCELLED
            _ => out.words(&[3, 3]),     // WND4_NOT_SUPP_FTYPE
        }
        Ok(())
    }

    /// Revoke the opens of other clients that this OPEN's share modes
    /// conflict with and whose holders yield (RFC 8881 §8.4.3).
    fn yield_to_open(
        &self,
        grant: Option<&mut grace::Grant<'_>>,
        opens: &mut HashMap<Other, Open>,
        current: Option<&Arc<Node>>,
        args: &OpenArgs<'_>,
    ) -> Result<()> {
        // A CLAIM_FH compound can hold an Arc across final retirement.
        if let Some(node) = current
            && node.detached()
            && !Arc::ptr_eq(node, &self.volume.pinned(&node.id)?.ok_or(STALE)?)
        {
            return Err(STALE);
        }
        if let Some(node) = current {
            let request = Modes {
                access: args.access,
                deny: args.deny,
            };
            // The share check of §9.7, as `scan_opens` makes it.
            self.revoke_yielding_opens(grant, opens, node, |o| {
                let held = Modes {
                    access: o.access,
                    deny: o.deny,
                };
                Scan::new(request).is_some_and(|mut scan| !scan.add(held, false))
            })?;
        }
        Ok(())
    }

    /// The stateid this OPEN answers with, and the open it replaces: the
    /// upgrade's own, or a fresh one while the open table has room.
    fn open_stateid<'d>(
        &self,
        upgrade: Option<(StateId, &'d Arc<data::Descriptor>)>,
        held: usize,
    ) -> Result<(StateId, Option<&'d Arc<data::Descriptor>>)> {
        if let Some((next, old)) = upgrade {
            return Ok((next, Some(old)));
        }
        let fresh = self.volume.fresh_stateid()?;
        // Only a CLOSE frees a record, and the program that holds these may
        // be the one asking: DELAY would be retried for ever. §15.1.1.6:
        // SERVERFAULT is "an error ... that does not map to any of the
        // specific legal NFSv4.1 protocol error values".
        if held >= self.volume.open_limit {
            self.volume.open_refused.bump(
                "open_table_refused",
                &format_args!("{held} files open, the most this export holds"),
            );
            return Err(SERVERFAULT);
        }
        Ok((fresh, None))
    }

    /// OPEN of an existing file with a size attribute: truncate or extend it
    /// behind the writeback barrier.
    fn resize_for_open(
        &self,
        node: &Arc<Node>,
        size: Option<u64>,
        fd: &data::Descriptor,
    ) -> Result<()> {
        if let Some(size) = size {
            let _barrier = node.barrier(&self.volume.writeback)?;
            node.modify(|| fd.set_len(size))?;
            self.volume.writeback.sync(fd)?;
        }
        Ok(())
    }

    /// Link the staged file under `name` and register its node. A failed
    /// publication retires the node with the open table released first, so the
    /// guard is taken by value and handed back on success.
    fn publish_staged<'o>(
        &self,
        parent: &Arc<Node>,
        name: &[u8],
        fd: &data::Descriptor,
        opens: OpenTable<'o>,
    ) -> Result<(Arc<Node>, OpenTable<'o>)> {
        let node = self.volume.pin(fd.try_clone()?, cache::Source::Staged)?;
        let staged = format!("/proc/self/fd/{}", fd.as_raw_fd());
        if let Err(e) = self.volume.publish(parent, name, || {
            mutate_namespace([parent, &node], || {
                fs::linkat(fs::CWD, staged, &parent.file, name, AtFlags::SYMLINK_FOLLOW)?;
                self.volume.remember(&node, parent, name)
            })
        }) {
            node.detached.store(true, Ordering::Release);
            drop(opens);
            self.volume.retire(&node)?;
            return Err(e);
        }
        Ok((node, opens))
    }

    pub(crate) fn open_request(
        &mut self,
        req: &args::OpenRequest<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        self.volume.writeback.ready()?;
        let (mut args, mut grant) = self.open_args(req)?;
        let parent = self.node()?;
        let _guard = lock(&parent.namespace)?;
        let before = parent.change()?;
        let Target {
            current,
            publish,
            sync_parent,
        } = self.open_target(&parent, &mut args)?;
        // Preflight the reply before staging or changing a file.
        budget.open(args.attrs.bits, args.requested)?;
        args.attrs.check_size(self.volume.max_file_size)?;
        let mut fresh = match &current {
            Some(node) => reopen(node, args.access)?,
            None => args
                .create
                .stage(&parent, &args.attrs, args.access, &self.volume.writeback)?,
        };
        let _exclusive = Self::open_exclusive(&current, &args)?;
        let mut opens = lock(&self.volume.opens)?;
        self.yield_to_open(grant.as_mut(), &mut opens, current.as_ref(), &args)?;
        let Scanned {
            grants,
            upgrade,
            requested_fd,
            both_fd,
        } = self.scan_opens(&opens, current.as_ref(), &mut args)?;
        // Only reopen for an upgrade after every reservation has passed.
        let granted = args.shares.granted();
        if granted.access != args.access {
            fresh = reopen(current.as_ref().ok_or(BAD_STATE)?, granted.access)?;
        }
        let Modes { access, deny } = granted;
        let (state, replacing) = self.open_stateid(upgrade, opens.len())?;
        let fd = self.volume.data_slots.retain(
            fresh,
            if access == 3 { both_fd } else { requested_fd },
            replacing,
        )?;
        let (node, after) = grace::Grant::install(grant, || {
            let (node, mut opens) = match &current {
                Some(node) => {
                    self.resize_for_open(node, args.attrs.size, &fd)?;
                    (node.clone(), opens)
                }
                None => {
                    let name = publish.ok_or(INVAL)?;
                    self.publish_staged(&parent, name, &fd, opens)?
                }
            };
            if let Some(dir) = sync_parent {
                self.volume.writeback.sync(&dir)?;
            }
            let after = parent.change()?;
            opens.insert(
                state.other,
                Open {
                    id: state,
                    grants,
                    owner: args.owner.to_vec(),
                    client: self.client,
                    node: node.clone(),
                    fd,
                    access,
                    deny,
                },
            );
            Ok((node, after))
        })?;
        self.set(Handle::Real(node));
        self.state = Some(state);
        Self::encode_open_reply(out, &args, state, (before, after))
    }
    pub(super) fn fd(&self, id: StateId, access: u32) -> Result<IoFile<'_>> {
        // The pseudo-root is a directory: READ, WRITE and size SETATTR have no
        // ROFS arm for it (RFC 8881 §§18.22.3, 18.32.4, 18.30.4).
        let Handle::Real(node) = self.handle()? else {
            return Err(ISDIR);
        };
        let id = self.resolve(id, false)?;
        if (id.seq == 0 && id.other.0 == [0; 12])
            || (id.seq == u32::MAX && id.other.0 == [0xff; 12])
        {
            // No bypass for all-ones READ. Keep the share check valid until
            // this anonymous operation finishes, including size SETATTR.
            // Taken first: the recovery book ranks above `anonymous`.
            let mut hold = self.volume.recovery_hold()?;
            let shares = node.anonymous.read().map_err(|e| {
                crate::sync::poisoned(&e);
                SERVERFAULT
            })?;
            let mut opens = lock(&self.volume.opens)?;
            // A deny mode held under an expired lease does not refuse this.
            self.revoke_yielding_opens(hold.as_mut(), &mut opens, node, |o| o.deny & access != 0)?;
            if opens
                .values()
                .any(|o| Arc::ptr_eq(&o.node, node) && o.deny & access != 0)
            {
                return Err(LOCKED);
            }
            drop((opens, hold));
            #[cfg(test)]
            crate::nfs::seam::mid_anonymous_io();
            return Ok(IoFile::Anonymous {
                file: reopen(node, access)?,
                _shares: shares,
            });
        }
        let opens = lock(&self.volume.opens)?;
        let (open, current) = match opens.get(&id.other) {
            Some(o) => (o, o.id),
            None => {
                let (key, state) = self.lock_entry(id)?;
                (
                    opens.get(&key).ok_or_else(|| self.missing(id.other))?,
                    state,
                )
            }
        };
        if open.client != self.client || !Arc::ptr_eq(node, &open.node) {
            return Err(BAD_STATE);
        }
        id.check(current)?;
        if open.access & access == 0 {
            return Err(OPENMODE);
        }
        Ok(IoFile::Open(open.fd.clone()))
    }
    pub(super) fn close(&mut self, id: StateId, out: &mut Output, budget: Budget) -> Result<()> {
        let state = self.resolve(id, true)?;
        let node = self.stateid_node()?;
        let mut opens = lock(&self.volume.opens)?;
        let open = opens
            .get(&state.other)
            .ok_or_else(|| self.missing(state.other))?;
        if open.client != self.client || !Arc::ptr_eq(&node, &open.node) {
            return Err(BAD_STATE);
        }
        state.check(open.id)?;
        budget.check(16)?;
        // Take every fallible guard before changing state, so CLOSE either
        // releases everything or returns an error with all state intact
        // (RFC 8881 18.2.4) and a retry reaches the same outcome.
        let mut locks = lock(&self.volume.locks)?;
        let mut handles = if node.detached() {
            Some(lock(&self.volume.handles)?)
        } else {
            None
        };
        locks::Owner::release(&mut locks, &state.other);
        opens.remove(&state.other);
        self.state = None;
        if let Some(handles) = handles.as_mut()
            && !opens.values().any(|o| Arc::ptr_eq(&node, &o.node))
        {
            handles.forget(&node);
        }
        out.words(&[u32::MAX, 0, 0, 0]);
        Ok(())
    }
    pub(super) fn read(
        &self,
        args: &args::ReadArgs,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let fd = self.fd(args.stateid, 1)?;
        let offset = args.offset;
        let request = args.count as usize;
        let count = request
            .min(65536)
            .min(budget.available().saturating_sub(8) & !3);
        // An empty read at EOF is valid. A short read before EOF must
        // leave enough space to make progress on the next request.
        if count == 0 && request != 0 && offset < fd.metadata()?.len() {
            budget.check(12)?;
        }
        let pos = out.0.len();
        out.words(&[0, 0]);
        let start = out.0.len();
        out.0.resize(start + count, 0);
        // An offset above i64::MAX is past any file: pread would reject it
        // as negative. RFC 8881 18.22.3 answers OK, no data, eof TRUE.
        let n = if i64::try_from(offset).is_ok() {
            fd.read_at(out.0.get_mut(start..).ok_or(BAD_XDR)?, offset)?
        } else {
            0
        };
        out.0.resize(start + n.next_multiple_of(4), 0);
        let eof = offset.saturating_add(n as u64) >= fd.metadata()?.len();
        out.patch(pos, u32::from(eof))?;
        // discard: TryFromIntError carries no information; the size is the caller's
        out.patch(pos + 4, u32::try_from(n).map_err(|_| BAD_XDR)?)?;
        Ok(())
    }
}
