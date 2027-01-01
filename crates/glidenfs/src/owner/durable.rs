//! Making what a step decided true: on disk before anyone is told.
use super::*;
use glidenfs_kernels::ownership::room::listing;

impl Ownership {
    /// What is left to do after steps that may have changed the grants and
    /// told `proceed` to ask again.
    pub(super) fn effects(&self, table: &mut Table, proceed: &[OwnerId], recall: bool) -> Effects {
        let mut effects = Effects {
            generation: table.generation,
            flushes: std::mem::take(&mut table.flushes),
            ..Effects::default()
        };
        for owner in proceed {
            if let Some(peer) = table.peers.get(owner) {
                effects
                    .pushes
                    .push((*owner, Arc::clone(&peer.pusher), push::Call::Proceed));
            }
        }
        let now = Instant::now();
        let server = &table.server;
        for number in &server.recalled {
            table.asked.entry(number.0).or_insert(now);
        }
        table.asked.retain(|number, asked| {
            let out = server.grants.iter().any(|g| g.number.0 == *number)
                && server.recalled.contains(&GrantId(*number));
            if !out {
                let stats = &self.account.stats;
                stats.give_back.observe(now.duration_since(*asked));
            }
            out
        });
        if recall {
            // Owed to an owner that is away, too, while the table knows it.
            let (peers, server) = (&table.peers, &table.server);
            table.owed.retain(|owner| {
                let Some(peer) = peers.get(owner) else {
                    return server.logs.iter().any(|log| log.owner == *owner);
                };
                effects
                    .pushes
                    .push((*owner, Arc::clone(&peer.pusher), push::Call::Proceed));
                false
            });
            for grant in &table.server.grants {
                let due = table.server.recalled.contains(&grant.number)
                    && table
                        .recalled
                        .get(&grant.number.0)
                        .is_none_or(|sent| now.duration_since(*sent) >= RESEND);
                if due && let Some(peer) = table.peers.get(&grant.owner) {
                    table.recalled.insert(grant.number.0, now);
                    effects.pushes.push((
                        grant.owner,
                        Arc::clone(&peer.pusher),
                        push::Call::Recall(grant.number.0),
                    ));
                }
            }
        }
        let server = &table.server;
        let holding = |owner: &OwnerId| server.grants.iter().any(|g| g.owner == *owner);
        effects.holds = table
            .clients
            .iter()
            .map(|(owner, client)| (*client, holding(owner)))
            .collect();
        effects.granted = server.grants.iter().map(|g| g.owner).collect();
        effects.kept = promised(&server.grants, &server.rooms, None);
        effects.gone = std::mem::take(&mut table.gone);
        let peers = &table.peers;
        table
            .clients
            .retain(|owner, _| peers.contains_key(owner) || holding(owner));
        table.heard.retain(|owner, _| {
            peers.contains_key(owner) || server.logs.iter().any(|l| l.owner == *owner)
        });
        table
            .touched
            .retain(|owner, _| server.logs.iter().any(|l| l.owner == *owner));
        table
            .marks
            .retain(|owner, _| server.logs.iter().any(|l| l.owner == *owner));
        table
            .stuck
            .retain(|owner, _| server.logs.iter().any(|l| l.owner == *owner));
        table
            .walks
            .retain(|number, _| server.grants.iter().any(|g| g.number.0 == *number));
        table
            .waiting
            .retain(|number| server.grants.iter().any(|g| g.number == *number));
        table.kept.retain(&server.grants);
        table.indexes.retain(&server.grants);
        effects
    }

    /// Make what a step decided true: on disk before anyone is told. The
    /// answers of the steps that the flushes led to come back, per owner.
    pub(super) fn apply(&self, core: &Core, mut effects: Effects) -> Result<Vec<(OwnerId, Reply)>> {
        let mut answers = Vec::new();
        self.set_promise(effects.kept);
        loop {
            if let Err(status) = self.persist(effects.generation) {
                // Not dropped: the kernel waits for each of them.
                let mut table = lock(&self.table)?;
                table.flushes.append(&mut effects.flushes);
                table.gone.append(&mut effects.gone);
                return Err(status);
            }
            // After the table that no longer has their logs is on disk.
            for owner in effects.gone.drain(..) {
                if let Err(status) = self.forget(owner) {
                    // The next start removes the mark that was left.
                    report(format_args!("an ended owner not forgotten: {}", status.0));
                }
            }
            self.reached.retain(&effects.granted);
            for (client, holds) in effects.holds.drain(..) {
                core.set_owner(client, holds);
            }
            for (owner, pusher, call) in effects.pushes.drain(..) {
                if !pusher.push(&call) {
                    lock(&self.table)?.not_sent(owner, call);
                }
            }
            let Some((owner, upto)) = effects.flushes.pop() else {
                // Logs that ended give their memory back.
                let logs = lock(&self.table)?.server.logs.len();
                self.account.owner_logs(logs);
                self.publish()?;
                return Ok(answers);
            };
            let event = match self.make_durable(owner, upto) {
                Ok(()) => Event::SyncDone { owner, upto },
                Err(e) => {
                    report(format_args!("an owner's changes not written out: {e}"));
                    Event::SyncFailed { owner }
                }
            };
            let now = self.now();
            let mut rest = std::mem::take(&mut effects.flushes);
            let mut table = lock(&self.table)?;
            let out = table.step(event, now);
            answers.push((owner, out.reply));
            effects = self.effects(&mut table, &out.proceed, true);
            effects.flushes.append(&mut rest);
            self.set_promise(effects.kept);
        }
    }

    /// An owner whose log has gone leaves nothing of it behind: no ids it
    /// made, no mark. One that comes again starts as any
    /// new owner.
    fn forget(&self, owner: OwnerId) -> Result<()> {
        lock(&self.applying)?.remove(&owner);
        self.reached.drop_owner(owner);
        let store = lock(&self.store)?;
        // Checked under the store's lock: a new grant makes its file after.
        let back = lock(&self.table)?
            .server
            .logs
            .iter()
            .any(|log| log.owner == owner);
        if !back {
            store.remove_mark(owner).map_err(|e| {
                report(format_args!("an owner's mark not removed: {e}"));
                SERVERFAULT
            })?;
        }
        Ok(())
    }

    /// Make what the server has applied for `owner` durable up to `upto`:
    /// write out what it wrote, then move its mark. A file is forgotten only
    /// once the mark that covers it is on disk.
    fn make_durable(&self, owner: OwnerId, upto: Position) -> io::Result<()> {
        let (ids, files): (Vec<_>, Vec<_>) = self.touched_by(owner)?.into_iter().unzip();
        let unwritten = self.account.unwritten();
        let seen: Vec<_> = ids
            .into_iter()
            .map(|id| (id, unwritten.seen(&id)))
            .collect();
        let began = Instant::now();
        let written = touched::write_out(&files);
        if !files.is_empty() {
            self.account.stats.fsync.observe(began.elapsed());
        }
        if let Err(e) = written {
            // This sync fails for it; the next is asked afresh.
            files.iter().for_each(|file| file.told());
            return Err(e);
        }
        // The charges of what is closed below come back here.
        drop(files);
        {
            let store =
                lock(&self.store).map_err(|_status| io::Error::other("ownership store lock"))?;
            // Read under the store's lock, so no older figure is written last.
            let rooms = self
                .rooms_of(owner, Some(upto))
                .map_err(|_status| io::Error::other("ownership table lock"))?;
            store.mark(owner, upto, Some(&rooms))?;
        }
        for (id, bytes) in seen {
            unwritten.flushed(&id, bytes);
        }
        if let Some(touched) = lock(&self.table)
            .map_err(|_status| io::Error::other("ownership table lock"))?
            .touched
            .get_mut(&owner)
        {
            touched.written(upto.0);
        }
        Ok(())
    }

    /// The room a restart is to keep for each grant of `owner` whose log it
    /// reads as saved up to `upto`: what is left, and what the later changes
    /// took, which it runs again. With no `upto`, as far as the table says it
    /// is saved.
    pub(super) fn rooms_of(&self, owner: OwnerId, upto: Option<Position>) -> Result<Vec<Promise>> {
        let table = lock(&self.table)?;
        let server = &table.server;
        let log = server.logs.iter().find(|log| log.owner == owner);
        let upto = upto.unwrap_or_else(|| log.map_or(Position(0), |log| log.durable));
        Ok(listing(
            &server.grants,
            &server.rooms,
            &server.taken,
            owner,
            upto,
        ))
    }

    /// Write out the pages of every owner's files, for a volume past its
    /// share. A file that fails keeps that for its owner's sync to hear.
    pub(crate) fn write_out_pages(&self) {
        let files: Vec<_> = lock(&self.table).map_or_else(
            |_poisoned| Vec::new(),
            |table| table.touched.values().flat_map(Touched::files).collect(),
        );
        let files: Vec<_> = files.into_iter().map(|(_, file)| file).collect();
        if let Err(e) = touched::write_out(&files) {
            report(format_args!("an owner's writes not written out: {e}"));
        }
    }

    fn touched_by(&self, owner: OwnerId) -> io::Result<Vec<(ObjectId, Arc<Written>)>> {
        let table =
            lock(&self.table).map_err(|_status| io::Error::other("ownership table lock"))?;
        Ok(table
            .touched
            .get(&owner)
            .map(Touched::files)
            .unwrap_or_default())
    }

    /// Change `at` of `owner` is about to write to `id`: hold the file for the
    /// next sync, opened by `open` before the write. Without a descriptor for
    /// it, DELAY before anything is opened: the change is sent again.
    pub(super) fn touching(
        &self,
        owner: OwnerId,
        id: ObjectId,
        at: u64,
        open: impl FnOnce() -> Result<File>,
    ) -> Result<Arc<Written>> {
        let full = {
            let mut table = lock(&self.table)?;
            let touched = table.touched.entry(owner).or_default();
            if let Some(file) = touched.again(id, at) {
                return Ok(file);
            }
            touched.full()
        };
        let charge = match self.account.owners_data() {
            Some(charge) if !full => charge,
            spare => {
                drop(spare);
                self.close_idle(owner, full)?;
                self.account.owners_data().ok_or(DELAY)?
            }
        };
        let file = Written::new(open()?, charge);
        lock(&self.table)?
            .touched
            .entry(owner)
            .or_default()
            .hold(id, Arc::clone(&file), at);
        Ok(file)
    }

    /// Write out and close the files nothing is using: `owner`'s when it holds
    /// its most, every owner's when the volume has no descriptor. A file that
    /// cannot be written out stays, for its owner's sync to fail on.
    fn close_idle(&self, owner: OwnerId, full: bool) -> Result<()> {
        let idle: Vec<(OwnerId, Idle)> = lock(&self.table)?
            .touched
            .iter()
            .filter(|(of, _)| !full || **of == owner)
            .flat_map(|(of, touched)| touched.idle().map(|idle| (*of, idle)))
            .collect();
        idle.iter().for_each(|(_, idle)| idle.file.start());
        let unwritten = self.account.unwritten();
        let written: Vec<_> = idle
            .into_iter()
            .map(|(of, idle)| (of, unwritten.seen(&idle.id), idle))
            .filter(|(_, seen, idle)| match idle.file.wait() {
                Ok(()) => {
                    unwritten.flushed(&idle.id, *seen);
                    true
                }
                Err(e) => {
                    report(format_args!("an owner's writes not written out: {e}"));
                    false
                }
            })
            .collect();
        let mut table = lock(&self.table)?;
        for (of, _, idle) in written {
            if let Some(touched) = table.touched.get_mut(&of) {
                touched.close(idle);
            }
        }
        if full && table.touched.get(&owner).is_some_and(Touched::full) {
            return Err(DELAY);
        }
        Ok(())
    }

    pub(super) fn persist(&self, generation: u64) -> Result<()> {
        let mut store = lock(&self.store)?;
        if store.written() >= generation {
            return Ok(());
        }
        let (generation, bytes, told) = {
            let table = lock(&self.table)?;
            let told = crate::watch::watched().then(|| table.server.clone());
            (table.generation, store::encode(&table.server), told)
        };
        let bytes = bytes.map_err(|_malformed| SERVERFAULT)?;
        store.write(generation, &bytes).map_err(|e| {
            report(format_args!("ownership table not written: {e}"));
            SERVERFAULT
        })?;
        if let Some(table) = &told {
            crate::watch::tell(&crate::watch::Fact::Saved { table });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
