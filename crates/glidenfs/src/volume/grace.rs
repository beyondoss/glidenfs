//! RFC 8881 §§8.4.2.1, 8.4.4. Record which client incarnations may
//! reclaim, not every byte range. Clients must honestly describe lost state.
//! No new conflicting state until every eligible client has finished or
//! remaining eligibility has been durably withdrawn at the deadline.
use super::*;
use crate::status::{COMPLETE_ALREADY, DELAY, GRACE, IO, NO_GRACE, SERVERFAULT};
use glidenfs_kernels::grace::{
    Admission, Completion, Request, Standing, admit, complete, completion, forfeit, reclaim_needed,
};
use snapshot::{Kind, Records, Snapshot};
use std::{
    collections::BTreeSet,
    sync::{MutexGuard, OnceLock},
    time::{Duration, Instant},
};

type Record = [u8; 32];

struct Client {
    record: Record,
}

pub(super) struct Book {
    clients: HashMap<ClientId, Client>,
    records: Records,
    extension: Option<Instant>,
    pending: BTreeSet<Record>,
}

pub(super) struct Grace {
    key: [u8; 32],
    snapshot: Snapshot,
    book: Mutex<Book>,
    deadline: OnceLock<Instant>,
    waiting: AtomicBool,
    failed: AtomicBool,
}

impl Grace {
    pub(super) fn load(root: &Path, key: [u8; 32]) -> io::Result<Self> {
        let (snapshot, records) = Snapshot::load(root, &key)?;
        Ok(Self {
            key,
            snapshot,
            waiting: AtomicBool::new(!records.is_empty()),
            failed: AtomicBool::new(false),
            deadline: OnceLock::new(),
            book: Mutex::new(Book {
                clients: HashMap::new(),
                pending: records.keys().copied().collect(),
                records,
                extension: None,
            }),
        })
    }

    /// Check the loaded snapshot against the epoch counter and stamp later
    /// snapshots with this instance's epoch. A failure stops startup.
    pub(super) fn bind(
        &mut self,
        bind: impl FnOnce(Option<u64>) -> io::Result<u64>,
    ) -> io::Result<()> {
        let epoch = bind(self.snapshot.loaded())?;
        self.snapshot.stamp_with(epoch);
        Ok(())
    }

    fn record(&self, owner: &[u8], verifier: u64) -> Record {
        let mut record = *blake3::Hasher::new_keyed(&self.key)
            .update(b"glidenfs/client/v1")
            .update(owner)
            .finalize()
            .as_bytes();
        if let Some(bytes) = record.last_chunk_mut::<8>() {
            *bytes = verifier.to_be_bytes();
        }
        record
    }

    fn persist(&self, book: &Book) -> Result<()> {
        self.snapshot.store(&book.records).map_err(|err| {
            // A failure after rename has an uncertain outcome. Never try
            // to recover by overwriting it with later in-memory changes.
            crate::server::report(format_args!(
                "recovery snapshot write failed, new state refused: {err}"
            ));
            self.failed.store(true, Ordering::Release);
            IO
        })
    }

    fn finish_if_empty(&self, book: &Book) {
        if book.pending.is_empty() {
            self.waiting.store(false, Ordering::Release);
        }
    }

    fn enter(&self, now: impl FnOnce() -> Instant) -> Result<MutexGuard<'_, Book>> {
        let mut book = lock(&self.book)?;
        if self.failed.load(Ordering::Acquire) {
            return Err(IO);
        }
        if !book.pending.is_empty()
            && book
                .extension
                .or_else(|| self.deadline.get().copied())
                .is_some_and(|end| now() >= end)
        {
            for id in std::mem::take(&mut book.pending) {
                book.records.remove(&id);
            }
            self.persist(&book)?;
            self.finish_if_empty(&book);
        }
        Ok(book)
    }

    fn enroll(&self, book: &mut Book, id: Record, kind: Kind) -> Result<()> {
        match book.records.get(&id) {
            Some(Kind::Eligible) => return Ok(()),
            Some(Kind::Participant) if kind == Kind::Participant => return Ok(()),
            None if book.records.len() >= snapshot::LIMIT => return Err(DELAY),
            _ => {}
        }
        book.records.insert(id, kind);
        self.persist(book)
    }
}

// Keep the recovery decision serialized through publication. Failed
// operations drop this guard without recording any recovery progress.
pub(super) enum Grant<'a> {
    First(&'a Grace, MutexGuard<'a, Book>, Record),
    Reclaim(&'a Grace, MutexGuard<'a, Book>, Instant),
    /// An ordinary request made while a courtesy client holds state. It may
    /// take that state from the client, which must first be recorded
    /// (`forfeit`), and the book ranks above every lock the request takes.
    Ordinary(&'a Grace, MutexGuard<'a, Book>),
}

impl Grant<'_> {
    /// RFC 8881 §8.4.3 edge condition 1: a conflicting grant took state from
    /// `client`, so it may not reclaim after a restart. The record is stable
    /// before this returns; the caller revokes only after it succeeds.
    /// Idempotent: a client already forfeited, or with no record, changes
    /// nothing.
    pub(super) fn forfeit(&mut self, client: ClientId) -> Result<()> {
        let (Self::First(grace, book, _)
        | Self::Reclaim(grace, book, _)
        | Self::Ordinary(grace, book)) = self;
        let Some(record) = book.clients.get(&client).map(|c| c.record) else {
            return Ok(());
        };
        let previous = book.records.get(&record).copied();
        let Some(next) = forfeit(previous) else {
            return Ok(());
        };
        if previous == Some(next) {
            return Ok(());
        }
        book.records.insert(record, next);
        // A failed write stops every grant (`persist`), so the unrecorded
        // memory image is never used to decide a reclaim.
        grace.persist(book)
    }

    pub(super) fn install<T>(grant: Option<Self>, apply: impl FnOnce() -> Result<T>) -> Result<T> {
        match grant {
            None => apply(),
            Some(Self::First(grace, mut book, record)) => {
                // Make the recovery reservation durable before changing file
                // contents or names. Keep the book locked until installation.
                grace.enroll(&mut book, record, Kind::Eligible)?;
                match apply() {
                    Ok(value) => Ok(value),
                    Err(error) => {
                        // No OPEN was installed. Undo this promotion before
                        // admitting a peer. Uncertain persistence stops grants.
                        book.records.insert(record, Kind::Participant);
                        grace.persist(&book)?;
                        Err(error)
                    }
                }
            }
            Some(Self::Ordinary(..)) => apply(),
            Some(Self::Reclaim(_, mut book, initial)) => {
                let value = apply()?;
                book.progress(initial, Instant::now());
                Ok(value)
            }
        }
    }
}

impl Book {
    fn progress(&mut self, initial: Instant, now: Instant) {
        // Keep one second available after a successful reclaim, never
        // beyond two leases from startup even under continuous traffic.
        let next = (now + Duration::from_secs(1)).min(initial + crate::session::lease());
        if next > self.extension.unwrap_or(initial) {
            self.extension = Some(next);
        }
    }
}

impl Volume {
    #[cfg(test)]
    pub(crate) fn test_grace(&mut self, root: &Path) -> Result<()> {
        self.grace = Some(Grace::load(root, [7; 32])?);
        self.start_grace();
        Ok(())
    }

    pub(crate) fn start_grace(&self) {
        if let Some(grace) = &self.grace {
            grace
                .deadline
                .get_or_init(|| Instant::now() + crate::session::lease());
        }
    }

    // Called under the registry lock only at confirmation, never for a
    // tentative EXCHANGE_ID or for a retry of CREATE_SESSION.
    pub(crate) fn confirm(
        &self,
        client: ClientId,
        owner: &[u8],
        verifier: u64,
        old: Option<ClientId>,
    ) -> Result<()> {
        let Some(grace) = &self.grace else {
            return Ok(());
        };
        let record = grace.record(owner, verifier);
        let mut book = grace.enter(Instant::now)?;
        if let Some(previous) = book
            .records
            .keys()
            .find(|r| r.first_chunk::<24>() == record.first_chunk::<24>() && **r != record)
            .copied()
        {
            // §18.36.4: a confirmation that fails changes no client record.
            // Publish the replacement, and restore the memory image if that fails.
            let kind = book.records.remove(&previous);
            let pending = book.pending.remove(&previous);
            if let Err(e) = grace.persist(&book) {
                if let Some(kind) = kind {
                    book.records.insert(previous, kind);
                }
                if pending {
                    book.pending.insert(previous);
                }
                return Err(e);
            }
            grace.finish_if_empty(&book);
        }
        if let Some(id) = old {
            book.clients.remove(&id);
        }
        book.clients.insert(client, Client { record });
        Ok(())
    }

    pub(crate) fn withdraw(&self, retired: impl Fn(ClientId) -> bool) -> Result<()> {
        let Some(grace) = &self.grace else {
            return Ok(());
        };
        let mut book = grace.enter(Instant::now)?;
        let Book {
            clients,
            records,
            pending,
            ..
        } = &mut *book;
        let mut changed = false;
        for (_, client) in clients.extract_if(|id, _| retired(*id)) {
            pending.remove(&client.record);
            changed |= records.remove(&client.record).is_some();
        }
        if changed {
            grace.persist(&book)?;
            grace.finish_if_empty(&book);
        }
        Ok(())
    }

    // The one place a client's RECLAIM_COMPLETE is decided and recorded.
    // `reclaimed` holds the clients that completed; the grace book is
    // locked first whenever both are held.
    pub(crate) fn complete(&self, client: ClientId) -> Result<()> {
        let Some(grace) = &self.grace else {
            let mut done = lock(&self.reclaimed)?;
            return match complete(done.contains(&client)) {
                Completion::Already => Err(COMPLETE_ALREADY),
                Completion::Done => {
                    done.insert(client);
                    Ok(())
                }
            };
        };
        let fault = |_| SERVERFAULT;
        let mut book = grace.enter(Instant::now).map_err(fault)?;
        let active = book.clients.get(&client).ok_or(SERVERFAULT)?;
        // Other holders of `reclaimed` never wait on the book, and the book
        // lock held here serialises completions, so this check stays true.
        if complete(lock(&self.reclaimed)?.contains(&client)) == Completion::Already {
            return Err(COMPLETE_ALREADY);
        }
        let record = active.record;
        // A client with no prior grant participates in the next restart
        // but gains no reclaim authority. A late completion can still have
        // state reclaimed before expiry. Restore that enrollment first.
        let previous = book.records.get(&record).copied();
        let has_state = previous.is_none() && self.has_state(client).map_err(fault)?;
        let kind = completion(previous, has_state);
        grace
            .enroll(&mut book, record, kind)
            .map_err(|e| if e == DELAY { e } else { fault(e) })?;
        lock(&self.reclaimed)?.insert(client);
        book.pending.remove(&record);
        grace.finish_if_empty(&book);
        Ok(())
    }

    /// Whether this client's SEQUENCE reports SEQ4_STATUS_RESTART_RECLAIM_NEEDED
    /// (RFC 8881 18.46.3). The decision is `grace::reclaim_needed`.
    pub(crate) fn reclaim_needed(&self, client: ClientId) -> Result<bool> {
        let Some(grace) = &self.grace else {
            return Ok(false);
        };
        // Nothing is pending once the last client completes or is withdrawn:
        // the common SEQUENCE takes no lock.
        if !grace.waiting.load(Ordering::Acquire) {
            return Ok(false);
        }
        let book = grace.enter(Instant::now)?;
        let Some(active) = book.clients.get(&client) else {
            return Ok(false);
        };
        let record = active.record;
        let who = Standing {
            record: book.records.get(&record).copied(),
            complete: lock(&self.reclaimed)?.contains(&client),
            pending: book.pending.contains(&record),
            waiting: !book.pending.is_empty(),
        };
        Ok(reclaim_needed(who))
    }

    /// Test fixture: the first state the client publishes, which makes its
    /// record eligible to reclaim after the next restart.
    #[cfg(test)]
    pub(crate) fn publish_first_state(&self, client: ClientId) -> Result<()> {
        Grant::install(self.grant(client, false)?, || Ok(()))
    }

    /// Hold the recovery book for a request that has no grant of its own
    /// (an anonymous I/O check) while a courtesy client holds state, so it can
    /// forfeit what it revokes. None when there is nothing to forfeit.
    pub(super) fn recovery_hold(&self) -> Result<Option<Grant<'_>>> {
        let Some(grace) = self.grace.as_ref().filter(|_| self.courtesy.occupied()) else {
            return Ok(None);
        };
        Ok(Some(Grant::Ordinary(grace, grace.enter(Instant::now)?)))
    }

    /// Forfeit `client`'s reclaim authority before its state is revoked for
    /// another client. Without recovery there is no authority to lose. With
    /// it, a request that holds no book (the courtesy client lapsed after
    /// the request was admitted) is told to retry: the retry holds the book.
    pub(super) fn forfeit(&self, grant: Option<&mut Grant<'_>>, client: ClientId) -> Result<()> {
        match (grant, &self.grace) {
            (Some(grant), _) => grant.forfeit(client),
            (None, Some(_)) => Err(DELAY),
            (None, None) => Ok(()),
        }
    }

    pub(super) fn ordinary_io(&self) -> Result<()> {
        let Some(grace) = &self.grace else {
            return Ok(());
        };
        if grace.waiting.load(Ordering::Acquire) && !grace.enter(Instant::now)?.pending.is_empty() {
            return Err(GRACE);
        }
        self.recovery_ready()
    }

    pub(super) fn recovery_ready(&self) -> Result<()> {
        if self
            .grace
            .as_ref()
            .is_some_and(|g| g.failed.load(Ordering::Acquire))
        {
            return Err(IO);
        }
        Ok(())
    }

    // Hold the guard through the reclaim mutation. Otherwise a racing
    // RECLAIM_COMPLETE or timeout could let an ordinary request run first.
    pub(super) fn grant(&self, client: ClientId, reclaim: bool) -> Result<Option<Grant<'_>>> {
        let request = if reclaim {
            Request::Reclaim
        } else {
            Request::New
        };
        let Some(grace) = &self.grace else {
            // Without recovery there is no grace period, yet RFC 8881
            // 18.51.3 still binds: "If non-reclaim locking operations are
            // done before the RECLAIM_COMPLETE, an NFS4ERR_GRACE error will
            // be returned." So a new request before the client's global
            // RECLAIM_COMPLETE waits (GRACE), and every reclaim is NO_GRACE.
            let complete = lock(&self.reclaimed)?.contains(&client);
            let who = Standing {
                record: Some(Kind::Eligible),
                complete,
                pending: false,
                waiting: false,
            };
            return match admit(who, request) {
                Admission::NoGrace => Err(NO_GRACE),
                Admission::Wait => Err(GRACE),
                _ => Ok(None),
            };
        };
        let book = grace.enter(Instant::now)?;
        let active = book.clients.get(&client).ok_or(NO_GRACE)?;
        let record = active.record;
        let complete = lock(&self.reclaimed)?.contains(&client);
        let who = Standing {
            record: book.records.get(&record).copied(),
            complete,
            pending: reclaim && book.pending.contains(&record),
            waiting: !book.pending.is_empty(),
        };
        match admit(who, request) {
            Admission::NoGrace => Err(NO_GRACE),
            Admission::Wait => Err(GRACE),
            Admission::Inconsistent => Err(IO),
            Admission::Reclaim => Ok(Some(Grant::Reclaim(
                grace,
                book,
                *grace.deadline.get().ok_or(IO)?,
            ))),
            Admission::First => Ok(Some(Grant::First(grace, book, record))),
            Admission::Ordinary if self.courtesy.occupied() => {
                Ok(Some(Grant::Ordinary(grace, book)))
            }
            Admission::Ordinary => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{DELAY, GRACE, IO, NO_GRACE, SERVERFAULT};

    const KEY: [u8; 32] = [7; 32];
    const A: ClientId = ClientId(1);
    const B: ClientId = ClientId(2);

    fn server(path: &Path) -> Result<Volume> {
        let mut v = Volume::new(&path.join("v000"))?;
        v.test_grace(path)?;
        Ok(v)
    }

    fn fixture(test: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
        let path = std::env::temp_dir().join(format!(
            "glidenfs-grace-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&path)?;
        std::fs::create_dir(path.join("v000"))?;
        let result = test(&path);
        std::fs::remove_dir_all(path)?;
        result
    }

    fn eligible(path: &Path) -> Result<()> {
        let v = server(path)?;
        v.confirm(A, b"first", 1, None)?;
        v.complete(A)?;
        Grant::install(v.grant(A, false)?, || Ok(()))?;
        Ok(())
    }

    /// RFC 8881 18.51.3: non-reclaim locking before RECLAIM_COMPLETE gets
    /// NFS4ERR_GRACE, even when the server keeps no recovery store.
    #[test]
    fn without_recovery_a_new_request_waits_for_reclaim_complete() -> Result<()> {
        fixture(|path| {
            let v = Volume::new(&path.join("v000"))?;
            assert!(matches!(v.grant(A, false), Err(GRACE)));
            assert!(matches!(v.grant(A, true), Err(NO_GRACE)));
            v.complete(A)?;
            assert!(v.grant(A, false)?.is_none());
            assert!(matches!(v.grant(A, true), Err(NO_GRACE)));
            Ok(())
        })
    }

    #[test]
    fn premature_open_cannot_change_the_previous_set() -> Result<()> {
        fixture(|path| {
            eligible(path)?;
            let v = server(path)?;
            v.confirm(B, b"next", 2, None)?;
            v.complete(B)?;
            assert!(matches!(v.grant(B, false), Err(GRACE)));
            assert!(matches!(v.grant(B, true), Err(NO_GRACE)));
            drop(v);
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            v.confirm(B, b"next", 2, None)?;
            assert!(v.grant(A, true)?.is_some());
            assert!(matches!(v.grant(B, true), Err(NO_GRACE)));
            v.withdraw(|id| id == A)?;
            assert_eq!(v.ordinary_io(), Err(GRACE));
            v.complete(B)?;
            v.ordinary_io()?;
            drop(v);
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            assert!(matches!(v.grant(A, true), Err(NO_GRACE)));
            Ok(())
        })
    }

    mod stateright;

    #[test]
    fn prior_completion_holds_grace_without_granting_reclaim() -> Result<()> {
        fixture(|path| {
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            v.complete(A)?;
            v.confirm(B, b"next", 2, None)?;
            v.complete(B)?;
            Grant::install(v.grant(A, false)?, || Ok(()))?;
            drop(v);
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            assert!(v.grant(A, true)?.is_some());
            v.complete(A)?;
            assert!(matches!(v.grant(A, false), Err(GRACE)));
            v.confirm(B, b"next", 2, None)?;
            assert!(matches!(v.grant(B, true), Err(NO_GRACE)));
            v.complete(B)?;
            assert!(v.grant(A, false)?.is_none());
            Ok(())
        })
    }

    #[test]
    fn failed_enrollment_leaves_existing_bytes_and_new_names_untouched() -> Result<()> {
        for create in [false, true] {
            fixture(|path| {
                let target = path.join("v000/item");
                if !create {
                    std::fs::write(&target, b"keep these bytes")?;
                }
                let v = server(path)?;
                v.confirm(A, b"first", 1, None)?;
                v.complete(A)?;
                std::fs::create_dir(path.join(".glidenfs-clients.tmp"))?;
                let mut files = v.compound(A);
                files.set(Handle::Real(v.root.clone()));
                let mut args = Output::default();
                args.words(&[0, 3, 0, 0, 0]);
                args.opaque(b"writer")?;
                if create {
                    args.words(&[1, 1, 0, 0, 0]); // GUARDED, no attrs, CLAIM_NULL
                } else {
                    args.words(&[1, 0, 1, 16, 8, 0, 0, 0]); // UNCHECKED, size 0
                }
                args.opaque(b"item")?;
                assert_eq!(
                    files.open(
                        &mut Input(&args.0),
                        &mut Output::default(),
                        Budget::UNLIMITED
                    ),
                    Err(IO)
                );
                assert!(lock(&v.opens)?.is_empty());
                if create {
                    assert!(!target.try_exists()?);
                } else {
                    assert_eq!(std::fs::read(target)?, b"keep these bytes");
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    // ST-K10. RFC 8881 8.4.2.1: the server "SHOULD NOT terminate the grace
    // period before a time equal to the lease period" of the previous
    // instance (`session::LEASE_SECONDS`), so a pending client keeps its
    // reclaim authority until the whole lease has passed.
    #[test]
    fn grace_lasts_at_least_one_lease_period() -> Result<()> {
        fixture(|path| {
            eligible(path)?;
            let lease = Duration::from_secs(u64::from(crate::session::LEASE_SECONDS));
            let begun = Instant::now();
            let v = server(path)?; // starts the grace period
            let grace = v.grace.as_ref().ok_or(IO)?;
            assert!(*grace.deadline.get().ok_or(IO)? >= begun + lease);
            for elapsed in [Duration::ZERO, lease / 2, lease - Duration::from_millis(1)] {
                assert_eq!(
                    grace.enter(|| begun + elapsed)?.pending.len(),
                    1,
                    "{elapsed:?}"
                );
            }
            assert!(grace.enter(|| Instant::now() + lease)?.pending.is_empty());
            Ok(())
        })
    }

    #[test]
    fn failed_first_open_stays_a_participant_after_restart() -> Result<()> {
        fixture(|path| {
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            v.complete(A)?;
            let grant = v.grant(A, false)?.ok_or(IO)?;
            assert_eq!(
                Grant::install(Some(grant), || Err::<(), _>(DELAY)),
                Err(DELAY)
            );
            drop(v);
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            assert!(matches!(v.grant(A, true), Err(NO_GRACE)));
            assert_eq!(v.ordinary_io(), Err(GRACE));
            v.complete(A)?;
            v.ordinary_io()
        })
    }

    #[test]
    fn progress_extends_recovery_but_cannot_hold_it_indefinitely() -> Result<()> {
        fixture(|path| {
            eligible(path)?;
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            let grace = v.grace.as_ref().ok_or(IO)?;
            let end = *grace.deadline.get().ok_or(IO)?;
            drop(v.grant(A, true)?);
            let delta = Duration::from_millis(250);
            let mut now = end - delta;
            let mut book = grace.enter(|| now)?;
            assert!(book.extension.is_none());
            book.progress(end, now);
            assert_eq!(book.extension, Some(end + 3 * delta));
            drop(book);
            while now < end + crate::session::lease() - delta {
                now += delta;
                let mut book = grace.enter(|| now)?;
                assert_eq!(book.pending.len(), 1);
                book.progress(end, now);
            }
            assert!(
                grace
                    .enter(|| end + crate::session::lease())?
                    .pending
                    .is_empty()
            );
            assert!(Snapshot::load(path, &KEY)?.1.is_empty());
            v.ordinary_io()
        })
    }

    #[test]
    fn full_snapshot_delays_new_completions_without_losing_prior_records() -> Result<()> {
        fixture(|path| {
            let grace = Grace::load(path, KEY)?;
            let records: Records = (0..snapshot::LIMIT)
                .map(|n| (grace.record(&n.to_be_bytes(), 1), Kind::Eligible))
                .collect();
            grace.snapshot.store(&records)?;
            let v = server(path)?;
            v.confirm(B, b"next", 2, None)?;
            assert_eq!(v.complete(B), Err(DELAY));
            assert_eq!(Snapshot::load(path, &KEY)?.1, records);
            v.confirm(A, &0_usize.to_be_bytes(), 1, None)?;
            assert!(v.grant(A, true)?.is_some());
            v.withdraw(|id| id == A)?;
            v.complete(B)?;
            assert_eq!(Snapshot::load(path, &KEY)?.1.len(), snapshot::LIMIT);
            assert_eq!(v.ordinary_io(), Err(GRACE));
            Ok(())
        })
    }

    #[test]
    fn failed_completion_is_never_reported_to_the_session() -> Result<()> {
        fixture(|path| {
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            let staging = path.join(".glidenfs-clients.tmp");
            std::fs::create_dir(&staging)?;
            assert_eq!(v.complete(A), Err(SERVERFAULT));
            // The failed completion recorded nothing: a retry is not COMPLETE_ALREADY.
            assert!(!lock(&v.reclaimed)?.contains(&A));
            assert_eq!(v.ordinary_io(), Err(IO));
            std::fs::remove_dir(&staging)?;
            assert!(Snapshot::load(path, &KEY)?.1.is_empty());
            Ok(())
        })
    }

    #[test]
    fn deadline_withdraws_clients_before_new_grants() -> Result<()> {
        fixture(|path| {
            eligible(path)?;
            let v = server(path)?;
            let grace = v.grace.as_ref().ok_or(IO)?;
            let end = *grace.deadline.get().ok_or(IO)?;
            assert_eq!(
                grace.enter(|| end - Duration::from_nanos(1))?.pending.len(),
                1
            );
            assert!(grace.enter(|| end)?.pending.is_empty());
            assert!(Snapshot::load(path, &KEY)?.1.is_empty());
            v.ordinary_io()
        })
    }

    // RFC 8881 §18.36.4: a confirmation that fails changes no client record.
    #[test]
    fn failed_confirmation_leaves_the_previous_incarnation_enrolled() -> Result<()> {
        fixture(|path| {
            eligible(path)?;
            let v = server(path)?;
            let before = Snapshot::load(path, &KEY)?.1;
            assert_eq!(before.len(), 1);
            // A non-file blocks replacement of the staging name.
            let staging = path.join(".glidenfs-clients.tmp");
            std::fs::create_dir(&staging)?;
            // Same owner, new verifier: confirming replaces the old record.
            assert_eq!(v.confirm(B, b"first", 2, None), Err(IO));
            let grace = v.grace.as_ref().ok_or(IO)?;
            let book = lock(&grace.book)?;
            assert_eq!(book.records, before);
            assert_eq!(book.pending.len(), 1);
            assert!(book.clients.is_empty());
            Ok(())
        })
    }

    #[test]
    fn failed_publication_stops_grants_and_preserves_last_snapshot() -> Result<()> {
        fixture(|path| {
            eligible(path)?;
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            v.confirm(B, b"next", 2, None)?;
            v.complete(B)?;
            // A non-file blocks replacement of the staging name.
            let staging = path.join(".glidenfs-clients.tmp");
            std::fs::create_dir(&staging)?;
            assert_eq!(v.withdraw(|id| id == A), Err(IO));
            std::fs::remove_dir(&staging)?;
            assert_eq!(v.ordinary_io(), Err(IO));
            assert!(matches!(v.grant(B, false), Err(IO)));
            assert_eq!(Snapshot::load(path, &KEY)?.1.len(), 2);
            Ok(())
        })
    }
}
