//! RFC 8881 §§8.4.2.1, 8.4.4. Record which client incarnations may
//! reclaim, not every byte range. Clients must honestly describe lost state.
//! No new conflicting state until every eligible client has finished or
//! remaining eligibility has been durably withdrawn at the deadline.
use super::*;
use snapshot::Snapshot;
use std::{
    collections::BTreeSet,
    sync::{MutexGuard, OnceLock},
    time::{Duration, Instant},
};

const GRACE: Status = Status(10013);
const NO_GRACE: Status = Status(10033);
const IO: Status = Status(5);
type Record = [u8; 32];

struct Client {
    record: Record,
    complete: bool,
}

pub(super) struct Book {
    clients: HashMap<ClientId, Client>,
    eligible: BTreeSet<Record>,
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
        let (snapshot, eligible) = Snapshot::load(root, &key)?;
        Ok(Self {
            key,
            snapshot,
            waiting: AtomicBool::new(!eligible.is_empty()),
            failed: AtomicBool::new(false),
            deadline: OnceLock::new(),
            book: Mutex::new(Book {
                clients: HashMap::new(),
                pending: eligible.clone(),
                eligible,
            }),
        })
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
        self.snapshot.store(&book.eligible).map_err(|_| {
            // A failure after rename has an uncertain outcome. Never try
            // to recover by overwriting it with later in-memory changes.
            self.failed.store(true, Ordering::Release);
            IO
        })
    }

    fn finish_if_empty(&self, book: &Book) {
        if book.pending.is_empty() {
            self.waiting.store(false, Ordering::Release);
        }
    }

    fn enter(&self, now: Instant) -> Result<MutexGuard<'_, Book>> {
        let mut book = lock(&self.book)?;
        if self.failed.load(Ordering::Acquire) {
            return Err(IO);
        }
        if !book.pending.is_empty() && self.deadline.get().is_some_and(|end| now >= *end) {
            for id in std::mem::take(&mut book.pending) {
                book.eligible.remove(&id);
            }
            self.persist(&book)?;
            self.finish_if_empty(&book);
        }
        Ok(book)
    }

    fn enroll(&self, book: &mut Book, id: Record) -> Result<()> {
        if book.eligible.insert(id) {
            self.persist(book)?;
        }
        Ok(())
    }
}

impl Volume {
    pub(crate) fn start_grace(&self) {
        if let Some(grace) = &self.grace {
            grace.deadline.get_or_init(|| {
                Instant::now() + Duration::from_secs(u64::from(crate::session::LEASE_SECONDS))
            });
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
        let mut book = grace.enter(Instant::now())?;
        if let Some(previous) = book
            .eligible
            .iter()
            .find(|r| r.first_chunk::<24>() == record.first_chunk::<24>() && **r != record)
            .copied()
        {
            book.eligible.remove(&previous);
            book.pending.remove(&previous);
            grace.persist(&book)?;
            grace.finish_if_empty(&book);
        }
        if let Some(id) = old {
            book.clients.remove(&id);
        }
        book.clients.insert(
            client,
            Client {
                record,
                complete: false,
            },
        );
        Ok(())
    }

    pub(crate) fn withdraw(&self, retired: impl Fn(ClientId) -> bool) -> Result<()> {
        let Some(grace) = &self.grace else {
            return Ok(());
        };
        let mut book = grace.enter(Instant::now())?;
        let Book {
            clients,
            eligible,
            pending,
        } = &mut *book;
        let mut changed = false;
        for (_, client) in clients.extract_if(|id, _| retired(*id)) {
            pending.remove(&client.record);
            changed |= eligible.remove(&client.record);
        }
        if changed {
            grace.persist(&book)?;
            grace.finish_if_empty(&book);
        }
        Ok(())
    }

    pub(crate) fn complete(
        &self,
        client: ClientId,
        finish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let Some(grace) = &self.grace else {
            return finish();
        };
        let mut book = grace.enter(Instant::now())?;
        let record = book.clients.get(&client).ok_or(NO_GRACE)?.record;
        // Late completion can leave an already reclaimed OPEN eligible for
        // normal LOCK without a further OPEN. Restore its enrollment first.
        if !book.eligible.contains(&record) && self.has_state(client)? {
            grace.enroll(&mut book, record)?;
        }
        finish()?;
        book.clients.get_mut(&client).ok_or(NO_GRACE)?.complete = true;
        book.pending.remove(&record);
        grace.finish_if_empty(&book);
        Ok(())
    }

    pub(super) fn ordinary_io(&self) -> Result<()> {
        let Some(grace) = &self.grace else {
            return Ok(());
        };
        if grace.waiting.load(Ordering::Acquire) && !grace.enter(Instant::now())?.pending.is_empty()
        {
            return Err(GRACE);
        }
        if grace.failed.load(Ordering::Acquire) {
            return Err(IO);
        }
        Ok(())
    }

    // Hold the guard through the reclaim mutation. Otherwise a racing
    // RECLAIM_COMPLETE or timeout could let an ordinary request run first.
    pub(super) fn grant(
        &self,
        client: ClientId,
        reclaim: bool,
    ) -> Result<Option<MutexGuard<'_, Book>>> {
        let Some(grace) = &self.grace else {
            return if reclaim { Err(NO_GRACE) } else { Ok(None) };
        };
        let mut book = grace.enter(Instant::now())?;
        let active = book.clients.get(&client).ok_or(NO_GRACE)?;
        let record = active.record;
        if reclaim {
            if active.complete || !book.pending.contains(&record) {
                return Err(NO_GRACE);
            }
            return Ok(Some(book));
        }
        if !active.complete || !book.pending.is_empty() {
            return Err(GRACE);
        }
        grace.enroll(&mut book, record)?;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const A: ClientId = ClientId(1);
    const B: ClientId = ClientId(2);

    fn server(path: &Path) -> Result<Volume> {
        let mut v = Volume::new(&path.join("v000"))?;
        v.grace = Some(Grace::load(path, KEY)?);
        v.start_grace();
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
        v.complete(A, || Ok(()))?;
        assert!(v.grant(A, false)?.is_none());
        Ok(())
    }

    #[test]
    fn premature_open_cannot_change_the_previous_set() -> Result<()> {
        fixture(|path| {
            eligible(path)?;
            let v = server(path)?;
            v.confirm(B, b"next", 2, None)?;
            v.complete(B, || Ok(()))?;
            assert!(matches!(v.grant(B, false), Err(GRACE)));
            assert!(matches!(v.grant(B, true), Err(NO_GRACE)));
            drop(v);
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            v.confirm(B, b"next", 2, None)?;
            assert!(v.grant(A, true)?.is_some());
            assert!(matches!(v.grant(B, true), Err(NO_GRACE)));
            v.withdraw(|id| id == A)?;
            v.ordinary_io()?;
            drop(v);
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            assert!(matches!(v.grant(A, true), Err(NO_GRACE)));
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
            assert_eq!(grace.enter(end - Duration::from_nanos(1))?.pending.len(), 1);
            assert!(grace.enter(end)?.pending.is_empty());
            assert!(Snapshot::load(path, &KEY)?.1.is_empty());
            v.ordinary_io()
        })
    }

    #[test]
    fn failed_publication_stops_grants_and_preserves_last_snapshot() -> Result<()> {
        fixture(|path| {
            eligible(path)?;
            let v = server(path)?;
            v.confirm(A, b"first", 1, None)?;
            v.confirm(B, b"next", 2, None)?;
            v.complete(B, || Ok(()))?;
            // A non-file blocks replacement of the staging name.
            let staging = path.join(".glidenfs-clients.tmp");
            std::fs::create_dir(&staging)?;
            assert_eq!(v.withdraw(|id| id == A), Err(IO));
            std::fs::remove_dir(&staging)?;
            assert_eq!(v.ordinary_io(), Err(IO));
            assert!(matches!(v.grant(B, false), Err(IO)));
            assert_eq!(Snapshot::load(path, &KEY)?.1.len(), 1);
            Ok(())
        })
    }
}
