//! Test seam: run a closure between two operations of the next COMPOUND on
//! this thread, so a test can do what the host can do mid-COMPOUND (move a
//! directory out of the export between PUTFH and the operation after it).
//! Compiled for tests only; same thread-local arm/disarm pattern as
//! `volume::durable::fault`. The same file holds the hooks a test needs
//! inside one operation, where a concurrent request can be made to interleave
//! deterministically ([`arm_during_rename`]).
use std::cell::RefCell;
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// State's clock as a test moves it.
#[derive(Default)]
pub(crate) struct Clock {
    /// Seconds a test has moved it on.
    skew: AtomicU64,
    /// Whether it stands still but for what a test moves it.
    frozen: AtomicBool,
}

impl Clock {
    /// The second State sees when `now` have passed.
    pub(crate) fn read(&self, now: u64) -> u64 {
        let skew = self.skew.load(Ordering::Relaxed);
        if self.frozen.load(Ordering::Relaxed) {
            skew
        } else {
            now + skew
        }
    }

    pub(crate) fn freeze(&self) {
        self.frozen.store(true, Ordering::Relaxed);
    }

    pub(crate) fn run_to(&self, second: u64) {
        self.skew.fetch_max(second, Ordering::Relaxed);
    }

    pub(crate) fn step(&self, seconds: u64) {
        self.skew.fetch_add(seconds, Ordering::Relaxed);
    }
}

/// Runs before an fsync, which then flushes the file it returns, if any: a
/// test holds a flush here, or makes it fail on a descriptor of its own.
pub(crate) type SyncHook = Box<dyn FnOnce(&File) -> Option<File> + Send>;

/// One export's durability barriers: how many of each a test saw taken, and
/// what it does with the next fsync's descriptor.
#[derive(Default)]
pub(crate) struct Barriers {
    file: AtomicUsize,
    filesystem: AtomicUsize,
    next_sync: std::sync::Mutex<Option<SyncHook>>,
}

impl Barriers {
    /// Called before an fsync of `file`: the descriptor to flush instead.
    pub(crate) fn before_fsync(&self, file: &File) -> Option<File> {
        self.file.fetch_add(1, Ordering::Relaxed);
        crate::sync::lock(&self.next_sync)
            .ok()
            .and_then(|mut armed| armed.take())
            .and_then(|hook| hook(file))
    }

    /// Called before a syncfs of the export.
    pub(crate) fn before_syncfs(&self) {
        self.filesystem.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn arm(&self, hook: SyncHook) {
        let Ok(mut armed) = crate::sync::lock(&self.next_sync) else {
            return;
        };
        assert!(armed.replace(hook).is_none(), "a hook is already armed");
    }

    /// (fsyncs of one file, syncfs of the export) taken so far.
    pub(crate) fn taken(&self) -> (usize, usize) {
        let load = |n: &AtomicUsize| n.load(Ordering::Relaxed);
        (load(&self.file), load(&self.filesystem))
    }
}

/// The failure of the next access check of a COMMIT, when a test arms one.
#[derive(Default)]
pub(crate) struct CommitFault(std::sync::Mutex<Option<rustix::io::Errno>>);

impl CommitFault {
    pub(crate) fn take(&self) -> crate::xdr::Result<Option<rustix::io::Errno>> {
        Ok(crate::sync::lock(&self.0)?.take())
    }

    pub(crate) fn arm(&self, errno: rustix::io::Errno) -> crate::xdr::Result<()> {
        let replaced = crate::sync::lock(&self.0)?.replace(errno);
        assert!(replaced.is_none(), "a fault is already armed");
        Ok(())
    }
}

/// Whose READ this is.
pub(crate) struct Reader(Option<crate::ids::ClientId>);

impl Reader {
    pub(crate) fn new(client: Option<crate::ids::ClientId>) -> Self {
        Self(client)
    }

    /// Whether this READ finds nothing cached ([`arm_uncached`]).
    pub(crate) fn uncached(&self) -> bool {
        self.0.is_some_and(uncached)
    }
}

type Hook = Box<dyn FnOnce()>;

thread_local! {
    static ARMED: RefCell<Option<(u32, Hook)>> = const { RefCell::new(None) };
    static DURING_RENAME: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static BEFORE_SETTLE: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static AFTER_WINDOW_SNAPSHOT: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static MID_ANONYMOUS_IO: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static AFTER_OPEN_GRANT: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static UNDER_SETATTR_LOCK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static BEFORE_RECORD: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static DURING_RECOVERY: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static BEFORE_LOG: RefCell<Option<Hook>> = const { RefCell::new(None) };
    static SITE: RefCell<Option<SiteHook>> = const { RefCell::new(None) };
}

type SiteHook = Box<dyn FnMut(Site<'_>)>;

/// A point inside a durable-state operation where a test looks at the
/// descriptors the operation holds, or does what a concurrent process can do
/// there.
pub(crate) enum Site<'a> {
    /// `Directory::stage` checked the temporary name and has not created it.
    StageBefore,
    /// `Directory::stage` created the temporary file and holds it open.
    Staged(std::os::fd::BorrowedFd<'a>),
    /// The revocation marker was created and is held open.
    #[cfg(feature = "krb5i")]
    Marker(std::os::fd::BorrowedFd<'a>),
}

/// Which hook an [`Armed`] guard disarms.
#[derive(Clone, Copy)]
enum Slot {
    BetweenOperations,
    DuringRename,
    BeforeSettle,
    AfterWindowSnapshot,
    MidAnonymousIo,
    AfterOpenGrant,
    UnderSetattrLock,
    BeforeRecord,
    DuringRecovery,
    BeforeLog,
    Site,
}

/// Disarms the calling thread's hook when dropped.
#[must_use]
pub(crate) struct Armed(Slot);

impl Drop for Armed {
    fn drop(&mut self) {
        match self.0 {
            Slot::BetweenOperations => ARMED.with(|armed| *armed.borrow_mut() = None),
            Slot::DuringRename => {
                DURING_RENAME.with(|armed| *armed.borrow_mut() = None);
            }
            Slot::BeforeSettle => BEFORE_SETTLE.with(|armed| *armed.borrow_mut() = None),
            Slot::AfterWindowSnapshot => {
                AFTER_WINDOW_SNAPSHOT.with(|armed| *armed.borrow_mut() = None);
            }
            Slot::MidAnonymousIo => MID_ANONYMOUS_IO.with(|armed| *armed.borrow_mut() = None),
            Slot::AfterOpenGrant => AFTER_OPEN_GRANT.with(|armed| *armed.borrow_mut() = None),
            Slot::UnderSetattrLock => UNDER_SETATTR_LOCK.with(|armed| *armed.borrow_mut() = None),
            Slot::BeforeRecord => BEFORE_RECORD.with(|armed| *armed.borrow_mut() = None),
            Slot::DuringRecovery => DURING_RECOVERY.with(|armed| *armed.borrow_mut() = None),
            Slot::BeforeLog => BEFORE_LOG.with(|armed| *armed.borrow_mut() = None),
            Slot::Site => SITE.with(|armed| *armed.borrow_mut() = None),
        }
    }
}

/// Run `hook` once, in the next write of the recovery records this thread
/// makes, while the record is on its way to disk.
pub(crate) fn arm_before_record(hook: impl FnOnce() + 'static) -> Armed {
    BEFORE_RECORD.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::BeforeRecord)
}

/// Called before the recovery records are written.
pub(crate) fn before_record() {
    if let Some(hook) = BEFORE_RECORD.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next last page of NAMES on this thread, while the
/// server holds its entries and looks them up.
pub(crate) fn arm_during_recovery(hook: impl FnOnce() + 'static) -> Armed {
    DURING_RECOVERY.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::DuringRecovery)
}

/// Called by NAMES before it looks up what the log names.
pub(crate) fn during_recovery() {
    if let Some(hook) = DURING_RECOVERY.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next ownership call on this thread that names
/// objects, after its connection was checked and before it takes its log.
pub(crate) fn arm_before_log(hook: impl FnOnce() + 'static) -> Armed {
    BEFORE_LOG.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::BeforeLog)
}

/// Called before an ownership call that names objects takes its log.
pub(crate) fn before_log() {
    if let Some(hook) = BEFORE_LOG.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next RENAME on this thread, while it holds both
/// directories and before the file system changes.
pub(crate) fn arm_during_rename(hook: impl FnOnce() + 'static) -> Armed {
    DURING_RENAME.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::DuringRename)
}

/// Run `hook` once, in the next CREATE on this thread, after the new object
/// is published and pinned and before the server settles its mode: the window
/// in which another process of the host can replace the name.
pub(crate) fn arm_before_settle(hook: impl FnOnce() + 'static) -> Armed {
    BEFORE_SETTLE.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::BeforeSettle)
}

/// Called by CREATE before it settles the new object, and by an OPEN that
/// makes its file in place before it does.
pub(crate) fn before_settle() {
    if let Some(hook) = BEFORE_SETTLE.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Called by RENAME's disk work.
pub(crate) fn during_rename() {
    if let Some(hook) = DURING_RENAME.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next SEQUENCE on this thread, right after it read
/// the session's slot window and before it uses it: a concurrent request or
/// recall that moves the window lands exactly there.
pub(crate) fn arm_after_window_snapshot(hook: impl FnOnce() + 'static) -> Armed {
    AFTER_WINDOW_SNAPSHOT.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::AfterWindowSnapshot)
}

/// Called by `Session::begin` after it reads the slot window.
pub(crate) fn after_window_snapshot() {
    if let Some(hook) = AFTER_WINDOW_SNAPSHOT.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next READ, WRITE or size SETATTR on this thread
/// that uses a special stateid, after the share check passed and while the
/// anonymous-I/O gate (`Node::anonymous`) is held for the whole operation:
/// a request that arrives now meets an anonymous operation in flight.
pub(crate) fn arm_mid_anonymous_io(hook: impl FnOnce() + 'static) -> Armed {
    MID_ANONYMOUS_IO.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::MidAnonymousIo)
}

/// Called by `Files::fd` once the anonymous gate is held.
pub(crate) fn mid_anonymous_io() {
    if let Some(hook) = MID_ANONYMOUS_IO.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next OPEN on this thread, after it took its
/// recovery grant and before it locks the parent's `namespace`.
pub(crate) fn arm_after_open_grant(hook: impl FnOnce() + 'static) -> Armed {
    AFTER_OPEN_GRANT.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::AfterOpenGrant)
}

/// Called by OPEN once it holds its grant.
pub(crate) fn after_open_grant() {
    if let Some(hook) = AFTER_OPEN_GRANT.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` once, in the next SETATTR on this thread, while it holds the
/// object's `namespace` lock and before it changes anything.
pub(crate) fn arm_under_setattr_lock(hook: impl FnOnce() + 'static) -> Armed {
    UNDER_SETATTR_LOCK.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::UnderSetattrLock)
}

/// Called by SETATTR once it holds `namespace`.
pub(crate) fn under_setattr_lock() {
    if let Some(hook) = UNDER_SETATTR_LOCK.with(|armed| armed.borrow_mut().take()) {
        hook();
    }
}

/// Run `hook` at every [`Site`] this thread reaches until the guard drops.
pub(crate) fn arm_site(hook: impl FnMut(Site<'_>) + 'static) -> Armed {
    SITE.with(|armed| *armed.borrow_mut() = Some(Box::new(hook)));
    Armed(Slot::Site)
}

/// Called by durable-state operations at each [`Site`].
pub(crate) fn site(at: Site<'_>) {
    // The hook may reach another site: run it with the slot empty.
    if let Some(mut hook) = SITE.with(|armed| armed.borrow_mut().take()) {
        hook(at);
        SITE.with(|armed| *armed.borrow_mut() = Some(hook));
    }
}

/// Run `hook` once, after operation `after` (0-based, SEQUENCE is 0) of the
/// next COMPOUND on this thread succeeded and before the next one runs.
pub(crate) fn arm(after: u32, hook: impl FnOnce() + 'static) -> Armed {
    ARMED.with(|armed| *armed.borrow_mut() = Some((after, Box::new(hook))));
    Armed(Slot::BetweenOperations)
}

/// Called before operation `next` runs.
pub(super) fn before(next: u32) {
    let hook = ARMED.with(|armed| {
        let mut armed = armed.borrow_mut();
        match armed.as_ref() {
            Some((after, _)) if after + 1 == next => armed.take().map(|(_, hook)| hook),
            _ => None,
        }
    });
    if let Some(hook) = hook {
        hook();
    }
}

/// What a worker hook returns: held until the operations of its COMPOUND end.
type During = Box<dyn Send>;
type Worker = std::sync::Arc<dyn Fn(u32, u32) -> During + Send + Sync>;

static WORKER: std::sync::Mutex<Vec<(glidenfs_state::SessionId, Worker)>> =
    std::sync::Mutex::new(Vec::new());

/// Disarms the hook of one session when dropped.
#[must_use]
pub(crate) struct WorkerArmed(glidenfs_state::SessionId);

impl Drop for WorkerArmed {
    fn drop(&mut self) {
        if let Ok(mut hooks) = WORKER.lock() {
            hooks.retain(|(id, _)| *id != self.0);
        }
    }
}

/// Run `hook(slot, serial)` at the start of every COMPOUND of `session` that
/// SEQUENCE admitted and whose operations then run (on a worker thread or
/// inline on the reader), until the guard drops. What the hook returns is
/// held until those operations end. Process-wide, keyed by session: a test
/// blocks one request there to hold it in flight while it sends others on
/// the same connection, and counts how many run at once.
pub(crate) fn arm_before_operations(
    session: glidenfs_state::SessionId,
    hook: impl Fn(u32, u32) -> During + Send + Sync + 'static,
) -> WorkerArmed {
    if let Ok(mut hooks) = WORKER.lock() {
        hooks.push((session, std::sync::Arc::new(hook)));
    }
    WorkerArmed(session)
}

/// Called by `Admitted::run` before the operations after SEQUENCE.
pub(super) fn before_operations(
    session: &glidenfs_state::SessionId,
    slot: u32,
    serial: u32,
) -> Option<During> {
    let hook = WORKER.lock().ok().and_then(|hooks| {
        hooks
            .iter()
            .find(|(id, _)| id == session)
            .map(|(_, hook)| std::sync::Arc::clone(hook))
    })?;
    Some(hook(slot, serial))
}

/// A latch a test holds a request on: `wait` returns when it opens or the
/// time is up (so a request that is never released ends the test with a
/// failure, not a hang).
#[derive(Default)]
pub(crate) struct Gate {
    opened: std::sync::Mutex<bool>,
    changed: std::sync::Condvar,
}

impl Gate {
    pub(crate) fn open(&self) {
        if let Ok(mut opened) = self.opened.lock() {
            *opened = true;
        }
        self.changed.notify_all();
    }

    /// Whether the gate opened before `limit` passed.
    pub(crate) fn wait(&self, limit: std::time::Duration) -> bool {
        let Ok(opened) = self.opened.lock() else {
            return false;
        };
        self.changed
            .wait_timeout_while(opened, limit, |opened| !*opened)
            .is_ok_and(|(opened, _)| *opened)
    }

    /// Opens the gate when dropped, so a failing test releases what it held.
    pub(crate) fn opens_on_drop(self: &std::sync::Arc<Self>) -> impl Drop {
        struct Open(std::sync::Arc<Gate>);
        impl Drop for Open {
            fn drop(&mut self) {
                self.0.open();
            }
        }
        Open(std::sync::Arc::clone(self))
    }
}

static UNCACHED: std::sync::Mutex<Vec<crate::ids::ClientId>> = std::sync::Mutex::new(Vec::new());

/// Until dropped, a READ of `client` that may not wait finds nothing cached.
pub(crate) fn arm_uncached(client: crate::ids::ClientId) -> impl Drop {
    struct Disarm(crate::ids::ClientId);
    impl Drop for Disarm {
        fn drop(&mut self) {
            if let Ok(mut uncached) = UNCACHED.lock() {
                uncached.retain(|c| *c != self.0);
            }
        }
    }
    if let Ok(mut uncached) = UNCACHED.lock() {
        uncached.push(client);
    }
    Disarm(client)
}

fn uncached(client: crate::ids::ClientId) -> bool {
    UNCACHED.lock().is_ok_and(|u| u.contains(&client))
}

/// What [`arm_slow`] holds back, for one client.
struct Slow {
    client: crate::ids::ClientId,
    /// The name whose LOOKUP is slow; `None`: the client's FILE_SYNC WRITE is.
    name: Option<&'static [u8]>,
    entered: std::sync::Arc<Gate>,
    release: std::sync::Arc<Gate>,
}

static SLOW: std::sync::Mutex<Vec<Slow>> = std::sync::Mutex::new(Vec::new());

/// Until dropped, `client`'s lookup of `name` is not cached, and its disk read
/// (or, for `name` `None`, its FILE_SYNC WRITE) lasts until `release` opens.
/// `entered` opens when the disk work starts.
pub(crate) fn arm_slow(
    client: crate::ids::ClientId,
    name: Option<&'static [u8]>,
    entered: &std::sync::Arc<Gate>,
    release: &std::sync::Arc<Gate>,
) -> impl Drop {
    struct Disarm(crate::ids::ClientId);
    impl Drop for Disarm {
        fn drop(&mut self) {
            if let Ok(mut slow) = SLOW.lock() {
                slow.retain(|s| s.client != self.0);
            }
        }
    }
    if let Ok(mut slow) = SLOW.lock() {
        slow.push(Slow {
            client,
            name,
            entered: std::sync::Arc::clone(entered),
            release: std::sync::Arc::clone(release),
        });
    }
    Disarm(client)
}

/// The disk work of `client` on `name`, if armed: true when it is, after
/// waiting for the release if `may_wait`.
pub(crate) fn slow(
    client: Option<crate::ids::ClientId>,
    name: Option<&[u8]>,
    may_wait: bool,
) -> bool {
    let armed = SLOW.lock().ok().and_then(|slow| {
        slow.iter()
            .find(|s| Some(s.client) == client && s.name == name)
            .map(|s| (s.entered.clone(), s.release.clone()))
    });
    let Some((entered, release)) = armed else {
        return false;
    };
    if may_wait {
        entered.open();
        release.wait(std::time::Duration::from_secs(60));
    }
    true
}
