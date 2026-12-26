//! Set up an export and its clients the way a client would, for tests: each
//! session operation is a real COMPOUND of one operation. The few things no
//! request can read or set go through `glidenfs-state`'s `test-util`.
use crate::{
    core::{Admission, Running},
    export::Export,
    nfs::{Call, compound},
    session::{Bindings, SessionId, caller, test_principal},
    volume::Volume,
    xdr::{BAD_XDR, Input, Output, Result, Status},
};
use glidenfs_kernels::admission::Principal;
use glidenfs_state::{ClientId, Limits};

/// A private scratch directory, removed on drop.
pub(crate) struct Scratch(pub(crate) std::path::PathBuf);

impl Scratch {
    pub(crate) fn new() -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let id = u64::from_be_bytes(crate::random::random()?);
        let path = std::env::temp_dir().join(format!("glidenfs-scratch-{id:x}"));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const OP_BIND_CONN_TO_SESSION: u32 = 41;
const OP_EXCHANGE_ID: u32 = 42;
const OP_CREATE_SESSION: u32 = 43;
const OP_DESTROY_SESSION: u32 = 44;
/// CDFC4_BACK: carry the backchannel (RFC 8881 §18.34.1).
pub(crate) const BACK: u32 = 2;

/// A session ID, as State names it or as the wire carries it.
pub(crate) trait AsSession: Copy {
    fn id(self) -> SessionId;
}
impl AsSession for SessionId {
    fn id(self) -> SessionId {
        self
    }
}
impl AsSession for [u8; 16] {
    fn id(self) -> SessionId {
        glidenfs_state::SessionId(u128::from_be_bytes(self))
    }
}

/// An export of `volume`, alone in its process.
pub(crate) fn export(volume: Volume) -> Result<Export> {
    export_with_replay(volume, Export::replay_bytes(1))
}

/// An export whose sessions may hold `bytes`.
pub(crate) fn export_with_replay(volume: Volume, bytes: usize) -> Result<Export> {
    Ok(Export::new(volume, bytes, crate::export::Start::fresh())?)
}

/// An export of `volume` whose State runs with limits `set` changes.
pub(crate) fn export_with_limits(volume: Volume, set: impl FnOnce(&mut Limits)) -> Result<Export> {
    let mut export = export(volume)?;
    let mut limits = export.volume.limits();
    limits.sessions.bytes = Export::replay_bytes(1);
    limits.lease = crate::lease::lease_units();
    set(&mut limits);
    export.core = crate::core::Core::new(limits, None, &[], export.volume.change_seed(), [0; 32])?;
    export.core.root(export.volume.root_entry()?)?;
    Ok(export)
}

/// An export of `volume` that keeps at most `cap` courtesy clients.
pub(crate) fn export_with_courtesy_cap(volume: Volume, cap: usize) -> Result<Export> {
    export_with_limits(volume, |limits| limits.courtesy = cap)
}

/// What the sessions of `slots` fore slots each are charged.
pub(crate) fn session_bytes(slots: u32) -> usize {
    glidenfs_state::SESSION_BYTES
        + glidenfs_state::SLOT_BYTES * usize::try_from(slots).unwrap_or(usize::MAX)
}

impl Export {
    /// A COMPOUND of one operation without SEQUENCE; `out` gets its result
    /// past the status.
    pub(crate) fn lone(
        &self,
        bindings: &mut Bindings,
        op: u32,
        args: &[u8],
        out: &mut Output,
    ) -> Result<()> {
        let mut call = Output::default();
        call.words(&[0, 1, 1, op]);
        call.0.extend_from_slice(args);
        let mut reply = Output::default();
        compound(
            &mut Input(&call.0),
            &mut reply,
            self,
            &mut Call::new(call.0.len() + 64, bindings),
        )?;
        let mut x = Input(&reply.0);
        let status = x.word()?;
        x.opaque(1024)?;
        if x.word()? == 0 {
            return Err(Status(status));
        }
        assert_eq!(x.word()?, op, "the operation answered");
        match x.word()? {
            0 => {
                out.0.extend_from_slice(x.0);
                Ok(())
            }
            refused => Err(Status(refused)),
        }
    }

    /// EXCHANGE_ID with the arguments `args`, from the test principal.
    pub(crate) fn exchange(&self, args: &[u8], out: &mut Output) -> Result<()> {
        self.lone(&mut Bindings::default(), OP_EXCHANGE_ID, args, out)
    }

    /// CREATE_SESSION with the arguments `args` on `bindings`' connection.
    pub(crate) fn create_session(
        &self,
        args: &[u8],
        out: &mut Output,
        bindings: &mut Bindings,
    ) -> Result<()> {
        self.lone(bindings, OP_CREATE_SESSION, args, out)
    }

    /// DESTROY_SESSION from `bindings`' connection.
    pub(crate) fn destroy_session(
        &self,
        session: impl AsSession,
        bindings: &mut Bindings,
    ) -> Result<()> {
        let session = session.id();
        let args = session.0.to_be_bytes();
        self.lone(bindings, OP_DESTROY_SESSION, &args, &mut Output::default())
    }

    /// BIND_CONN_TO_SESSION of `bindings`' connection in `direction`.
    pub(crate) fn bind(
        &self,
        bindings: &mut Bindings,
        session: impl AsSession,
        direction: u32,
    ) -> Result<()> {
        let session = session.id();
        let mut args = Output::default();
        args.0.extend_from_slice(&session.0.to_be_bytes());
        args.words(&[direction, 0]);
        self.lone(
            bindings,
            OP_BIND_CONN_TO_SESSION,
            &args.0,
            &mut Output::default(),
        )
    }

    /// The client's RECLAIM_COMPLETE, on an export without recovery.
    pub(crate) fn reclaim_completed(&self, client: ClientId) -> Result<()> {
        let done = self
            .core
            .state_for_test(|s| s.reclaim_completed_for_test(client));
        if done { Ok(()) } else { Err(BAD_XDR) }
    }

    /// (client records, sessions).
    pub(crate) fn census(&self) -> (usize, usize) {
        self.core.state_for_test(|s| s.census_for_test())
    }

    /// Whether `client` holds an open or a lock.
    pub(crate) fn has_state(&self, client: ClientId) -> bool {
        self.core.state_for_test(|s| s.has_state_for_test(client))
    }

    /// Whether `client` is kept as a courtesy client.
    pub(crate) fn holds_courtesy(&self, client: ClientId) -> bool {
        self.core.state_for_test(|s| s.courtesy_for_test(client))
    }

    /// When `session`'s client last renewed, on State's clock in seconds.
    pub(crate) fn renewed(&self, session: impl AsSession) -> Option<u64> {
        let session = session.id();
        self.core.state_for_test(|s| s.renewed_for_test(session))
    }

    /// A request admitted on `slot` of `session` and left running, until the
    /// returned value is dropped.
    pub(crate) fn hold_slot(
        &self,
        session: impl AsSession,
        slot: u32,
        serial: u32,
    ) -> Result<Running> {
        let session = session.id();
        let arrival = glidenfs_state::Arrival {
            conn: Bindings::default().conn(),
            caller: caller(&test_principal(), None),
            identity: self.core.identity(b"held")?,
            bytes: 100,
            ops: 1,
            sequence: Some(glidenfs_state::Sequence {
                session,
                slot,
                serial,
                cache: false,
                highest_granted: u32::MAX,
                refuse_run: None,
            }),
        };
        match self.core.admit(arrival, |_| None) {
            Admission::Run(running, _) => Ok(running),
            Admission::Refused(status) => Err(status),
            Admission::Replay { .. } | Admission::Uncached(_) => Err(BAD_XDR),
        }
    }

    pub(crate) fn seed_before_wrap(&self, session: impl AsSession) -> bool {
        let session = session.id();
        self.core
            .state_for_test(|s| s.seed_before_wrap_for_test(session))
    }

    /// The client of `session`.
    pub(crate) fn client_of(&self, session: impl AsSession) -> Result<ClientId> {
        let session = session.id();
        self.core
            .state_for_test(|s| s.client_for_test(session))
            .ok_or(crate::status::BAD_SESSION)
    }

    /// Say `session`'s client last renewed at second `at` of State's clock.
    pub(crate) fn set_renewed(&self, session: impl AsSession, at: u64) -> Result<()> {
        let session = session.id();
        let done = self
            .core
            .state_for_test(|s| s.set_renewed_for_test(session, at));
        if done {
            Ok(())
        } else {
            Err(crate::status::BAD_SESSION)
        }
    }

    /// An export that recovers from, and writes, the records under `root`, as
    /// a server started now would.
    pub(crate) fn recover_from(&mut self, root: &std::path::Path) -> Result<()> {
        let records = crate::volume::records::Records::load(
            &std::fs::File::open(root)?,
            book_keys(),
            |epoch| Ok(epoch.unwrap_or(0)),
        )?;
        let mut limits = self.volume.limits();
        limits.sessions.bytes = Export::replay_bytes(1);
        limits.lease = crate::lease::lease_units();
        self.core = crate::core::Core::new(
            limits,
            Some(records),
            &members(),
            self.volume.change_seed(),
            [0; 32],
        )?;
        self.core.root(self.volume.root_entry()?)?;
        self.core.tick();
        Ok(())
    }
}

/// The keys and terms the test recovery books are read and written under.
pub(crate) fn book_keys() -> crate::volume::records::Keys {
    crate::volume::records::Keys {
        tag: [7; 32],
        names: [7; 32],
        terms: [0; 32],
    }
}

/// Every principal the wire tests' clients use, as a grant naming them all.
pub(crate) fn members() -> Vec<Principal> {
    let named = ["alice", "bob", "flooder", "newcomer"]
        .map(|name| Principal::Gss(format!("{name}@GLIDENFS.TEST").into_bytes()));
    std::iter::once(crate::session::test_principal())
        .chain(named)
        .collect()
}

impl Export {
    /// EXCHANGE_ID whose result must fit `budget`.
    #[cfg(feature = "krb5i")]
    pub(crate) fn exchange_within(
        &self,
        args: &[u8],
        out: &mut Output,
        budget: crate::budget::Budget,
    ) -> Result<()> {
        let arrival = glidenfs_state::Arrival {
            conn: Bindings::default().conn(),
            caller: caller(&test_principal(), None),
            identity: self.core.identity(&[])?,
            bytes: args.len(),
            ops: 1,
            sequence: None,
        };
        let Admission::Run(running, _) = self.core.admit(arrival, |_| None) else {
            return Err(BAD_XDR);
        };
        let args = crate::session::ExchangeArgs::decode(&mut Input(args))?;
        let answered = crate::session::exchange_id(self, &running, &args, out, budget);
        self.core.complete(running, None);
        answered
    }
}

impl Export {
    /// An UNSTABLE WRITE of `name` by a client of its own, then a COMMIT whose
    /// flush fails: the real barrier fails and fences the export.
    pub(crate) fn fail_commit_for_test(&self, name: &[u8]) -> Result<()> {
        let mut arg = Output::default();
        arg.quad(1);
        arg.opaque(b"commit fault")?;
        arg.words(&[0, 0, 0]);
        let mut reply = Output::default();
        self.exchange(&arg.0, &mut reply)?;
        let client = ClientId(Input(&reply.0).quad()?);
        let mut arg = Output::default();
        arg.quad(client.0);
        arg.words(&[1, 0]);
        for _ in 0..2 {
            arg.words(&[0, 8192, 8192, 512, 16, 1, 0]);
        }
        arg.words(&[0, 0]);
        let mut reply = Output::default();
        self.create_session(&arg.0, &mut reply, &mut Bindings::default())?;
        let session: [u8; 16] = Input(&reply.0).fixed()?;
        self.reclaim_completed(client)?;
        let run = |serial: u32, op: &[u32]| -> Result<u32> {
            let mut call = Output::default();
            call.words(&[0, 1, 5, 53]);
            call.0.extend_from_slice(&session);
            call.words(&[serial, 0, 0, 0, 24, 15]);
            call.opaque(b"v000")?;
            call.word(15);
            call.opaque(name)?;
            call.words(op);
            let mut reply = Output::default();
            compound(
                &mut Input(&call.0),
                &mut reply,
                self,
                &mut Call::new(call.0.len() + 64, &mut Bindings::default()),
            )?;
            Ok(Input(&reply.0).word()?)
        };
        // WRITE: anonymous stateid, offset 0, UNSTABLE, "fault".
        let write = [38, 0, 0, 0, 0, 0, 0, 0, 5, 0x6661_756c, 0x7400_0000];
        assert_eq!(run(1, &write)?, 0, "WRITE");
        self.break_witness_for_test(name)?;
        assert_eq!(run(2, &[5, 0, 0, 0])?, crate::status::IO.0, "COMMIT");
        Ok(())
    }
}

/// Run once, between a later WRITE of this thread being admitted and its
/// running.
pub(crate) fn on_next_write(run: impl FnOnce() + 'static) {
    ON_WRITE.with(|slot| *slot.borrow_mut() = Some(Box::new(run)));
}

pub(crate) fn watched(op: &crate::volume::FileOp<'_>) {
    if matches!(op, crate::volume::FileOp::Write(_))
        && let Some(run) = ON_WRITE.with(|slot| slot.borrow_mut().take())
    {
        run();
    }
}

thread_local! {
    static ON_WRITE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The test `name` of this binary alone, in a process of its own, with `env`:
/// what a test starts when its server is to be killed. Its output is dropped,
/// so its lines never run into this test's, and it is killed with the handle,
/// so a failed test leaves no process holding the run's output open.
pub(crate) fn child(name: &str, env: &[(&str, &str)]) -> std::io::Result<Child> {
    std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--test-threads=1"])
        .envs(env.iter().copied())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(Child)
}

/// A process [`child`] started.
pub(crate) struct Child(std::process::Child);

impl std::ops::Deref for Child {
    type Target = std::process::Child;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Child {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        // One already waited for is left alone.
        if self.0.kill().is_ok() {
            self.0.wait().ok();
        }
    }
}

/// Every name in the tree under `dir` that starts with the server's private
/// prefix, the folder of kept files aside.
pub(crate) fn staged_names(dir: &std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(".glidenfs-new-") && name != ".glidenfs-new-kept" {
            found.push(entry.path());
        }
        if entry.file_type()?.is_dir() {
            found.extend(staged_names(&entry.path())?);
        }
    }
    Ok(found)
}
