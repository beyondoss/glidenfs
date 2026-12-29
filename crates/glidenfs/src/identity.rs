//! The only place a thread's identity is named and changed (design: real file
//! owners, section 4.3). A disk function takes a token and runs its system
//! calls inside [`As::run`], which holds the thread's identity mutably: one at
//! a time, so no call runs under an identity it did not name.
//!
//! In a confined process ([`act_as_owners`]) `run` makes the thread the
//! token's identity first, through [`switch_plan`](glidenfs_kernels::switch),
//! and keeps it until a token names another. A switch that fails part way ends
//! the process. In the unconfined fixture server (never a release build) every
//! token is the process's own identity and `run` makes no system call.
//!
//! A token names ids of the volume; a confined process is in the host's user
//! namespace and every volume's mount is idmapped by one [`Window`], so the
//! thread takes, and every file shows, the host id of each. [`host_id`] and
//! [`volume_id`] are the only translations.
use crate::report::die;
use glidenfs_kernels::{
    claim::PortPolicy,
    identity::{Credentials, PRIVATE, Policy, Window},
    switch::{PLAN, Record, STEPS, Step},
};
use rustix::thread::{
    CapabilitySet, CapabilitySets, Gid, Uid, capabilities, gettid, set_capabilities,
    set_thread_groups, set_thread_res_gid, set_thread_res_uid,
};
use std::{cell::RefCell, io, sync::OnceLock};

/// What a confined process keeps, effective in a thread that is the volume's
/// root (or the host's, between identities): becoming a caller, acting on
/// files whoever in the window owns them, and opening one by its handle.
pub(crate) const KEPT: CapabilitySet = CapabilitySet::SETUID
    .union(CapabilitySet::SETGID)
    .union(CapabilitySet::CHOWN)
    .union(CapabilitySet::FOWNER)
    .union(CapabilitySet::DAC_OVERRIDE)
    .union(CapabilitySet::DAC_READ_SEARCH);
/// Permitted, and effective only around a root caller's chmod and chown and a
/// holder's logged changes.
pub(crate) const RAISED: CapabilitySet = CapabilitySet::FSETID;

/// Supplementary groups an identity may hold (RFC 5531 §14, AUTH_SYS).
pub(crate) const MAX_GROUPS: usize = 16;

/// What one export was told about identity. It belongs to its volume.
pub(crate) struct Owned {
    pub(crate) policy: Policy,
    pub(crate) ports: PortPolicy,
}

/// The id window of a confined process, set when it starts to act as owners.
static WINDOW: OnceLock<Window> = OnceLock::new();

/// From here on every token switches the thread that uses it, among the host
/// ids of `window`. Called once, by a confined process before it serves a
/// volume.
pub(crate) fn act_as_owners(window: Window) -> io::Result<()> {
    if WINDOW.set(window).is_err() {
        return Err(io::Error::other("this process already acts as owners"));
    }
    Ok(())
}

/// The volume's user and group ids are `0..ids()`: the window's, and all but
/// "leave unchanged" where there is none.
pub(crate) fn ids() -> u32 {
    if let Some(window) = WINDOW.get() {
        return window.count();
    }
    // An unconfined fixture server has every id, unless a test gives it fewer.
    #[cfg(any(test, feature = "fixture"))]
    if let Some(ids) = std::env::var("GLIDENFS_FIXTURE_IDS")
        .ok()
        .and_then(|ids| ids.parse().ok())
    {
        return ids;
    }
    u32::MAX
}

/// Whether this process switches identity for its callers.
pub(crate) fn confined() -> bool {
    WINDOW.get().is_some()
}

/// The id to give the kernel for the volume's user or group `id`; `None`, so
/// that nothing is done, for one the volume does not have.
pub(crate) fn host_id(id: u32) -> Option<u32> {
    match WINDOW.get() {
        Some(window) => window.to_host(id),
        None => (id != u32::MAX).then_some(id),
    }
}

/// The volume's user or group an id a file shows stands for; `None` for one
/// that is none of them.
pub(crate) fn volume_id(host: u32) -> Option<u32> {
    match WINDOW.get() {
        Some(window) => window.from_host(host),
        None => Some(host),
    }
}

/// Who owns the files that are the server's alone, as their status shows it.
pub(crate) fn private_uid() -> u32 {
    match WINDOW.get() {
        Some(window) => window.private_host(),
        None => rustix::process::geteuid().as_raw(),
    }
}

/// Root in the export's namespace.
static SERVER: Credentials = Credentials {
    uid: 0,
    gid: 0,
    groups: Vec::new(),
};
static PRIVATE_OWNER: Credentials = Credentials {
    uid: PRIVATE,
    gid: PRIVATE,
    groups: Vec::new(),
};

/// A request's user.
pub(crate) struct Caller<'a>(&'a Credentials);
/// The server itself.
pub(crate) struct Server(());
/// The owner of the server's private files.
pub(crate) struct Private(());

/// Authority to act as `I`.
pub(crate) struct As<I>(I);

/// Authority for work done for one request's user.
pub(crate) type AsCaller<'a> = As<Caller<'a>>;
/// The server's own authority. Each use of it is written out.
pub(crate) type AsServer = As<Server>;
/// The authority over the server's private files.
pub(crate) type AsPrivate = As<Private>;

/// What a token stands for.
pub(crate) trait Identity {
    fn credentials(&self) -> &Credentials;
}

impl Identity for Caller<'_> {
    fn credentials(&self) -> &Credentials {
        self.0
    }
}

impl Identity for Server {
    fn credentials(&self) -> &Credentials {
        &SERVER
    }
}

impl Identity for Private {
    fn credentials(&self) -> &Credentials {
        &PRIVATE_OWNER
    }
}

impl<'a> AsCaller<'a> {
    pub(crate) fn caller(who: &'a Credentials) -> Self {
        Self(Caller(who))
    }

    /// The user this acts for.
    pub(crate) fn who(&self) -> &'a Credentials {
        self.0.0
    }

    /// Whether a chmod by this caller leaves the setgid of an object of
    /// `group`, as the object's status shows it: the kernel's own question
    /// (the group is one of the thread's, or it has CAP_FSETID), asked of
    /// this thread.
    pub(crate) fn chmod_keeps_setgid(&self, group: u32) -> rustix::io::Result<bool> {
        self.run_keeping_setgid(|| {
            Ok(rustix::process::getegid().as_raw() == group
                || rustix::process::getgroups()?
                    .iter()
                    .any(|own| own.as_raw() == group)
                || capabilities(None)?.effective.contains(RAISED))
        })
    }

    /// [`As::run`] for a chmod or chown. For uid 0 alone CAP_FSETID is
    /// effective while `work` runs, so that root's change keeps a setgid on a
    /// file whose group root is not in, as on a local file system. It is
    /// effective at no other time: a write always clears set-ID bits.
    pub(crate) fn run_keeping_setgid<R>(&self, work: impl FnOnce() -> R) -> R {
        let root = confined() && self.who().uid == 0;
        self.run(|| {
            let _raised = root.then(Raised::new);
            work()
        })
    }
}

/// CAP_FSETID in this thread's effective set, until dropped.
struct Raised(());

impl Raised {
    fn new() -> Self {
        set_fsetid(true).unwrap_or_else(|e| die(&format_args!("raising CAP_FSETID: {e}")));
        Self(())
    }
}

impl Drop for Raised {
    fn drop(&mut self) {
        set_fsetid(false).unwrap_or_else(|e| die(&format_args!("lowering CAP_FSETID: {e}")));
    }
}

/// Make CAP_FSETID effective, or not, leaving the thread's other effective
/// capabilities as they are: a thread of another user has none.
fn set_fsetid(effective: bool) -> rustix::io::Result<()> {
    let mut sets = capabilities(None)?;
    sets.effective.set(RAISED, effective);
    set_capabilities(None, sets)
}

/// Where the thread is the host's root or the volume's: the effective set
/// confinement left, without CAP_FSETID. One system call, on the path of a
/// switch.
fn without_raised() -> rustix::io::Result<()> {
    set_capabilities(
        None,
        CapabilitySets {
            effective: KEPT,
            permitted: KEPT.union(RAISED),
            inheritable: CapabilitySet::empty(),
        },
    )
}

impl AsServer {
    pub(crate) const fn server() -> Self {
        Self(Server(()))
    }

    /// [`As::run`] for a change a holder decided on: a chmod, chown, write or
    /// truncation. CAP_FSETID is effective while `work` runs, so that no set-ID
    /// bit goes but those the holder logged: it knows its program's groups and
    /// whether it has CAP_FSETID.
    pub(crate) fn run_keeping_setgid<R>(&self, work: impl FnOnce() -> R) -> R {
        let raise = confined();
        self.run(|| {
            let _raised = raise.then(Raised::new);
            work()
        })
    }
}

impl AsPrivate {
    pub(crate) const fn private() -> Self {
        Self(Private(()))
    }
}

impl<I: Identity> As<I> {
    /// Make the system calls of `work` as `I`.
    pub(crate) fn run<R>(&self, work: impl FnOnce() -> R) -> R {
        #[cfg(any(test, feature = "fixture"))]
        let _acting = acting::Acting::enter();
        if !confined() {
            return work();
        }
        THREAD.with(|thread| {
            let Ok(mut thread) = thread.try_borrow_mut() else {
                die(&"two identities at once on one thread");
            };
            thread.enter(self.0.credentials());
            work()
        })
    }
}

/// Fixture builds: whether this thread is inside [`As::run`], which every
/// call that resolves a name or asks a permission must be
/// (`volume/disk/checked.rs`). A thread keeps the last identity it took, so a
/// call outside would be made as whoever that was.
#[cfg(any(test, feature = "fixture"))]
mod acting {
    use super::die;
    use std::cell::Cell;

    thread_local! {
        static ACTING: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) struct Acting(());

    impl Acting {
        /// Unconfined too, where one inside another would otherwise pass
        /// unseen until it ended a confined server.
        pub(super) fn enter() -> Self {
            if ACTING.replace(true) {
                die(&"two identities at once on one thread");
            }
            Self(())
        }
    }

    impl Drop for Acting {
        fn drop(&mut self) {
            ACTING.set(false);
        }
    }

    pub(crate) fn require() {
        if !ACTING.get() {
            die(&format_args!(
                "a file system call outside As::run\n{}",
                std::backtrace::Backtrace::force_capture()
            ));
        }
    }
}
#[cfg(any(test, feature = "fixture"))]
pub(crate) use acting::require as require_acting;

struct Thread {
    /// Unknown in a new thread, whatever it inherited from its creator.
    record: Record,
    /// The main thread holds the parent-death signal, which a change of
    /// credentials clears.
    main: bool,
}

thread_local! {
    static THREAD: RefCell<Thread> = RefCell::new(Thread {
        record: Record::new(),
        main: gettid() == rustix::process::getpid(),
    });
}

impl Thread {
    fn enter(&mut self, wanted: &Credentials) {
        if self.main {
            die(&"the main thread must never switch identity");
        }
        let Some(switch) = self.record.enter(wanted) else {
            return;
        };
        let Some(window) = WINDOW.get() else {
            die(&"an identity switch without a window");
        };
        let mut done = 0_usize;
        for step in PLAN {
            if let Err(e) = take(*window, step, switch.wanted()) {
                die(&format_args!("identity switch failed at {step:?}: {e}"));
            }
            done = done.saturating_add(1);
        }
        self.record.finish(switch, done);
        #[allow(clippy::disallowed_macros, reason = "debug_assert: debug builds only")]
        {
            debug_assert_eq!(done, STEPS);
        }
    }
}

/// One step of a switch, of this thread alone: libc's wrappers would change
/// every thread. The real and saved ids stay the host's 0, so effective uid 0
/// can be taken back. An id the volume does not have fails the step.
fn take(window: Window, step: Step, wanted: &Credentials) -> rustix::io::Result<()> {
    let host = |id| window.thread_id(id).ok_or(rustix::io::Errno::INVAL);
    match step {
        // Coming back to effective uid 0 the kernel makes every permitted
        // capability effective again, CAP_FSETID with them.
        Step::Root => {
            set_thread_res_uid(Uid::ROOT, Uid::ROOT, Uid::ROOT)?;
            without_raised()
        }
        Step::Groups => {
            let mut groups = [Gid::ROOT; MAX_GROUPS];
            let Some(set) = groups.get_mut(..wanted.groups.len()) else {
                return Err(rustix::io::Errno::INVAL);
            };
            for (to, from) in set.iter_mut().zip(&wanted.groups) {
                *to = Gid::from_raw(host(*from)?);
            }
            set_thread_groups(set)
        }
        Step::Gid => set_thread_res_gid(Gid::ROOT, Gid::from_raw(host(wanted.gid)?), Gid::ROOT),
        Step::Uid => {
            set_thread_res_uid(Uid::ROOT, Uid::from_raw(host(wanted.uid)?), Uid::ROOT)?;
            // The volume's root is not the host's: leaving effective uid 0
            // cleared the effective set, and root of the volume has it.
            if wanted.uid == 0 {
                without_raised()
            } else {
                Ok(())
            }
        }
    }
}

/// The unconfined fixture server's CAP_DAC_READ_SEARCH for one open by
/// handle: effective while this lives, taken from the permitted set its test
/// binary was given (`verify/test-runner.sh`) and no more. Effective at any
/// other time it would pass the permission checks the tests are about. A
/// process without it gets the kernel's EPERM, and root has it already.
#[cfg(any(test, feature = "fixture"))]
pub(crate) struct FixtureSearch(Option<CapabilitySets>);

#[cfg(any(test, feature = "fixture"))]
impl FixtureSearch {
    pub(crate) fn raise() -> rustix::io::Result<Self> {
        const SEARCH: CapabilitySet = CapabilitySet::DAC_READ_SEARCH;
        let before = capabilities(None)?;
        if confined() || before.effective.contains(SEARCH) || !before.permitted.contains(SEARCH) {
            return Ok(Self(None));
        }
        let mut raised = before;
        raised.effective |= SEARCH;
        set_capabilities(None, raised)?;
        Ok(Self(Some(before)))
    }
}

#[cfg(any(test, feature = "fixture"))]
impl Drop for FixtureSearch {
    fn drop(&mut self) {
        if let Some(before) = self.0 {
            set_capabilities(None, before)
                .unwrap_or_else(|e| die(&format_args!("lowering CAP_DAC_READ_SEARCH: {e}")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::thread::capabilities;

    /// Marks the child process, which has every capability in a user
    /// namespace of its own.
    const CHILD: &str = "GLIDENFS_RAISED_CHILD";

    fn effective() -> io::Result<bool> {
        Ok(capabilities(None)?.effective.contains(RAISED))
    }

    /// A unit test because nothing a client sends can return early or panic
    /// inside a chmod: CAP_FSETID is lowered on both ways out of the scope
    /// that raised it (design 4.2).
    #[test]
    fn raised_is_lowered_however_its_scope_ends() -> io::Result<()> {
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new("unshare")
                .args(["--user", "--map-root-user"])
                .arg(std::env::current_exe()?)
                .args([
                    "--exact",
                    "identity::tests::raised_is_lowered_however_its_scope_ends",
                ])
                .env(CHILD, "1")
                .status()?;
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!("child: {status}")))
            };
        }
        set_fsetid(false)?;
        let returned = || -> io::Result<()> {
            let _raised = Raised::new();
            assert!(effective()?, "not raised");
            Err(io::Error::other("early"))
        };
        assert!(returned().is_err());
        assert!(!effective()?, "raised after an early return");
        let unwound = std::panic::catch_unwind(|| {
            let _raised = Raised::new();
            std::panic::resume_unwind(Box::new(()));
        });
        assert!(unwound.is_err());
        assert!(!effective()?, "raised after a panic");
        Ok(())
    }
}
