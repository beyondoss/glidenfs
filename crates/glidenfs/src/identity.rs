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
use glidenfs_kernels::{
    claim::PortPolicy,
    identity::{Credentials, PRIVATE, Policy},
    switch::{PLAN, Record, STEPS, Step},
};
use rustix::thread::{
    CapabilitySet, CapabilitySets, Gid, Uid, capabilities, gettid, set_capabilities,
    set_thread_groups, set_thread_res_gid, set_thread_res_uid,
};
use std::{cell::RefCell, io, sync::OnceLock};

/// What a confined process keeps inside its namespace, effective in a thread
/// at effective uid 0: becoming a caller, and acting on files whoever in the
/// window owns them.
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

/// What this export was told about identity. A process that acts as owners
/// serves this one export.
pub(crate) struct Owned {
    pub(crate) policy: Policy,
    pub(crate) ports: PortPolicy,
}

static OWNED: OnceLock<Owned> = OnceLock::new();

/// From here on every token switches the thread that uses it. Called once, by
/// a confined process while it has one thread.
pub(crate) fn act_as_owners(owned: Owned) -> io::Result<()> {
    if OWNED.set(owned).is_err() {
        return Err(io::Error::other("this process already acts as owners"));
    }
    Ok(())
}

/// The volume's user and group ids are `0..ids()`: the namespace's window,
/// and all but "leave unchanged" where there is none.
pub(crate) fn ids() -> u32 {
    if let Some(owned) = OWNED.get() {
        return owned.policy.window;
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

/// The export's identity settings, in a confined process.
pub(crate) fn owned() -> Option<&'static Owned> {
    OWNED.get()
}

/// Who owns the files that are the server's alone.
pub(crate) fn private_uid() -> u32 {
    match OWNED.get() {
        Some(_) => PRIVATE,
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
    /// `group`: the kernel's own question (the group is one of the thread's,
    /// or it has CAP_FSETID), asked of this thread.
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
        let root = OWNED.get().is_some() && self.who().uid == 0;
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

/// At effective uid 0 alone: the effective set confinement left, without
/// CAP_FSETID. One system call, on the path of a switch.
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
        let confined = OWNED.get().is_some();
        self.run(|| {
            let _raised = confined.then(Raised::new);
            work()
        })
    }
}

impl AsPrivate {
    pub(crate) const fn private() -> Self {
        Self(Private(()))
    }
}

/// Run code that reads the server's files without coming through the disk
/// module (the GSS library's keytab and replay cache) as the server. A thread
/// otherwise keeps whichever identity it had last.
#[cfg(feature = "krb5i")]
pub(crate) fn as_server<R>(work: impl FnOnce() -> R) -> R {
    AsServer::server().run(work)
}

impl<I: Identity> As<I> {
    /// Make the system calls of `work` as `I`.
    pub(crate) fn run<R>(&self, work: impl FnOnce() -> R) -> R {
        if OWNED.get().is_none() {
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
        let mut done = 0;
        for step in PLAN {
            if let Err(e) = take(step, switch.wanted()) {
                die(&format_args!("identity switch failed at {step:?}: {e}"));
            }
            done += 1;
        }
        self.record.finish(switch, done);
        debug_assert_eq!(done, STEPS);
    }
}

/// One system call of a switch, of this thread alone: libc's wrappers would
/// change every thread. The real and saved ids stay 0, so effective uid 0 can
/// be taken back.
fn take(step: Step, wanted: &Credentials) -> rustix::io::Result<()> {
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
                *to = Gid::from_raw(*from);
            }
            set_thread_groups(set)
        }
        Step::Gid => set_thread_res_gid(Gid::ROOT, Gid::from_raw(wanted.gid), Gid::ROOT),
        Step::Uid => set_thread_res_uid(Uid::ROOT, Uid::from_raw(wanted.uid), Uid::ROOT),
    }
}

/// A thread whose identity is not what a call names must make no call.
fn die(cause: &dyn std::fmt::Display) -> ! {
    crate::report::report(format_args!("stopping: {cause}"));
    std::process::abort()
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
