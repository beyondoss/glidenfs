//! The only place a thread's identity is named, and (design: real file
//! owners, section 4.3) changed. A disk function takes a token and runs its
//! system calls inside [`As::run`], which holds the thread's identity
//! mutably: one at a time, so no call runs under an identity it did not name.
//!
//! One identity exists so far, the process's own: `run` makes no system call.
use glidenfs_kernels::identity::Credentials;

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

impl<'a> AsCaller<'a> {
    pub(crate) fn caller(who: &'a Credentials) -> Self {
        Self(Caller(who))
    }

    /// The user this acts for.
    #[allow(dead_code, reason = "entered by the identity switch of step 10")]
    pub(super) fn who(&self) -> &'a Credentials {
        self.0.0
    }
}

impl AsServer {
    pub(crate) const fn server() -> Self {
        Self(Server(()))
    }
}

impl AsPrivate {
    pub(crate) const fn private() -> Self {
        Self(Private(()))
    }
}

impl<I> As<I> {
    /// Make the system calls of `work` as `I`.
    pub(super) fn run<R>(&self, work: impl FnOnce() -> R) -> R {
        work()
    }
}
