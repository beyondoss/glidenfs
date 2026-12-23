//! An inherited launcher pipe can permanently revoke a listener grant.
use super::{
    commands::{Commands, revoked_port},
    *,
};

pub(super) struct Target {
    pub port: u16,
    pub export: Option<Arc<Export>>,
    pub directory: revocation::Directory,
}

enum Persistence<'a> {
    Failed(io::Error),
    Writing(thread::ScopedJoinHandle<'a, io::Result<()>>),
}

impl Persistence<'_> {
    fn ready(&self) -> bool {
        match self {
            Self::Failed(_) => true,
            Self::Writing(worker) => worker.is_finished(),
        }
    }

    fn finish(self) -> io::Result<()> {
        match self {
            Self::Failed(error) => Err(error),
            Self::Writing(worker) => joined("revocation worker", worker.join())?,
        }
    }
}

fn reply(port: u16, success: bool) -> io::Result<()> {
    let mut out = io::stdout().lock();
    let status = if success { "REVOKED" } else { "REVOKE_FAILED" };
    writeln!(out, "{status} {port}")?;
    out.flush()
}

pub(super) fn run(exports: &[Target], stop: &AtomicBool) -> io::Result<()> {
    thread::scope(|scope| {
        // Stop admission on controller loss before joining any blocked sync.
        let _stop = StopOnExit(stop);
        pump(scope, exports, stop)
    })
}

/// Revocations in flight and finished, for one controller.
struct Revocations<'scope, 'env> {
    scope: &'scope thread::Scope<'scope, 'env>,
    exports: &'scope [Target],
    pending: Vec<(
        u16,
        Option<&'scope rpc::krb5i::Acceptor>,
        Persistence<'scope>,
    )>,
    completed: std::collections::HashMap<u16, bool>,
}

impl<'scope> Revocations<'scope, '_> {
    /// Acknowledge every revocation whose cutoff and write have finished.
    fn settle(&mut self) -> io::Result<()> {
        for (port, acceptor, job) in self.pending.extract_if(.., |(_, a, job)| {
            a.is_none_or(|a| a.grant.drained()) && job.ready()
        }) {
            let result = job.finish().and(acceptor.map_or(Ok(()), |a| a.clear()));
            if let Err(error) = &result {
                report(format_args!("revoking port {port}: {error}"));
            }
            self.completed.insert(port, result.is_ok());
            reply(port, result.is_ok())?;
        }
        Ok(())
    }

    /// One revocation command: cut admission off at once, persist in the
    /// background. A repeated command re-acknowledges or is ignored.
    fn revoke(&mut self, port: u16) -> io::Result<()> {
        if let Some(&success) = self.completed.get(&port) {
            return reply(port, success);
        }
        if self.pending.iter().any(|(p, _, _)| *p == port) {
            return Ok(());
        }
        let exports = self.exports;
        let target = exports
            .iter()
            .find(|target| target.port == port)
            .ok_or_else(usage)?;
        let acceptor = target
            .export
            .as_ref()
            .map(|export| export.integrity.as_ref().ok_or_else(usage))
            .transpose()?;
        if let Some(a) = acceptor {
            a.grant.revoke();
        }
        // One write per export at most. A slow sync must not hold up
        // admission cutoff or acknowledgement on another volume.
        let job =
            match thread::Builder::new().spawn_scoped(self.scope, || target.directory.persist()) {
                Ok(worker) => Persistence::Writing(worker),
                Err(error) => Persistence::Failed(error),
            };
        self.pending.push((port, acceptor, job));
        Ok(())
    }
}

fn pump<'scope>(
    scope: &'scope thread::Scope<'scope, '_>,
    exports: &'scope [Target],
    stop: &AtomicBool,
) -> io::Result<()> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let stdin = io::stdin();
    let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
    let mut revocations = Revocations {
        scope,
        exports,
        pending: Vec::new(),
        completed: std::collections::HashMap::new(),
    };
    let mut commands = Commands::default();
    while !stop.load(Ordering::Acquire) {
        revocations.settle()?;
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: if revocations.pending.is_empty() {
                100_000_000
            } else {
                1_000_000
            },
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        // Avoid buffering a second command where poll cannot see it.
        let mut buf = [0; 1024];
        let count = rustix::io::read(&stdin, &mut buf)?;
        if count == 0 {
            return Err(io::Error::other("grant controller closed"));
        }
        commands.feed(buf.get(..count).ok_or_else(usage)?, |line| {
            revocations.revoke(revoked_port(line)?)
        })?;
    }
    Ok(())
}
