//! Test seams for cascading power loss. A second or third failure can land
//! while the volume is returning to service: during the backing store's log
//! replay (`attach`, fired when the attachment first opens its durable state) or between staging and publishing the next write-verifier
//! epoch (`epoch-staged`). Without the `fixture` feature `hit` is an empty
//! function, so production builds carry no plan, no environment read and no
//! way to arm a point. With it, `GLIDENFS_FAULT=<point>=<action>` selects one:
//! `kill` ends the process with SIGKILL, `stall:<path>` creates `<path>` and
//! blocks until killed, `error` returns an I/O error and `errno:<n>` returns
//! the I/O error for that errno.
//!
//! Five more points sit at syscall sites of namespace, attribute and READDIR
//! operations: `statvfs` (before the file system statistics are read),
//! `readdir-entry` (before an entry's child descriptor is opened), and
//! `renamed`, `linked` and `unlinked` (immediately after the rename, link or
//! unlink took effect, where a later fallible step would fail), and
//! `marker-created` (a revocation marker was just created, before its final
//! mode is set: the window of a crash that leaves a marker with the creation
//! mode only), and `access-exec` and `access-append` (before the execute
//! probe and the append-only attribute read of ACCESS), and `created` (CREATE
//! made its object: the steps that follow can still fail). In-process
//! tests arm a plan for their own thread with `arm`.
use std::io;

/// Where a fault can land.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Point {
    /// The export is attached and the backing store is replaying its log.
    Attach,
    /// The next epoch is durable under its temporary name, not yet published.
    EpochStaged,
    /// Before the file system statistics behind space and file counts are read.
    StatVfs,
    /// Before a READDIR entry's child descriptor is opened.
    ReaddirEntry,
    /// A rename took effect; the steps after it have not run.
    Renamed,
    /// A link took effect; the steps after it have not run.
    Linked,
    /// An unlink took effect; the steps after it have not run.
    Unlinked,
    /// The revocation marker exists, created but not yet given its final mode.
    MarkerCreated,
    /// Before ACCESS probes execute permission for a directory or executable.
    AccessExec,
    /// Before ACCESS reads the attributes that make a file append-only.
    AccessAppend,
    /// CREATE made its object; no step after the syscall has run.
    Created,
}

#[cfg(not(feature = "fixture"))]
#[inline(always)]
pub(crate) fn hit(_: Point) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, feature = "fixture"))]
pub(crate) use armed::arm;
#[cfg(feature = "fixture")]
pub(crate) use armed::hit;

#[cfg(feature = "fixture")]
mod armed {
    use super::{Point, io};
    use std::{cell::RefCell, path::PathBuf, sync::OnceLock};

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Action {
        Kill,
        Stall(PathBuf),
        Error,
        Errno(i32),
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Plan(pub(super) Point, pub(super) Action);

    impl Plan {
        /// `<point>=<action>`; anything else is not a plan.
        pub(super) fn parse(text: &str) -> Option<Self> {
            let (point, action) = text.split_once('=')?;
            let point = match point {
                "attach" => Point::Attach,
                "epoch-staged" => Point::EpochStaged,
                "statvfs" => Point::StatVfs,
                "readdir-entry" => Point::ReaddirEntry,
                "renamed" => Point::Renamed,
                "linked" => Point::Linked,
                "unlinked" => Point::Unlinked,
                "marker-created" => Point::MarkerCreated,
                "access-exec" => Point::AccessExec,
                "access-append" => Point::AccessAppend,
                "created" => Point::Created,
                _ => return None,
            };
            let action = match action.split_once(':') {
                None if action == "kill" => Action::Kill,
                None if action == "error" => Action::Error,
                Some(("stall", path)) if !path.is_empty() => Action::Stall(path.into()),
                Some(("errno", n)) => Action::Errno(n.parse().ok().filter(|n| *n > 0)?),
                _ => return None,
            };
            Some(Self(point, action))
        }

        pub(super) fn run(&self, point: Point) -> io::Result<()> {
            if self.0 != point {
                return Ok(());
            }
            match &self.1 {
                Action::Kill => {
                    rustix::process::kill_process(
                        rustix::process::getpid(),
                        rustix::process::Signal::KILL,
                    )?;
                    std::thread::park();
                    Ok(())
                }
                Action::Stall(path) => {
                    std::fs::write(path, b"")?;
                    loop {
                        std::thread::park();
                    }
                }
                Action::Error => Err(io::Error::other("injected fault")),
                Action::Errno(n) => Err(io::Error::from_raw_os_error(*n)),
            }
        }
    }

    thread_local! {
        /// A plan armed by a test for the calling thread only; it wins over
        /// the environment so parallel tests cannot see each other's faults.
        static LOCAL: RefCell<Option<Plan>> = const { RefCell::new(None) };
    }

    /// Disarms the calling thread's plan when dropped.
    #[cfg(test)]
    #[must_use]
    pub(crate) struct Armed;

    #[cfg(test)]
    impl Drop for Armed {
        fn drop(&mut self) {
            LOCAL.with(|local| *local.borrow_mut() = None);
        }
    }

    /// Arm `<point>=<action>` for this thread until the guard drops. A text
    /// that is not a plan is an error, so a typo in a test cannot pass as an
    /// unarmed run.
    #[cfg(test)]
    pub(crate) fn arm(text: &str) -> io::Result<Armed> {
        let plan = Plan::parse(text).ok_or(io::ErrorKind::InvalidInput)?;
        LOCAL.with(|local| *local.borrow_mut() = Some(plan));
        Ok(Armed)
    }

    static PLAN: OnceLock<Option<Plan>> = OnceLock::new();

    /// Fire the armed plan if it names this point.
    pub(crate) fn hit(point: Point) -> io::Result<()> {
        if let Some(result) = LOCAL.with(|local| local.borrow().as_ref().map(|p| p.run(point))) {
            return result;
        }
        let plan = PLAN.get_or_init(|| {
            std::env::var("GLIDENFS_FAULT")
                .ok()
                .and_then(|t| Plan::parse(&t))
        });
        plan.as_ref().map_or(Ok(()), |plan| plan.run(point))
    }
}

#[cfg(all(test, feature = "fixture"))]
mod tests {
    use super::{
        Point,
        armed::{Action, Plan},
    };

    #[test]
    fn plans_parse_exactly_and_fire_only_at_their_point() {
        assert_eq!(
            Plan::parse("attach=kill"),
            Some(Plan(Point::Attach, Action::Kill))
        );
        assert_eq!(
            Plan::parse("epoch-staged=stall:/x/ready"),
            Some(Plan(Point::EpochStaged, Action::Stall("/x/ready".into())))
        );
        for bad in [
            "",
            "attach",
            "attach=",
            "attach=stall",
            "attach=stall:",
            "wal=kill",
            "attach=kill:1",
            "=kill",
            "statvfs=errno",
            "statvfs=errno:0",
            "statvfs=errno:x",
        ] {
            assert_eq!(Plan::parse(bad), None, "{bad}");
        }
        assert_eq!(
            Plan::parse("marker-created=kill"),
            Some(Plan(Point::MarkerCreated, Action::Kill))
        );
        assert_eq!(
            Plan::parse("readdir-entry=errno:2"),
            Some(Plan(Point::ReaddirEntry, Action::Errno(2)))
        );
        let plan = Plan(Point::EpochStaged, Action::Error);
        assert!(plan.run(Point::Attach).is_ok());
        assert!(plan.run(Point::EpochStaged).is_err());
    }
}

#[cfg(all(test, not(feature = "fixture")))]
mod inert {}

/// Between staging a replacement and publishing it. Only the next
/// write-verifier epoch is a named point; other replacements pass.
pub(in crate::volume) fn staged(temp: &str) -> io::Result<()> {
    if temp == crate::volume::epoch::TEMP {
        hit(Point::EpochStaged)?;
    }
    Ok(())
}
