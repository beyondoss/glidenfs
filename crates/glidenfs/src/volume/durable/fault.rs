//! Test seams for cascading power loss. A second or third failure can land
//! while the volume is returning to service: during the backing store's log
//! replay (`attach`, fired when the attachment first opens its durable state) or between staging and publishing the next write-verifier
//! epoch (`epoch-staged`). Without the `fixture` feature `hit` is an empty
//! function, so production builds carry no plan, no environment read and no
//! way to arm a point. With it, `GLIDENFS_FAULT=<point>=<action>` selects one:
//! `kill` ends the process with SIGKILL, `stall:<path>` creates `<path>` and
//! blocks until killed, `error` returns an I/O error.
use std::io;

/// Where a fault can land.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::volume) enum Point {
    /// The export is attached and the backing store is replaying its log.
    Attach,
    /// The next epoch is durable under its temporary name, not yet published.
    EpochStaged,
}

#[cfg(not(feature = "fixture"))]
#[inline(always)]
pub(in crate::volume) fn hit(_: Point) -> io::Result<()> {
    Ok(())
}

#[cfg(feature = "fixture")]
pub(in crate::volume) use armed::hit;

#[cfg(feature = "fixture")]
mod armed {
    use super::{Point, io};
    use std::{path::PathBuf, sync::OnceLock};

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Action {
        Kill,
        Stall(PathBuf),
        Error,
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
                _ => return None,
            };
            let action = match action.split_once(':') {
                None if action == "kill" => Action::Kill,
                None if action == "error" => Action::Error,
                Some(("stall", path)) if !path.is_empty() => Action::Stall(path.into()),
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
            }
        }
    }

    static PLAN: OnceLock<Option<Plan>> = OnceLock::new();

    /// Fire the armed plan if it names this point.
    pub(in crate::volume) fn hit(point: Point) -> io::Result<()> {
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
        ] {
            assert_eq!(Plan::parse(bad), None, "{bad}");
        }
        let plan = Plan(Point::EpochStaged, Action::Error);
        assert!(plan.run(Point::Attach).is_ok());
        assert!(plan.run(Point::EpochStaged).is_err());
    }
}

#[cfg(all(test, not(feature = "fixture")))]
mod inert {
    #[test]
    fn production_builds_ignore_the_environment() {
        // Even with a plan in the environment, no point fires.
        assert!(super::hit(super::Point::Attach).is_ok());
        assert!(super::hit(super::Point::EpochStaged).is_ok());
    }
}

/// Between staging a replacement and publishing it. Only the next
/// write-verifier epoch is a named point; other replacements pass.
pub(in crate::volume) fn staged(temp: &str) -> io::Result<()> {
    if temp == crate::volume::epoch::TEMP {
        hit(Point::EpochStaged)?;
    }
    Ok(())
}
