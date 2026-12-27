//! The process that holds the mount: it starts the
//! server, starts it again whenever it ends, and says so. The thread that does
//! this opens nothing on the mount; others sync files for the server
//! (`syncer.rs`).
use crate::fuse::{self, Config, Device};
use crate::{
    log,
    syncer::{self, Syncer},
};
use std::{
    collections::VecDeque,
    io,
    process::{Child, Command, ExitStatus},
    thread,
    time::{Duration, Instant},
};

/// A server that has not come up by now is killed. Only our own process is timed:
/// one says it is up before it waits for the server.
const START_LIMIT: Duration = Duration::from_secs(10);
/// A server that dies sooner than this after it began did not work: something
/// other than one request is killing them.
const LASTS: Duration = Duration::from_secs(1);
/// This many starts that fail within [`WINDOW`], and programs get EIO.
const FAILED_STARTS: usize = 5;
const WINDOW: Duration = Duration::from_secs(60);
/// Between starts while programs get EIO.
const RETRY: Duration = Duration::from_secs(10);
/// How often a server that is not yet known to work is looked at.
const LOOK: Duration = Duration::from_millis(10);

/// What an operator is told.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// A serving server ended and another is being started.
    Died {
        /// Servers that have died so.
        restarts: u64,
    },
    /// Servers do not start: every call now gets EIO.
    Broken,
    /// One started after that and lasted.
    Working,
}

/// Keep a server of the mounted `device` running until it is unmounted.
/// `worker` makes the command of a server, which finds the mount as
/// [`Device::inherited`] and calls [`fuse::serve`].
pub fn supervise(
    device: Device,
    config: Config,
    mut worker: impl FnMut() -> io::Result<Command>,
    mut report: impl FnMut(Event),
) -> io::Result<()> {
    let syncer = device.mounted.clone().map(Syncer::start).transpose()?;
    let mut command = || {
        let mut command = worker()?;
        if let Some(syncer) = &syncer {
            command.env(syncer::ADDRESS, syncer.name());
        }
        Ok::<_, io::Error>(command)
    };
    let mut starts = Starts::default();
    let mut restarts = 0;
    let mut broken = false;
    loop {
        let served = device.served()?;
        let lived = start(&device, command()).and_then(|mut server| {
            follow(&device, served, &mut server, || {
                if std::mem::take(&mut broken) {
                    report(Event::Working);
                }
            })
        });
        let (why, life) = match lived {
            Ok((status, _)) if status.success() => return Ok(()),
            Ok((status, life)) => (status.to_string(), life),
            Err(e) => (e.to_string(), Life::Unserved),
        };
        log(format_args!("the server ended: {why}"));
        if life != Life::Unserved {
            restarts += 1;
            report(Event::Died { restarts });
        }
        if life == Life::Lasting {
            continue;
        }
        if starts.failed(Instant::now()) && !std::mem::replace(&mut broken, true) {
            log(format_args!(
                "{FAILED_STARTS} starts failed in {WINDOW:?}; every call gets EIO"
            ));
            report(Event::Broken);
        }
        // Broken until one lasts, however far apart the failures now are.
        if broken && !fuse::refuse(&device, config, RETRY)? {
            return Ok(());
        }
    }
}

/// A server's process, killed and reaped when dropped, so that no way out of
/// here leaves one running beside its successor.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        // Both do nothing to one already reaped.
        if let Err(e) = self.0.kill().and_then(|()| self.0.wait().map(drop)) {
            log(format_args!("a server could not be ended: {e}"));
        }
    }
}

fn start(device: &Device, command: io::Result<Command>) -> io::Result<Server> {
    let mut command = command?;
    device.hand_over(&mut command)?;
    command.spawn().map(Server)
}

/// How far a server got.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Life {
    /// It never served.
    Unserved,
    /// It served and ended within [`LASTS`].
    Brief,
    /// It served for at least [`LASTS`].
    Lasting,
}

/// Wait for `server` to end, killing one that does not serve within
/// [`START_LIMIT`]. `lasting` is called once it has served for [`LASTS`].
fn follow(
    device: &Device,
    before: u64,
    server: &mut Server,
    lasting: impl FnOnce(),
) -> io::Result<(ExitStatus, Life)> {
    let began = Instant::now();
    let mut serving = None;
    loop {
        // Looked at first: a server that has ended counts nothing more.
        let ended = server.0.try_wait()?;
        if serving.is_none() && device.served()? != before {
            serving = Some(Instant::now());
        }
        let lasted = serving.map(|at| at.elapsed() >= LASTS);
        match (ended, lasted) {
            (Some(status), None) => return Ok((status, Life::Unserved)),
            (Some(status), Some(false)) => return Ok((status, Life::Brief)),
            (Some(status), Some(true)) => return Ok((status, Life::Lasting)),
            (None, Some(true)) => break,
            (None, None) if began.elapsed() >= START_LIMIT => {
                log(format_args!("no server after {START_LIMIT:?}; killing it"));
                server.0.kill()?;
                return Ok((server.0.wait()?, Life::Unserved));
            }
            (None, _) => thread::sleep(LOOK),
        }
    }
    lasting();
    Ok((server.0.wait()?, Life::Lasting))
}

/// When the recent failed starts were.
#[derive(Default)]
struct Starts(VecDeque<Instant>);

impl Starts {
    /// Note a failed start: whether that makes too many.
    fn failed(&mut self, now: Instant) -> bool {
        self.0.push_back(now);
        while self
            .0
            .front()
            .is_some_and(|at| now.duration_since(*at) > WINDOW)
        {
            self.0.pop_front();
        }
        self.0.len() >= FAILED_STARTS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unit test, because no run waits out the minute.
    #[test]
    fn five_failed_starts_within_a_minute_are_too_many() {
        let began = Instant::now();
        let mut starts = Starts::default();
        let at = |s| began + Duration::from_secs(s);
        assert!([0, 1, 2, 3].iter().all(|s| !starts.failed(at(*s))));
        assert!(!starts.failed(at(62)));
        // Two of the five are now within the minute of the last.
        assert!(!starts.failed(at(62)));
        assert!(starts.failed(at(62)));
    }
}
