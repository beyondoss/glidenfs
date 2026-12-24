//! The process that holds the mount (design-client.md section 2): it starts the
//! server, starts it again whenever it ends, and says so. It opens nothing on
//! the mount.
use crate::fuse::{self, Config, Device};
use std::{
    collections::VecDeque,
    io,
    os::fd::OwnedFd,
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

/// This many starts that fail within [`WINDOW`], and programs get EIO.
const FAILED_STARTS: usize = 5;
const WINDOW: Duration = Duration::from_secs(60);
/// Between starts while programs get EIO.
const RETRY: Duration = Duration::from_secs(10);
/// How often a server that is starting is looked at.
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
    /// One started after that.
    Working,
}

/// Mount at `target` and keep a server running until the mount is unmounted.
/// `worker` makes the command of a server, which finds the mount as
/// [`Device::inherited`] and calls [`fuse::serve`].
pub fn supervise(
    target: &Path,
    config: Config,
    mut worker: impl FnMut() -> io::Result<Command>,
    mut report: impl FnMut(Event),
) -> io::Result<()> {
    let device = fuse::attach(target, config)?;
    let mut starts = Starts::default();
    let mut restarts = 0;
    let mut broken = false;
    loop {
        let served = fuse::served(&device.memory)?;
        let ended = start(&device, worker()).and_then(|mut server| {
            let status = until_serving(&device, served, &mut server)?;
            if status.is_some() {
                return Ok(status);
            }
            if std::mem::take(&mut broken) {
                report(Event::Working);
            }
            server.wait().map(Some)
        });
        let ready = fuse::served(&device.memory)? != served;
        let why = match ended {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(status) => format!("{status:?}"),
            Err(e) => e.to_string(),
        };
        eprintln!("glidenfs-client: the server ended: {why}");
        if ready {
            restarts += 1;
            report(Event::Died { restarts });
        } else if starts.failed(Instant::now()) {
            if !std::mem::replace(&mut broken, true) {
                eprintln!(
                    "glidenfs-client: {FAILED_STARTS} starts failed in {WINDOW:?}; every call gets EIO"
                );
                report(Event::Broken);
            }
            if !fuse::refuse(&device, config, RETRY)? {
                return Ok(());
            }
        }
    }
}

fn start(device: &Device, command: io::Result<Command>) -> io::Result<Child> {
    let pass = |fd: &OwnedFd| fd.try_clone().map(Stdio::from);
    command?
        .stdin(pass(&device.fuse)?)
        .stdout(pass(&device.memory)?)
        .spawn()
}

/// `None` once the server has mapped the slots and serves; its status if it
/// ended first.
fn until_serving(
    device: &Device,
    before: u64,
    server: &mut Child,
) -> io::Result<Option<ExitStatus>> {
    loop {
        if fuse::served(&device.memory)? != before {
            return Ok(None);
        }
        if let Some(status) = server.try_wait()? {
            return Ok(Some(status));
        }
        thread::sleep(LOOK);
    }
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

    /// A unit test, because no run waits out the minute of section 11.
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
