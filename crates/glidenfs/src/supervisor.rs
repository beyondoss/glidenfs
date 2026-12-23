//! One server process per export. This process holds the listeners, starts
//! each export's process inside its own cgroup, restarts the one that exits
//! or stops beating, passes on revocation and shutdown, and serves nothing
//! itself. What to do about each event is decided by
//! [`glidenfs_kernels::supervise`].
mod cgroup;
mod handed;
mod launcher;
mod process;
mod tenant;

use crate::{
    report::report,
    server::{self, Flags, child, commands::Commands, owned::Settings, revocation::Directory, say},
};
use cgroup::Limits;
use glidenfs_kernels::supervise::{Event, Phase};
use handed::{Handover, Volume};
use launcher::{Launcher, Line};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    ffi::OsString,
    io,
    net::{Ipv4Addr, TcpListener},
    os::fd::{AsFd, OwnedFd},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use tenant::Tenant;

/// How long a listener address may stay taken by the processes of a
/// supervisor that just died.
const BIND_WAIT: Duration = Duration::from_secs(5);
/// The longest one turn of the loop waits for something to happen.
const TURN: Duration = Duration::from_millis(50);
/// The turn while a process that closed its pipe has no status yet.
const REAP_TURN: Duration = Duration::from_millis(1);
/// How often a process that is not ready yet is reported.
const SLOW_START: Duration = Duration::from_secs(30);

/// Run the server: the supervisor, or, when the command line says so, the
/// process of one export that a supervisor starts.
pub fn run(args: &[OsString], stop: &AtomicBool) -> io::Result<()> {
    match args {
        [first, rest @ ..] if first == child::FLAG => child::serve(rest, stop),
        [first, rest @ ..] if first == child::PERSIST_FLAG => child::persist(rest),
        _ => Supervisor::start(args)?.run(stop),
    }
}

/// `--cgroup DIR MEMORY_BYTES THREADS`, before the server's flags.
fn limits(args: &[OsString]) -> io::Result<(Option<Limits>, &[OsString])> {
    match args {
        [flag, dir, memory, threads, rest @ ..] if flag == "--cgroup" => {
            let limits = Limits {
                dir: dir.into(),
                memory: number(memory)?,
                threads: number(threads)?,
            };
            Ok((Some(limits), rest))
        }
        // Only a test build serves an export that nothing limits.
        #[cfg(feature = "fixture")]
        _ => Ok((None, args)),
        #[cfg(not(feature = "fixture"))]
        _ => Err(server::usage()),
    }
}

fn number<T: std::str::FromStr>(word: &OsString) -> io::Result<T> {
    word.to_str()
        .and_then(|w| w.parse().ok())
        .ok_or_else(server::usage)
}

fn bind(address: (Ipv4Addr, u16)) -> io::Result<TcpListener> {
    let end = Instant::now() + BIND_WAIT;
    loop {
        match TcpListener::bind(address) {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < end => {
                thread::sleep(TURN);
            }
            bound => return bound,
        }
    }
}

struct Supervisor {
    tenants: Vec<Tenant>,
    /// The launcher's pipe, under `--control-stdin` or `--launcher`.
    controller: Option<(OwnedFd, Commands)>,
    /// Under `--launcher`: exports are stopped one by one and reported.
    launcher: Option<Launcher>,
    /// An export failed or was down when the server stopped it.
    failed: bool,
    started: Instant,
    /// `READY` has been said.
    ready: bool,
    slow_reported: Instant,
}

impl Supervisor {
    /// Check the whole command line and bind every listener. A group that
    /// does not check out starts nothing.
    fn start(args: &[OsString]) -> io::Result<Self> {
        let (mut handover, args) = Handover::take(args)?;
        let (limits, args) = limits(args)?;
        let (launcher, args) = Launcher::take(args)?;
        let (flags, words) = Flags::parse(args)?;
        let flag_words = args.get(..args.len() - words.len()).unwrap_or_default();
        let groups = server::groups(&flags, words, &|address| handover.has(address))?;
        // Raises the descriptor limit, which every process inherits, and
        // refuses one too small to serve before anything starts.
        let slots = match &launcher {
            Some(launcher) => launcher.slots(groups.len())?,
            None => groups.len(),
        };
        crate::descriptors::plan(slots)?;
        if let Some(limits) = &limits {
            limits.prepare()?;
        }
        for group in &groups {
            let Some(settings) = handover.settings(group.address()) else {
                continue;
            };
            let settings = Settings::parse(settings.to_str().ok_or_else(server::usage)?)?;
            if flags.kerberos() && !settings.forces_identity() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a Kerberos export with owners needs identity=UID:GID[:GID,...]",
                ));
            }
        }
        let exports = OsString::from(slots.to_string());
        let mut tenants = Vec::with_capacity(groups.len());
        for group in &groups {
            let mut argv = vec![exports.clone()];
            argv.extend_from_slice(flag_words);
            argv.extend_from_slice(group.words);
            let cell = limits
                .as_ref()
                .map(|l| l.cell(group.address()))
                .transpose()?;
            tenants.push(Tenant::new(
                group.address(),
                launcher.is_some(),
                argv,
                bind(group.address())?,
                match handover.claim(group.address()) {
                    Some(handed) => Volume::Handed(handed),
                    None => Volume::Path(Directory::open(group.root)?),
                },
                cell,
            )?);
        }
        let commands = if launcher.is_some() {
            Commands::longest(launcher::LINE_MAX)
        } else {
            Commands::default()
        };
        let controller = (flags.controlled() || launcher.is_some())
            .then(|| handover.controller())
            .transpose()?
            .map(|pipe| (pipe, commands));
        handover.finish()?;
        Ok(Self {
            tenants,
            controller,
            launcher,
            failed: false,
            started: Instant::now(),
            ready: false,
            slow_reported: Instant::now(),
        })
    }

    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Until every export has shut down. An error is the first reason the run
    /// was not clean.
    fn run(mut self, stop: &AtomicBool) -> io::Result<()> {
        let mut stopping = false;
        let mut broken = None;
        loop {
            if !stopping && (stop.load(Ordering::Acquire) || broken.is_some()) {
                stopping = true;
                self.each(Event::Stop)?;
            }
            // A lost launcher stops the server, cleanly first.
            if let Err(e) = self.turn(stopping)
                && broken.replace(e).is_some()
            {
                break;
            }
            // A launcher may still add or stop exports, so theirs runs on.
            let all_down = self.launcher.is_none()
                && self.tenants.iter().all(|t| t.state.phase == Phase::GaveUp);
            if self.tenants.iter().all(Tenant::idle) && (stopping || all_down) {
                if all_down && broken.is_none() {
                    broken = Some(io::Error::other("every export is down"));
                }
                break;
            }
        }
        let failed = self.failed
            || self
                .tenants
                .iter()
                .any(|t| t.failed || t.state.phase == Phase::GaveUp);
        match broken {
            Some(e) => Err(e),
            None if failed => Err(io::Error::other("an export did not end cleanly")),
            None => Ok(()),
        }
    }

    fn each(&mut self, event: Event) -> io::Result<()> {
        let now = self.now();
        self.tenants
            .iter_mut()
            .try_for_each(|t| t.handle(event, now))
    }

    /// Wait for something to happen, then take all of it.
    fn turn(&mut self, stopping: bool) -> io::Result<()> {
        let commands = self.wait(stopping)?;
        self.hear()?;
        let now = self.now();
        for tenant in &mut self.tenants {
            tenant.settle(now)?;
        }
        if commands {
            self.command()?;
        }
        self.each(Event::Tick)?;
        self.retire(stopping)?;
        if stopping && self.launcher.is_some() {
            return Ok(());
        }
        self.announce()
    }

    /// Sleep until a process writes or ends, the controller writes, or a
    /// timer may be due. Returns whether the controller wrote.
    fn wait(&self, stopping: bool) -> io::Result<bool> {
        // Once shutting down, the controller has nothing left to say.
        let pipe = self.controller.as_ref().filter(|_| !stopping);
        let controlled = pipe.is_some();
        let mut fds: Vec<_> = pipe
            .map(|(pipe, _)| PollFd::new(pipe, PollFlags::IN))
            .into_iter()
            .collect();
        let mut turn = TURN;
        for process in self.tenants.iter().filter_map(|t| t.process.as_ref()) {
            if process.closed {
                turn = REAP_TURN;
            } else {
                fds.push(PollFd::new(process.output(), PollFlags::IN));
            }
        }
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: turn.subsec_nanos().into(),
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(_) => Ok(controlled && fds.first().is_some_and(|fd| !fd.revents().is_empty())),
            Err(rustix::io::Errno::INTR) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Take every line the processes wrote.
    fn hear(&mut self) -> io::Result<()> {
        let now = self.now();
        for index in 0..self.tenants.len() {
            let Some(tenant) = self.tenants.get_mut(index) else {
                continue;
            };
            let Some(process) = &mut tenant.process else {
                continue;
            };
            match process.lines() {
                Ok(lines) => {
                    for line in lines {
                        self.line(index, &line, now)?;
                    }
                }
                Err(e) => tenant.lost("reading from its process", &e, now)?,
            }
        }
        Ok(())
    }

    fn line(&mut self, index: usize, line: &str, now: u64) -> io::Result<()> {
        let twin = line.strip_prefix("READY ").filter(|&id| {
            id != "-"
                && self
                    .tenants
                    .iter()
                    .enumerate()
                    .any(|(other, t)| other != index && t.identity.as_deref() == Some(id))
        });
        let Some(tenant) = self.tenants.get_mut(index) else {
            return Ok(());
        };
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        match word {
            // Two exports with one identity would look like one server to a
            // client that mounts both.
            "READY" if twin.is_some() => {
                report(format_args!(
                    "export {}: duplicate export identity",
                    tenant.port
                ));
                tenant.signal(rustix::process::Signal::KILL);
                Ok(())
            }
            "READY" => {
                tenant.identity = Some(rest.to_owned()).filter(|id| id != "-");
                if let Some(process) = &mut tenant.process {
                    process.ready = true;
                }
                tenant.handle(Event::Ready, now)
            }
            "BEAT" => tenant.handle(Event::Beat, now),
            "REVOKED" => {
                tenant.handle(Event::Revoked, now)?;
                tenant.answer(true)
            }
            // The flag stays: no process starts again without the marker.
            "REVOKE_FAILED" => tenant.answer(false),
            _ => {
                report(format_args!(
                    "export {}: unexpected line from its process: {line}",
                    tenant.port
                ));
                Ok(())
            }
        }
    }

    /// Read the controller's pipe. Its end, or a line that names no export,
    /// is a broken controller.
    fn command(&mut self) -> io::Result<()> {
        let mut buffer = [0; 1024];
        let now = self.now();
        let Some((pipe, commands)) = &mut self.controller else {
            return Ok(());
        };
        let count = rustix::io::read(pipe.as_fd(), &mut buffer)?;
        if count == 0 {
            return Err(io::Error::other("grant controller closed"));
        }
        let launched = self.launcher.is_some();
        let mut lines = Vec::new();
        let read = commands.feed(buffer.get(..count).unwrap_or_default(), |line| {
            lines.push(Line::parse(line, launched)?);
            Ok(())
        });
        for line in lines {
            match line {
                Line::Revoke(port) => match self.tenants.iter_mut().find(|t| t.port == port) {
                    Some(tenant) => revoke(tenant, now)?,
                    // A launcher's export may be gone by now.
                    None if launched => say(format_args!("REVOKE_FAILED {port}"))?,
                    None => return Err(server::usage()),
                },
                Line::Stop(name) => self.stop(name, now)?,
            }
        }
        read
    }

    /// `STOP`: the export alone drains and is reported by [`Self::retire`].
    /// For one already gone the answer it had is repeated.
    fn stop(&mut self, name: launcher::Name, now: u64) -> io::Result<()> {
        if let Some(tenant) = self.tenants.iter_mut().find(|t| t.name == name) {
            return tenant.handle(Event::Stop, now);
        }
        match &self.launcher {
            Some(launcher) => launcher.again(name),
            None => Ok(()),
        }
    }

    /// Under a launcher, forget every export that has stopped, then say so.
    /// The server's own shutdown goes on whether or not anybody hears it.
    fn retire(&mut self, stopping: bool) -> io::Result<()> {
        let Some(launcher) = &mut self.launcher else {
            return Ok(());
        };
        let mut heard = Ok(());
        while let Some((index, end)) = self
            .tenants
            .iter()
            .enumerate()
            .find_map(|(index, t)| Some((index, t.ended()?)))
        {
            let tenant = self.tenants.remove(index);
            self.failed |= stopping && (tenant.failed || tenant.state.phase == Phase::GaveUp);
            let name = tenant.name;
            // Released first: the launcher may unmount as soon as it reads.
            tenant.release();
            if let Err(e) = launcher.stopped(name, end) {
                report(format_args!("export {}: saying it stopped: {e}", name.1));
                if !stopping {
                    heard = Err(e);
                }
            }
        }
        heard
    }

    /// Say `READY` once every export is serving or given up, and name the
    /// processes that are slow to get there.
    fn announce(&mut self) -> io::Result<()> {
        if self.slow_reported.elapsed() >= SLOW_START {
            self.slow_reported = Instant::now();
            for t in &self.tenants {
                if t.state.phase == Phase::Starting {
                    report(format_args!("export {}: still starting", t.port));
                }
            }
        }
        let settled = |t: &Tenant| t.state.served || t.state.phase == Phase::GaveUp;
        if self.ready
            || !self.tenants.iter().all(settled)
            || (self.launcher.is_none() && !self.tenants.iter().any(|t| t.state.served))
        {
            return Ok(());
        }
        self.ready = true;
        say(format_args!("READY"))
    }
}

/// A live process cuts admission off, drains and answers. Without one, the
/// kernel has the supervisor write the marker.
fn revoke(tenant: &mut Tenant, now: u64) -> io::Result<()> {
    if tenant.process.is_none() && tenant.revoked() {
        return tenant.answer(true);
    }
    tenant.asked = true;
    tenant.handle(Event::Revoke, now)?;
    let port = tenant.port;
    if let Some(process) = &mut tenant.process
        && let Err(e) = process.tell(&format!("REVOKE {port}\n"))
    {
        // It is exiting: the marker is written when it has.
        report(format_args!("export {port}: passing on a revocation: {e}"));
    }
    Ok(())
}
