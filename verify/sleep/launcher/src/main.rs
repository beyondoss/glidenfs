//! A launcher of sleeping volumes, written to be read: it keeps each volume's
//! listening socket, one glidenfs server, the disks and the clock, and
//! does only what [`sleep::step`] returns. The decisions are the core's; a rule
//! that is missing belongs in `kernels::sleep`, not here.
//!
//! What it owes the core (ARCHITECTURE.md, "Sleeping volumes"):
//! * [`sleep::kept`] is stored durably before the action it belongs to;
//! * the socket is only watched, never accepted or read;
//! * an `ADD` waits until the server reads, and a `STOPPED` nobody asked for
//!   says that server is ending;
//! * one `STOP` of an export is outstanding at a time;
//! * no `DOWN` is said for a server that ended with an `ADD` held back.
//!
//! It runs as root: it mounts, starts the server and runs `glidenfs add`. Test
//! hooks are files only, see [`gate`].

mod config;
mod disk;
mod gate;
mod server;
mod store;

use config::{Args, Volumes};
use disk::Disks;
use gate::Gates;
use glidenfs_kernels::sleep::{self, Action, End, Event, Phase};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    process::{Resource, getrlimit, setrlimit},
};
use server::Server;
use std::{
    io::{self, Read, Write},
    net::TcpListener,
    os::{fd::AsFd, unix::net::UnixStream},
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

/// How often the clock is read and the sockets are looked at again.
const TICK: Duration = Duration::from_millis(20);

/// `glidenfs add`s at once: the server takes 64 clients and drops the rest.
const ADDS: usize = 32;

/// The state token of a clean stop.
pub(crate) type Token = blake3::Hash;

/// One volume: the core's value and what doing its actions needs.
pub(crate) struct Volume {
    pub(crate) name: String,
    core: sleep::Volume<Token>,
    listener: TcpListener,
    /// What is on disk of [`sleep::kept`].
    stored: Option<Token>,
    /// A `STOP` or an `ADD` the server has not been sent: it goes once the
    /// server reads.
    stop_to_send: bool,
    add_to_send: Option<Option<Token>>,
    /// A `STOP` was sent and no `STOPPED` has answered it.
    stop_sent: bool,
    /// The server generation the export was added to; 0 is none.
    added_to: u64,
}

/// What a disk thread or an `ADD` thread ended with.
pub(crate) struct Done {
    pub(crate) volume: usize,
    pub(crate) event: Event<Token>,
}

pub(crate) struct Launcher {
    args: Args,
    gates: Gates,
    disks: Disks,
    server: Server,
    /// `glidenfs add`s running.
    adding: Arc<AtomicUsize>,
    volumes: Vec<Volume>,
    done: mpsc::Receiver<Done>,
    tell: mpsc::Sender<Done>,
    /// A byte here says that `done` holds something.
    woken: UnixStream,
    wake: UnixStream,
}

/// Microseconds of the monotonic clock, which the exam reads too.
pub(crate) fn micros() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(t.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(t.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1_000_000).saturating_add(nanos / 1000)
}

fn millis() -> u64 {
    micros() / 1000
}

/// One line for the exam. A reader that is gone ends nothing.
pub(crate) fn say(volume: &str, what: std::fmt::Arguments<'_>) {
    let mut out = io::stdout().lock();
    let _gone = writeln!(out, "{} {volume} {what}", micros());
    let _gone = out.flush();
}

impl Launcher {
    fn start(args: Args) -> io::Result<Self> {
        let volumes = Volumes::read(&args.state)?;
        let disks = Disks::new(args.api.clone());
        let gates = Gates::new(args.state.join("gates"));
        let server = Server::start(&args, 1)?;
        let (tell, done) = mpsc::channel();
        let (woken, wake) = UnixStream::pair()?;
        woken.set_nonblocking(true)?;
        let mut recovered = Vec::new();
        for spec in volumes.0 {
            let listener = server::listen(&args.address, spec.port)?;
            let stored = store::read(&args.state, &spec.name)?;
            // A disk that is attached and not mounted is mounted first.
            let attached = disks.attached(&spec.name)?.is_some();
            if attached {
                disks.mount(&spec.name, &spec.root)?;
            }
            let core = sleep::recover(stored, attached, args.hold_ms);
            say(
                &spec.name,
                format_args!(
                    "recover attached={attached} token={} {:?}",
                    stored.is_some(),
                    core.phase
                ),
            );
            recovered.push(Volume {
                name: spec.name,
                core,
                listener,
                stored,
                stop_to_send: false,
                add_to_send: None,
                stop_sent: false,
                added_to: 0,
            });
        }
        Ok(Self {
            args,
            gates,
            disks,
            server,
            adding: Arc::default(),
            volumes: recovered,
            done,
            tell,
            woken,
            wake,
        })
    }

    /// Give the core one event and do what it says.
    fn feed(&mut self, at: usize, event: Event<Token>) -> io::Result<()> {
        let Some(volume) = self.volumes.get_mut(at) else {
            return Ok(());
        };
        let (core, action) = sleep::step(volume.core, event, millis());
        if core.phase != volume.core.phase || !matches!(action, Action::Nothing) {
            say(
                &volume.name,
                format_args!("{event:?} -> {:?} {action:?}", core.phase),
            );
        }
        volume.core = core;
        // Stored before the action: a launcher that dies in between recovers
        // from what the action may have done.
        let keep = sleep::kept(core);
        if keep != volume.stored {
            store::write(&self.args.state, &volume.name, keep)?;
            volume.stored = keep;
        }
        self.act(at, action)
    }

    fn act(&mut self, at: usize, action: Action<Token>) -> io::Result<()> {
        let Some(volume) = self.volumes.get_mut(at) else {
            return Ok(());
        };
        match action {
            Action::Nothing => {}
            Action::Stop => volume.stop_to_send = !volume.stop_sent,
            Action::Start { token } => volume.add_to_send = Some(token),
            Action::Release => self.disk(at, false)?,
            Action::Attach => self.disk(at, true)?,
            Action::Alert => say(&volume.name, format_args!("ALERT")),
        }
        Ok(())
    }

    /// Attach or release on a thread of its own, which ends in an event.
    fn disk(&self, at: usize, attach: bool) -> io::Result<()> {
        let Some(volume) = self.volumes.get(at) else {
            return Ok(());
        };
        let spec = Volumes::read(&self.args.state)?.get(&volume.name)?;
        let (disks, gates) = (self.disks.clone(), self.gates.clone());
        let (tell, mut wake) = (self.tell.clone(), self.wake.try_clone()?);
        std::thread::spawn(move || {
            let ended = if attach {
                disks.attach(&spec, &gates)
            } else {
                disks.release(&spec, &gates)
            };
            if let Err(e) = &ended {
                say(&spec.name, format_args!("disk attach={attach} failed: {e}"));
            }
            let ok = ended.is_ok();
            let event = if attach {
                Event::Attached { ok }
            } else {
                Event::Released { ok }
            };
            // The receiver lives as long as the launcher.
            let _gone = tell.send(Done { volume: at, event });
            let _gone = wake.write_all(&[0]);
        });
        Ok(())
    }

    /// Send what waits for a server that reads.
    fn send(&mut self) -> io::Result<()> {
        if !self.server.reading() {
            return Ok(());
        }
        let generation = self.server.generation;
        for at in 0..self.volumes.len() {
            let Some(volume) = self.volumes.get_mut(at) else {
                continue;
            };
            if volume.stop_to_send && !self.gates.held("stop", &volume.name) {
                let port = volume.listener.local_addr()?.port();
                self.server
                    .tell(&format!("STOP {} {port}", self.args.address))?;
                volume.stop_to_send = false;
                volume.stop_sent = true;
            }
            if let Some(token) = volume.add_to_send
                && self.adding.load(Ordering::Relaxed) < ADDS
                && !self.gates.held("start", &volume.name)
            {
                volume.add_to_send = None;
                volume.added_to = generation;
                let spec = Volumes::read(&self.args.state)?.get(&volume.name)?;
                let listener = volume.listener.try_clone()?;
                let adder = self.server.adder(&self.args)?;
                let (tell, mut wake) = (self.tell.clone(), self.wake.try_clone()?);
                let gates = self.gates.clone();
                let adding = Arc::clone(&self.adding);
                adding.fetch_add(1, Ordering::Relaxed);
                std::thread::spawn(move || {
                    match adder.add(&spec, &listener, token) {
                        Ok(()) => say(&spec.name, format_args!("added")),
                        Err(e) => {
                            // Nothing was taken up.
                            say(&spec.name, format_args!("add failed: {e}"));
                            let _gone = tell.send(Done {
                                volume: at,
                                event: Event::Refused,
                            });
                            let _gone = wake.write_all(&[0]);
                        }
                    }
                    adding.fetch_sub(1, Ordering::Relaxed);
                    gates.pass("added", &spec.name);
                });
            }
        }
        Ok(())
    }

    /// One line of the server.
    fn hear(&mut self, line: &str) -> io::Result<()> {
        let words: Vec<&str> = line.split(' ').collect();
        let (word, port, rest) = match words.as_slice() {
            ["REFUSED", "ADD", _, port, rest @ ..] => ("REFUSED", *port, rest),
            [word, _, port, rest @ ..] => (*word, *port, rest),
            _ => return Ok(()),
        };
        let Some(at) = self.volumes.iter().position(|v| {
            v.listener
                .local_addr()
                .is_ok_and(|a| a.port().to_string() == port)
        }) else {
            return Ok(());
        };
        let event = match (word, rest) {
            ("IDLE", _) => Event::Idle,
            ("BUSY", _) => Event::Busy,
            ("READY", _) => Event::Ready,
            ("DOWN", _) => Event::Down,
            ("REFUSED", _) => Event::Refused,
            ("STOPPED", ["clean", token @ ..]) => Event::Stopped {
                end: End::Clean,
                token: match token {
                    [hex] => Some(Token::from_hex(hex).map_err(io::Error::other)?),
                    _ => None,
                },
            },
            ("STOPPED", ["unclean", reason]) => Event::Stopped {
                end: match *reason {
                    "killed" => End::Killed,
                    "failed" => End::Failed,
                    "crashed" => End::Crashed,
                    _ => End::Down,
                },
                token: None,
            },
            _ => return Ok(()),
        };
        if matches!(event, Event::Stopped { .. })
            && let Some(volume) = self.volumes.get_mut(at)
        {
            // Unasked: the server is ending, so nothing more is sent to it.
            if !volume.stop_sent {
                self.server.ending = true;
            }
            volume.stop_sent = false;
            volume.stop_to_send = false;
            volume.added_to = 0;
        }
        self.feed(at, event)
    }

    /// The server is gone: start the next one and say which exports went with
    /// it.
    fn replace(&mut self) -> io::Result<()> {
        let gone = self.server.generation;
        say("-", format_args!("server {gone} ended"));
        if !self.server.served() {
            return Err(io::Error::other(format!(
                "server {gone} ended before READY: see {}",
                self.args.state.join("glidenfs.log").display(),
            )));
        }
        self.server = Server::start(&self.args, gone.saturating_add(1))?;
        for at in 0..self.volumes.len() {
            let Some(volume) = self.volumes.get_mut(at) else {
                continue;
            };
            let served = volume.added_to == gone;
            // A STOP it never answered is asked of the next one.
            if volume.stop_sent && !served {
                volume.stop_to_send = true;
            }
            volume.stop_sent = false;
            if served {
                volume.added_to = 0;
                self.feed(at, Event::Down)?;
            }
        }
        Ok(())
    }

    /// Say `Called` for every socket of `which` with a connection waiting.
    fn calls(&mut self, which: &[usize]) -> io::Result<()> {
        for &at in which {
            let Some(volume) = self.volumes.get(at) else {
                continue;
            };
            if waiting(&volume.listener)? {
                self.feed(at, Event::Called)?;
            }
        }
        Ok(())
    }

    /// Sleep until the server, a thread or a caller has something, or the tick.
    /// Only sockets whose phase acts on a call are waited on: a connection
    /// that another phase leaves in the backlog would end every wait at once.
    fn wait(&self) -> io::Result<()> {
        let mut fds: Vec<_> = std::iter::once(self.woken.as_fd())
            .chain(self.server.descriptors())
            .map(|fd| PollFd::from_borrowed_fd(fd, PollFlags::IN))
            .collect();
        for volume in &self.volumes {
            if matches!(
                volume.core.phase,
                Phase::Resting { .. } | Phase::Asleep { .. }
            ) {
                fds.push(PollFd::from_borrowed_fd(
                    volume.listener.as_fd(),
                    PollFlags::IN,
                ));
            }
        }
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: TICK.subsec_nanos().into(),
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn run(mut self) -> io::Result<()> {
        let mut ticked = 0;
        let all: Vec<usize> = (0..self.volumes.len()).collect();
        loop {
            self.wait()?;
            let mut byte = [0; 64];
            while matches!(self.woken.read(&mut byte), Ok(n) if n > 0) {}
            while let Ok(done) = self.done.try_recv() {
                self.feed(done.volume, done.event)?;
            }
            let (lines, ended) = self.server.lines()?;
            for line in lines {
                self.hear(&line)?;
            }
            if ended {
                self.replace()?;
            }
            let asleep: Vec<usize> = all
                .iter()
                .copied()
                .filter(|&at| {
                    self.volumes.get(at).is_some_and(|v| {
                        matches!(v.core.phase, Phase::Resting { .. } | Phase::Asleep { .. })
                    })
                })
                .collect();
            self.calls(&asleep)?;
            if millis().saturating_sub(ticked) >= u64::try_from(TICK.as_millis()).unwrap_or(1) {
                ticked = millis();
                // Level triggered: every phase hears of a waiting caller.
                self.calls(&all)?;
                for &at in &all {
                    let rests = self.volumes.get(at).is_some_and(|v| {
                        matches!(v.core.phase, Phase::Resting { .. })
                            && self.gates.held("rest", &v.name)
                    });
                    if !rests {
                        self.feed(at, Event::Tick)?;
                    }
                }
                if self.gates.asked_to_update() {
                    say(
                        "-",
                        format_args!("update: ending server {}", self.server.generation),
                    );
                    self.server.end()?;
                }
            }
            self.send()?;
        }
    }
}

/// Whether a connection waits, without taking it.
fn waiting(listener: &TcpListener) -> io::Result<bool> {
    let mut fds = [PollFd::from_borrowed_fd(listener.as_fd(), PollFlags::IN)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    match poll(&mut fds, Some(&now)) {
        Ok(_) => Ok(fds.iter().any(|f| f.revents().contains(PollFlags::IN))),
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// A volume holds a socket here and, while its disk is changed, a thread's
/// pipes: many at once pass the usual limit of 1024.
fn all_the_descriptors() -> io::Result<()> {
    let mut limit = getrlimit(Resource::Nofile);
    limit.current = limit.maximum;
    Ok(setrlimit(Resource::Nofile, limit)?)
}

fn main() -> ExitCode {
    match all_the_descriptors()
        .and_then(|()| Args::parse(std::env::args_os().skip(1)))
        .and_then(Launcher::start)
        .and_then(Launcher::run)
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            say("-", format_args!("launcher failed: {e}"));
            ExitCode::FAILURE
        }
    }
}
