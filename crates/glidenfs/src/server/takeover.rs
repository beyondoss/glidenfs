//! Handing everything to a successor process, and taking it: the new binary
//! connects, the old one stops at record boundaries, sends what it holds (the
//! descriptors, and its State in a memfd) and, once the successor says it is
//! ready, commits and exits. Who serves at each step, and after a crash of
//! either, is [`glidenfs_kernels::handover`].
use super::{Serving, control::CarriedControl, control::Control, volumes::CarriedVolumes};
use crate::{handover, report::report};
use glidenfs_kernels::handover::{
    New, NewDoes, NewEvent, Old, OldDoes, OldEvent, new_step, old_step,
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{MemfdFlags, Mode, memfd_create},
    net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType,
        sockopt::{self, Timeout},
    },
    process::{PidfdFlags, getpid, pidfd_open},
};
use std::{
    ffi::OsString,
    fs::File,
    io,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::{ffi::OsStringExt, fs::FileExt},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// The layout of what is carried and of the messages. A successor of another
/// is refused, and the old server goes on. Raised with every change to what a
/// `Carried*` type holds.
const VERSION: u32 = 2;
/// How long what runs has to end before the handover is given up.
const DRAIN: Duration = Duration::from_secs(5);
/// How long the old server waits for a word of its successor.
const ANSWER: Duration = Duration::from_secs(30);
/// How long a successor whose predecessor hung up looks for its death.
const DEATH: Duration = Duration::from_secs(5);
/// The longest message: a refusal's words, or the command line.
const MESSAGE: usize = 1 << 16;

#[derive(serde::Serialize, serde::Deserialize)]
enum Message {
    /// A successor, and the command line it was started with.
    Hello {
        version: u32,
        args: Vec<Vec<u8>>,
    },
    /// What follows: `descriptors` in batches, after the memfd and the old
    /// server's pidfd that come with this one.
    State {
        length: u64,
        descriptors: u32,
    },
    Descriptors,
    Ready,
    Commit,
    Abort(String),
}

/// Everything but the descriptors themselves.
#[derive(serde::Serialize, serde::Deserialize)]
struct Image {
    volumes: CarriedVolumes,
    control: CarriedControl,
    /// This socket's listener, for the handover after this one.
    listener: u32,
    /// When the loop stopped, on the clock both processes read.
    stopped_ms: u64,
}

fn monotonic_ms() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let seconds = u64::try_from(now.tv_sec).unwrap_or_default();
    let nanos = u64::try_from(now.tv_nsec).unwrap_or_default();
    seconds
        .saturating_mul(1000)
        .saturating_add(nanos / 1_000_000)
}

/// A fixture's server is killed where `GLIDENFS_HANDOVER_KILL` says, to show
/// what each side does when the other dies there.
fn step(_name: &str) {
    #[cfg(feature = "fixture")]
    if std::env::var("GLIDENFS_HANDOVER_KILL").is_ok_and(|at| at == _name) {
        rustix::process::kill_process(getpid(), rustix::process::Signal::KILL).ok();
    }
}

/// The descriptors to send, each named by its place.
#[derive(Default)]
pub(super) struct Fds<'a>(Vec<BorrowedFd<'a>>);

impl<'a> Fds<'a> {
    pub(super) fn add(&mut self, fd: BorrowedFd<'a>) -> u32 {
        self.0.push(fd);
        u32::try_from(self.0.len().saturating_sub(1)).unwrap_or(u32::MAX)
    }
}

/// The descriptors that came, each taken once.
pub(super) struct Received(Vec<Option<OwnedFd>>);

impl Received {
    pub(super) fn take(&mut self, at: u32) -> io::Result<OwnedFd> {
        usize::try_from(at)
            .ok()
            .and_then(|at| self.0.get_mut(at)?.take())
            .ok_or_else(|| wrong("a descriptor is missing"))
    }
}

fn wrong(what: &str) -> io::Error {
    io::Error::other(format!("handover: {what}"))
}

fn encode<T: serde::Serialize>(value: &T) -> io::Result<Vec<u8>> {
    postcard::to_stdvec(value).map_err(io::Error::other)
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    postcard::from_bytes(bytes).map_err(io::Error::other)
}

fn send(socket: &OwnedFd, message: &Message, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    handover::send(socket, &encode(message)?, fds)
}

/// `None`: the other side hung up.
fn receive(socket: &OwnedFd) -> io::Result<Option<(Message, Vec<OwnedFd>)>> {
    let mut bytes = vec![0; MESSAGE];
    let read = loop {
        match handover::message(socket, &mut bytes) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return Ok(None),
            read => break read?,
        }
    };
    if read.cut.is_some() {
        return Err(wrong("a message was cut short"));
    }
    if read.len == 0 {
        return Ok(None);
    }
    let bytes = bytes.get(..read.len).unwrap_or_default();
    Ok(Some((decode(bytes)?, read.fds)))
}

fn socket() -> io::Result<OwnedFd> {
    Ok(rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// Where the server that serves `control` waits for its successor.
pub(super) fn beside(control: &Path) -> PathBuf {
    let mut path = control.as_os_str().to_owned();
    path.push(".handoff");
    path.into()
}

/// The listener a successor connects to, mode 0600. Bound at a start, and
/// handed on with everything else.
pub(super) struct Door {
    listener: OwnedFd,
    /// The command line a successor must have been started with.
    args: Vec<Vec<u8>>,
}

fn words(args: &[OsString]) -> Vec<Vec<u8>> {
    args.iter().map(|a| a.clone().into_vec()).collect()
}

/// Bind beside `control`, whose own bind has shown that no server answers.
pub(super) fn door(control: &Path, args: &[OsString]) -> io::Result<Door> {
    let path = beside(control);
    #[allow(clippy::disallowed_methods, reason = "a socket, not a volume")]
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = socket()?;
    let before = rustix::process::umask(Mode::RWXG | Mode::RWXO | Mode::XUSR);
    let bound = rustix::net::bind(&listener, &SocketAddrUnix::new(&path)?);
    rustix::process::umask(before);
    bound?;
    rustix::net::listen(&listener, 1)?;
    Ok(Door {
        listener,
        args: words(args),
    })
}

impl Door {
    pub(super) fn descriptor(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

/// Serve a successor that has connected to the door. Returns if this server
/// goes on; a committed handover ends the process here.
pub(super) fn give(serving: &mut Serving, control: &Control) {
    let Some(door) = serving.door.as_ref() else {
        return;
    };
    let peer = match rustix::net::accept_with(&door.listener, SocketFlags::CLOEXEC) {
        Ok(peer) => peer,
        Err(e) => return report(format_args!("handover: accept: {e}")),
    };
    let began = Instant::now();
    if let Err(e) = offer(serving, control, &peer) {
        report(format_args!(
            "handover ABORTED after {} ms, this server goes on: {e}",
            began.elapsed().as_millis()
        ));
        // It may be gone; if not, it must not wait for a commit.
        send(&peer, &Message::Abort(e.to_string()), &[]).ok();
    }
}

fn offer(serving: &mut Serving, control: &Control, peer: &OwnedFd) -> io::Result<()> {
    let asked = sockopt::socket_peercred(peer)?;
    if asked.uid.as_raw() != 0 && asked.uid != rustix::process::geteuid() {
        return Err(wrong("asked by another user"));
    }
    sockopt::set_socket_timeout(peer, Timeout::Recv, Some(ANSWER))?;
    sockopt::set_socket_timeout(peer, Timeout::Send, Some(ANSWER))?;
    let Some((Message::Hello { version, args }, _)) = receive(peer)? else {
        return Err(wrong("no greeting"));
    };
    if version != VERSION {
        return Err(wrong(&format!(
            "the successor carries layout {version}, this server {VERSION}"
        )));
    }
    if serving.door.as_ref().is_none_or(|door| door.args != args) {
        return Err(wrong("the successor was started with another command line"));
    }
    serving.volumes.at_rest()?;
    let (mut old, does) = old_step(Old::Serving, OldEvent::Asked);
    if does != OldDoes::Stop {
        return Err(wrong("not serving"));
    }
    let event_loop = serving.event_loop.clone();
    event_loop.pause();
    step("old-stopped");
    let sent = stopped(serving, control, peer);
    let event = match &sent {
        Ok(()) => OldEvent::Ready,
        Err(_) => OldEvent::Failed,
    };
    let (next, does) = old_step(old, event);
    old = next;
    let failed = match does {
        OldDoes::SendCommit => {
            step("old-ready");
            let committed = send(peer, &Message::Commit, &[]);
            step("old-committed");
            let sent = committed.is_ok();
            if sent {
                let successor = asked.pid.as_raw_nonzero().get();
                serving.manager.moved_to(successor);
            }
            if old_step(old, OldEvent::Committed { sent }).1 == OldDoes::Exit {
                // At once, running no destructor: the successor holds the
                // tree locks and every socket now.
                std::process::exit(0);
            }
            committed.err()
        }
        _ => sent.err(),
    };
    event_loop.resume();
    Err(failed.unwrap_or_else(|| wrong("not committed")))
}

/// With the loop paused: wait for what runs, send everything, and wait to
/// hear that the successor is ready.
fn stopped(serving: &mut Serving, control: &Control, peer: &OwnedFd) -> io::Result<()> {
    let stopped_ms = monotonic_ms();
    if !serving.event_loop.still_within(DRAIN) {
        return Err(wrong("what runs did not end in 5 s"));
    }
    // A volume may have changed while the last requests ran.
    serving.volumes.at_rest()?;
    let mut held = serving.volumes.hold()?;
    let mut fds = Fds::default();
    let volumes = serving.volumes.carry(&mut held, &mut fds)?;
    let control = control.carry(&mut fds);
    let door = serving.door.as_ref().ok_or_else(|| wrong("no door"))?;
    let listener = fds.add(door.descriptor());
    let image = encode(&Image {
        volumes,
        control,
        listener,
        stopped_ms,
    })?;
    let memory = File::from(memfd_create("glidenfs-handover", MemfdFlags::CLOEXEC)?);
    memory.write_all_at(&image, 0)?;
    let this = pidfd_open(getpid(), PidfdFlags::empty())?;
    let state = Message::State {
        length: u64::try_from(image.len()).map_err(io::Error::other)?,
        descriptors: u32::try_from(fds.0.len()).map_err(io::Error::other)?,
    };
    send(peer, &state, &[memory.as_fd(), this.as_fd()])?;
    for batch in fds.0.chunks(handover::MOST) {
        send(peer, &Message::Descriptors, batch)?;
    }
    step("old-sent");
    match receive(peer)? {
        Some((Message::Ready, _)) => Ok(()),
        Some((Message::Abort(why), _)) => Err(wrong(&why)),
        _ => Err(wrong("the successor hung up before it was ready")),
    }
}

/// A successor's side of the connection.
pub(super) struct Successor {
    socket: OwnedFd,
    args: Vec<Vec<u8>>,
}

/// What a successor was sent.
pub(super) struct Offered {
    socket: OwnedFd,
    /// The old server, to tell its death from a hung up socket.
    old: OwnedFd,
    image: Image,
    fds: Received,
}

/// Connect to the server that serves at `path`, before this process gives up
/// the host's files.
pub(super) fn connect(path: &Path, args: &[OsString]) -> io::Result<Successor> {
    let socket = socket()?;
    rustix::net::connect(&socket, &SocketAddrUnix::new(path)?)?;
    Ok(Successor {
        socket,
        args: words(args),
    })
}

impl Successor {
    /// Ask for everything. Confined already, as at any start.
    pub(super) fn ask(self) -> io::Result<Offered> {
        let Self { socket, args } = self;
        let hello = Message::Hello {
            version: VERSION,
            args,
        };
        send(&socket, &hello, &[])?;
        let (length, count, first) = match receive(&socket)? {
            Some((
                Message::State {
                    length,
                    descriptors,
                },
                fds,
            )) => (length, descriptors, fds),
            Some((Message::Abort(why), _)) => return Err(wrong(&why)),
            _ => return Err(wrong("the server sent no state")),
        };
        let [memory, old]: [OwnedFd; 2] = first
            .try_into()
            .map_err(|_: Vec<OwnedFd>| wrong("no memfd and pidfd"))?;
        let mut image = vec![0; usize::try_from(length).map_err(io::Error::other)?];
        File::from(memory).read_exact_at(&mut image, 0)?;
        let mut fds = Vec::new();
        while fds.len() < usize::try_from(count).map_err(io::Error::other)? {
            let Some((Message::Descriptors, batch)) = receive(&socket)? else {
                return Err(wrong("the descriptors stopped short"));
            };
            if batch.is_empty() {
                return Err(wrong("an empty batch of descriptors"));
            }
            fds.extend(batch.into_iter().map(Some));
        }
        Ok(Offered {
            socket,
            old,
            image: decode(&image)?,
            fds: Received(fds),
        })
    }
}

/// Take everything into `serving`, whose loop is paused, and return once this
/// process is the server, with the control socket. Ends the process if it is
/// not: without running a destructor, which would let go of a lock or shut a
/// connection the old server still serves.
pub(super) fn take(serving: &mut Serving, offered: Offered, args: &[OsString]) -> Control {
    let Offered {
        socket,
        old,
        image,
        mut fds,
    } = offered;
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|info| {
        report(format_args!("handover: taking up: {info}"));
        std::process::abort();
    }));
    let Image {
        volumes,
        control,
        listener,
        stopped_ms,
    } = image;
    step("new-asked");
    let taken = (|| -> io::Result<Control> {
        // On a thread of its own: a volume that recovers reads its files as
        // their owner, which the main thread must never do.
        let taking = &mut serving.volumes;
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("glidenfs-take".into())
                .spawn_scoped(scope, || taking.take_up(volumes, &mut fds))?
                .join()
                .map_err(|_| wrong("taking up the volumes panicked"))?
        })?;
        serving.door = Some(Door {
            listener: fds.take(listener)?,
            args: words(args),
        });
        Control::adopted(control, &mut fds)
    })();
    let control = match taken {
        Ok(control) => control,
        Err(e) => leave(&socket, &e.to_string()),
    };
    std::panic::set_hook(hook);
    let (state, does) = new_step(New::Loading, NewEvent::Loaded);
    if does != NewDoes::SayReady {
        leave(&socket, "not loading");
    }
    step("new-loaded");
    // A send that fails is read below as the old server gone or hung up.
    send(&socket, &Message::Ready, &[]).ok();
    let event = match receive(&socket) {
        Ok(Some((Message::Commit, _))) => NewEvent::Commit,
        Ok(Some((Message::Abort(_), _))) => NewEvent::Abort,
        // A broken socket says no more than one hung up.
        Ok(None) | Err(_) => NewEvent::Lost { dead: dead(&old) },
        Ok(Some(_)) => NewEvent::Failed,
    };
    if new_step(state, event).1 != NewDoes::Serve {
        leave(&socket, "the old server did not commit");
    }
    report(format_args!(
        "handover: taken over, {} ms after the old server stopped",
        monotonic_ms().saturating_sub(stopped_ms)
    ));
    control
}

fn leave(socket: &OwnedFd, why: &str) -> ! {
    report(format_args!("handover: not taken up: {why}"));
    send(socket, &Message::Abort(why.to_owned()), &[]).ok();
    std::process::exit(1);
}

/// Whether the process `old` names has ended: it will never write again.
fn dead(old: &OwnedFd) -> bool {
    let Ok(limit) = Timespec::try_from(DEATH) else {
        return false;
    };
    let mut fds = [PollFd::new(old, PollFlags::IN)];
    matches!(poll(&mut fds, Some(&limit)), Ok(1..))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A successor decodes what its predecessor encoded by place, not by
    /// name: a carried type that changed without [`VERSION`] would be read as
    /// something else. Change one, raise the version and pin its text here.
    #[test]
    fn a_change_to_a_carried_type_raises_the_version() -> io::Result<()> {
        const PINNED: (u32, &str) = (
            2,
            "1ae5f321631aeb673750c297c7cbcfd06f2790208834fd6100794f5d5e46b33f",
        );
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        let mut folders = vec![crates.join("state/src"), crates.join("glidenfs/src")];
        while let Some(folder) = folders.pop() {
            #[allow(clippy::disallowed_methods, reason = "a test reads the sources")]
            for entry in std::fs::read_dir(folder)? {
                let path = entry?.path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        files.sort();
        let mut hash = blake3::Hasher::new();
        for file in files {
            #[allow(clippy::disallowed_methods, reason = "a test reads the sources")]
            let text = std::fs::read_to_string(file)?;
            let mut lines = text.lines();
            while let Some(line) = lines.next() {
                if !(line.contains("derive") && line.contains("Serialize")) {
                    continue;
                }
                // The item: to the line that closes it at this indent.
                let indent = line.len().saturating_sub(line.trim_start().len());
                for line in lines.by_ref() {
                    hash.update(line.trim().as_bytes());
                    let closes = line.trim_start().starts_with('}')
                        && line.len().saturating_sub(line.trim_start().len()) == indent;
                    if closes || (line.ends_with(';') && !line.contains('{')) {
                        break;
                    }
                }
            }
        }
        let found = hash.finalize().to_hex();
        assert_eq!((VERSION, found.as_str()), PINNED);
        Ok(())
    }
}
