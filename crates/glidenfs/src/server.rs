//! The server: one process for every volume. One thread, this one, takes the
//! control socket's commands and the word of every volume's threads and hands
//! both to [`volumes::Volumes`]; connections and requests run on the event
//! loop ([`rpc::Loop`]).
mod access;
mod confine;
mod control;
#[cfg(feature = "fixture")]
mod fault;
mod gate;
mod instance;
pub(crate) mod owned;
pub(crate) mod protocol;
mod service;
mod setup;
mod takeover;
mod upgrade;
mod volumes;

use crate::rpc;
pub(crate) use access::MOST_PEERS;
use glidenfs_kernels::{descriptors::Plan, identity::Window};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::OFlags,
};
use setup::Flags;
use std::{
    ffi::OsString,
    io::{self, PipeReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::fd::{AsFd, OwnedFd},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};
pub(crate) use upgrade::upgrade;
use volumes::{Done, Mail, Volumes, Watched};

/// How long a stop may take to finish the requests it holds and write what is
/// owed, before it is answered unclean. Under systemd's 90 s.
const DRAIN_DEADLINE: Duration = Duration::from_secs(60);

fn drain_deadline() -> Duration {
    // A wire test waits seconds, not a minute.
    #[cfg(feature = "fixture")]
    if let Some(ms) = std::env::var("GLIDENFS_DRAIN_MS")
        .ok()
        .and_then(|ms| ms.parse().ok())
    {
        return Duration::from_millis(ms);
    }
    DRAIN_DEADLINE
}
/// How often each volume is asked whether clients hold it.
const BEAT_EVERY: Duration = Duration::from_millis(500);
/// How long the control thread sleeps with nothing to wake it: a signal wakes
/// it, this is only the fixture's stop flag.
const TURN: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 100_000_000,
};

/// The command line or a control command does not match the grammar.
pub(crate) fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected --control SOCKET --ids BASE[:COUNT] [--memory MIB] [--recovery] --attested [--owners], or a control command",
    )
}

/// The share of the machine's memory the volumes' protocol state may take
/// when `--memory` names none; their buffers may take half as much again.
const MEMORY_SHARE: usize = 4;

fn memory_pool() -> usize {
    let info = rustix::system::sysinfo();
    let bytes = u64::from(info.mem_unit).saturating_mul(info.totalram);
    usize::try_from(bytes).unwrap_or(usize::MAX) / MEMORY_SHARE
}

/// `MIB` of `--memory`.
fn mebibytes(word: &OsString) -> io::Result<usize> {
    word.to_str()
        .and_then(|w| w.parse::<usize>().ok())
        .and_then(|mib| mib.checked_mul(1 << 20))
        .ok_or_else(usage)
}

/// One line to whoever started this process, in one write.
pub(crate) fn say(line: std::fmt::Arguments<'_>) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stdout.flush()
}

/// Once a second, drop expired leases: the loop does so for what it serves,
/// and tests for what they drive by hand.
#[cfg(test)]
pub(crate) fn expire_leases(export: Option<&crate::export::Export>) {
    if let Some(export) = export {
        export.core.tick_if_due();
        export.volume.sweep_opened(&export.core);
        if let Some(owners) = &export.owners {
            owners.tick(export);
        }
    }
}

/// The control socket's command line.
struct Options<'a> {
    /// The server to take over from.
    from: Option<&'a OsString>,
    /// What follows `--handoff-from`, which a successor and a door compare.
    args: &'a [OsString],
    socket: &'a OsString,
    window: Option<Window>,
    memory: usize,
    flags: Flags,
}

impl<'a> Options<'a> {
    fn parse(args: &'a [OsString]) -> io::Result<Self> {
        // `--handoff-from SOCKET`: take over from the server that serves there.
        let (from, args) = match args {
            [flag, socket, rest @ ..] if flag == "--handoff-from" => (Some(socket), rest),
            _ => (None, args),
        };
        let [control, socket, rest @ ..] = args else {
            return Err(usage());
        };
        if control != "--control" {
            return Err(usage());
        }
        let (window, rest) = match rest {
            [ids, window, rest @ ..] if ids == "--ids" => {
                (Some(protocol::window(window).ok_or_else(usage)?), rest)
            }
            // A fixture without `--ids` serves unconfined, by path (`direct`).
            #[cfg(feature = "fixture")]
            _ => (None, rest),
            #[cfg(not(feature = "fixture"))]
            _ => return Err(usage()),
        };
        let (memory, rest) = match rest {
            [flag, mib, rest @ ..] if flag == "--memory" => (Some(mebibytes(mib)?), rest),
            _ => (None, rest),
        };
        let memory = memory.unwrap_or_else(memory_pool);
        let (flags, rest) = Flags::parse(rest)?;
        if !rest.is_empty() {
            return Err(usage());
        }
        Ok(Self {
            from,
            args,
            socket,
            window,
            memory,
            flags,
        })
    }
}

/// Serve what the control socket asks until `stop`, then stop every volume
/// side by side. `args` is `--control SOCKET --ids BASE[:COUNT] [--memory
/// MIB]` and the server's flags. `READY` on stdout says that the socket takes commands.
pub(crate) fn run(args: &[OsString], stop: &AtomicBool) -> io::Result<()> {
    let Options {
        from,
        args,
        socket,
        window,
        memory,
        flags,
    } = Options::parse(args)?;
    // Before any other thread and any arena of theirs: with huge pages on, a
    // volume's scattered records each hold 2 MiB (1,000 idle volumes: 121 MB,
    // without them 20 MB; verify/one/proof.py, c8i.4xlarge).
    rustix::thread::disable_transparent_huge_pages(true)?;
    // In this order: the socket's path and the limit are the host's, the root
    // and the capabilities go, and only then can anyone connect.
    let successor = from
        .map(|from| takeover::connect(Path::new(from), args))
        .transpose()?;
    let bound = match successor {
        Some(_) => None,
        None => {
            let bound = control::bind(Path::new(socket))?;
            Some((bound, takeover::door(Path::new(socket), args)?))
        }
    };
    let manager = service::Manager::connect()?;
    let signalled = termination()?;
    let plan = crate::descriptors::plan()?;
    if let Some(window) = window {
        confine::isolate()?;
        confine::confine(window)?;
    }
    let (control, serving) = match (bound, successor) {
        (Some((bound, door)), _) => {
            let control = bound.listen()?;
            let mut serving = Serving::new(flags, window, &plan, memory)?;
            serving.door = Some(door);
            serving.manager = manager;
            (control, serving)
        }
        (None, Some(successor)) => {
            // Made before the old server is asked: it stops when it is.
            let mut serving = Serving::new(flags, window, &plan, memory)?;
            let offered = successor.ask()?;
            // Nothing is read, accepted or ticked before the commit.
            serving.event_loop.pause();
            let control = takeover::take(&mut serving, offered, args);
            serving.event_loop.resume();
            serving.manager = manager;
            (control, serving)
        }
        (None, None) => return Err(usage()),
    };
    say(format_args!("READY"))?;
    // The manager learns of a successor from its predecessor.
    if from.is_none() {
        serving.manager.ready();
    }
    serving.run(stop, Some(control), Some(signalled))
}

/// Fixture builds only: serve the groups of a command line, `ADDRESS PORT
/// VOLUME_ROOT GRANT` each, unconfined, until `stop`. `READY` is said once all
/// of them serve.
#[cfg(any(test, feature = "fixture"))]
pub fn serve_until(args: &[OsString], stop: &AtomicBool) -> io::Result<()> {
    let (flags, args) = Flags::parse(args)?;
    let groups = setup::groups(&flags, args)?;
    let plan = crate::descriptors::plan()?;
    let mut serving = Serving::new(flags, None, &plan, memory_pool())?;
    for words in groups {
        let line = words
            .iter()
            .map(|w| w.to_str().ok_or_else(usage))
            .collect::<io::Result<Vec<_>>>()?
            .join(" ");
        let line = protocol::Line::parse(format!("ADD {line} direct").as_bytes())?;
        serving.volumes.command(line, Vec::new());
        if let Some(e) = serving.volumes.failed() {
            return Err(e);
        }
    }
    serving.fixture = true;
    serving.run(stop, None, None)
}

/// What the control thread holds.
struct Serving {
    volumes: Volumes,
    done: mpsc::Receiver<Done>,
    woken: PipeReader,
    event_loop: Arc<rpc::Loop>,
    /// Where a successor asks for everything.
    door: Option<takeover::Door>,
    manager: service::Manager,
    /// A fixture's server: it says `READY` when every volume serves, and ends
    /// when one cannot.
    #[cfg(any(test, feature = "fixture"))]
    fixture: bool,
}

impl Serving {
    fn new(flags: Flags, window: Option<Window>, plan: &Plan, memory: usize) -> io::Result<Self> {
        let event_loop = rpc::Loop::new()?;
        let (woken, wake) = io::pipe()?;
        rustix::io::ioctl_fionbio(&woken, true)?;
        let (send, done) = mpsc::channel();
        let mail = Mail::new(send, wake)?;
        let volumes = Volumes::new(
            flags,
            window,
            plan,
            memory,
            Arc::clone(&event_loop),
            mail.clone(),
        );
        beat(volumes.watched(), mail)?;
        Ok(Self {
            volumes,
            done,
            woken,
            event_loop,
            door: None,
            manager: service::Manager::default(),
            #[cfg(any(test, feature = "fixture"))]
            fixture: false,
        })
    }

    fn run(
        mut self,
        stop: &AtomicBool,
        mut control: Option<control::Control>,
        signalled: Option<OwnedFd>,
    ) -> io::Result<()> {
        #[cfg(any(test, feature = "fixture"))]
        let mut announced = false;
        let ended = loop {
            while let Ok(done) = self.done.try_recv() {
                self.volumes.done(done);
            }
            // A fixture's volumes are all opened, or one refused, before a
            // stop is heard: what a command line cannot serve is an error
            // even when it is told to stop at once.
            #[cfg(any(test, feature = "fixture"))]
            let opening = self.fixture && !announced;
            #[cfg(not(any(test, feature = "fixture")))]
            let opening = false;
            if !opening && stop.load(Ordering::Acquire) {
                self.volumes.stop_all();
            }
            self.volumes.expire();
            for said in self.volumes.said() {
                if let Some(control) = &mut control {
                    control.say(&said);
                }
            }
            if let Some(control) = &mut control {
                control.flush();
            }
            #[cfg(any(test, feature = "fixture"))]
            if opening {
                if let Some(e) = self.volumes.failed() {
                    break Err(e);
                }
                if self.volumes.all_serve_now() {
                    announced = true;
                    say(format_args!("READY"))?;
                }
            }
            if let Some(ended) = self.volumes.ended() {
                break ended;
            }
            if let Err(e) = self.wait(control.as_mut(), signalled.as_ref()) {
                break Err(e);
            }
        };
        // The last `STOPPED` of each volume may still be waiting for room.
        if let Some(control) = control {
            control.drain();
        }
        // A request on a dead disk keeps its thread; the process leaves
        // without it.
        self.event_loop.shutdown(drain_deadline());
        ended
    }

    /// Sleep until there is something to do, and take what the control
    /// socket has.
    fn wait(
        &mut self,
        control: Option<&mut control::Control>,
        signalled: Option<&OwnedFd>,
    ) -> io::Result<()> {
        // The door is polled after the other descriptors of its own.
        let door = self
            .door
            .as_ref()
            .map(|_| usize::from(signalled.is_some()).saturating_add(1));
        let asked;
        let ready: Vec<control::Source> = {
            let own = std::iter::once(self.woken.as_fd())
                .chain(signalled.map(AsFd::as_fd))
                .chain(self.door.as_ref().map(takeover::Door::descriptor))
                .map(|fd| (None, fd, PollFlags::IN));
            let theirs = control
                .iter()
                .flat_map(|c| c.polled())
                .map(|(source, fd, flags)| (Some(source), fd, flags));
            let (sources, mut fds): (Vec<_>, Vec<_>) = own
                .chain(theirs)
                .map(|(source, fd, flags)| (source, PollFd::from_borrowed_fd(fd, flags)))
                .unzip();
            match poll(&mut fds, Some(&TURN)) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
            asked = door
                .and_then(|at| fds.get(at))
                .is_some_and(|fd| !fd.revents().is_empty());
            // Room to write alone is taken by the flush at the top of the loop.
            let to_read = PollFlags::IN | PollFlags::HUP | PollFlags::ERR;
            sources
                .into_iter()
                .zip(&fds)
                .filter(|(_, fd)| fd.revents().intersects(to_read))
                .filter_map(|(source, _)| source)
                .collect()
        };
        // What woke is all taken at the top of the loop.
        let mut drain = [0; 64];
        while matches!((&self.woken).read(&mut drain), Ok(n) if n > 0) {}
        let Some(control) = control else {
            return Ok(());
        };
        for source in ready {
            match source {
                control::Source::Client(client) => {
                    if let Some((line, fds)) = control.read(client) {
                        if let Some(said) = self.volumes.command(line, fds) {
                            control.tell(client, &said);
                        }
                        for said in self.volumes.said() {
                            control.say(&said);
                        }
                    }
                }
                control::Source::Listener => control.accept(&self.volumes.now()),
            }
        }
        if asked {
            takeover::give(self, control);
        }
        Ok(())
    }
}

/// A thread of its own asks each volume whether clients hold it: the question
/// takes the volume's state lock, and a volume that sits on it must not hold up
/// the control thread.
fn beat(watched: Watched, mail: Mail) -> io::Result<()> {
    thread::Builder::new()
        .name("glidenfs-beat".into())
        .spawn(move || {
            crate::report::vital("beat", || beats(&watched, &mail));
        })
        .map(drop)
}

fn beats(watched: &Watched, mail: &Mail) {
    loop {
        thread::sleep(BEAT_EVERY);
        let Ok(now) = crate::sync::lock_io(watched).map(|w| w.clone()) else {
            crate::report::die(&"the list of volumes was held through a panic");
        };
        for (name, watch) in now {
            let instance = watch.instance;
            if let Some(export) = watch.export.upgrade() {
                #[cfg(feature = "fixture")]
                fault::at_beat(&export.fence, &watch.root);
                let busy = export.fence.run("beat", || export.core.busy());
                if let Some(busy) = busy {
                    mail.send(Done::Beat(name, instance, busy));
                }
            }
        }
    }
}

/// A pipe that SIGTERM and SIGINT write to, registered after the flag they
/// set: whoever wakes on it finds the flag set.
fn termination() -> io::Result<OwnedFd> {
    let (told, tell) = io::pipe()?;
    let (told, tell) = (OwnedFd::from(told), OwnedFd::from(tell));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::low_level::pipe::register(signal, tell.try_clone()?)?;
    }
    Ok(told)
}

/// The launcher's socket is this volume's only if it listens on exactly its
/// address: any other would serve the folder to another tenant's clients.
fn owned_listener(name: (Ipv4Addr, u16), fds: Vec<OwnedFd>) -> io::Result<TcpListener> {
    let [fd]: [OwnedFd; 1] = fds
        .try_into()
        .map_err(|_: Vec<OwnedFd>| crate::invalid("LISTEN takes one descriptor"))?;
    let listening = rustix::net::sockopt::socket_acceptconn(&fd)?;
    let listener = TcpListener::from(fd);
    if listening && listener.local_addr()? == SocketAddr::from(name) {
        Ok(listener)
    } else {
        Err(crate::invalid("not a socket listening on that address"))
    }
}

/// What the server can see of the two mounts of an `ADD`, which it does not
/// take on the sender's word: each is the root of a detached mount with no
/// device files and no set-id programs, its owner is shown as one of the
/// server's host ids, and both are of one file system that keeps what it is
/// given. Returns that file system's device, which no other volume may have
/// (`volumes`). Whether a mount is idmapped cannot be asked of a detached one
/// (it is in no mount table); only its root's owner is seen.
fn accept_mounts(window: Window, tree: &OwnedFd, private: &OwnedFd) -> io::Result<u64> {
    let refused = |what| Err(crate::invalid(what));
    let mut stats = Vec::with_capacity(2);
    for mount in [tree, private] {
        let root = rustix::fs::fstat(mount)?;
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        #[allow(
            clippy::disallowed_methods,
            reason = "asked of a mount no volume serves yet"
        )]
        let above = rustix::fs::openat(mount, "..", flags, rustix::fs::Mode::empty())?;
        let above = rustix::fs::fstat(above)?;
        if (above.st_dev, above.st_ino) != (root.st_dev, root.st_ino) {
            return refused("ADD takes the root of a detached mount");
        }
        let options = rustix::fs::fstatvfs(mount)?.f_flag;
        let wanted = rustix::fs::StatVfsMountFlags::NODEV | rustix::fs::StatVfsMountFlags::NOSUID;
        if !options.contains(wanted) {
            return refused("ADD takes mounts with nodev and nosuid");
        }
        // The private directory may be the private id's, one past the window.
        let mapped = |id: u32| {
            id.checked_sub(window.base())
                .is_some_and(|at| at <= window.count())
        };
        if !mapped(root.st_uid) || !mapped(root.st_gid) {
            return Err(io::Error::other(format!(
                "ADD takes mounts mapped to the server's ids: this one is owned by {}:{}",
                root.st_uid, root.st_gid
            )));
        }
        stats.push(root);
    }
    let [tree_at, private_at] = stats.as_slice() else {
        return refused("ADD takes two mounts");
    };
    if tree_at.st_dev != private_at.st_dev || tree_at.st_ino == private_at.st_ino {
        return refused("ADD takes two directories of one volume");
    }
    crate::volume::require_durable(&std::fs::File::from(tree.try_clone()?))?;
    Ok(tree_at.st_dev)
}

#[cfg(test)]
mod tests;
#[cfg(feature = "fixture")]
#[test]
fn paired_peers_are_explicit_and_recovery_guest_only() {
    use access::Peers;
    use std::net::Ipv4Addr;
    let pair = "10.0.2.2,10.0.2.3";
    for (guest, recovery) in [(false, false), (false, true), (true, false)] {
        assert!(Peers::fixture(guest, recovery, pair).is_err());
    }
    assert!(Peers::fixture(true, true, "10.0.2.2,10.0.2.4").is_err());
    let a = Ipv4Addr::new(10, 0, 2, 2);
    let b = Ipv4Addr::new(10, 0, 2, 3);
    let other = Ipv4Addr::new(10, 0, 2, 4);
    assert!(
        Peers::fixture(true, true, pair)
            .is_ok_and(|p| p.contains(a) && p.contains(b) && !p.contains(other))
    );
    assert!(Peers::fixture(true, true, "10.0.2.2").is_ok_and(|p| p.contains(a) && !p.contains(b)));
}

/// A production build (no `fixture` feature) cannot construct the trusted
/// loopback fixture or ephemeral storage (D6).
#[cfg(all(test, not(feature = "fixture")))]
mod production {
    use super::access::{attested, tenant_path};
    use super::*;
    use std::net::Ipv4Addr;

    fn root(name: &str) -> io::Result<std::path::PathBuf> {
        let root = std::env::temp_dir().join(format!("glidenfs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("v000"))?;
        Ok(root)
    }

    fn refused(args: &[&std::ffi::OsStr]) -> io::Result<()> {
        // A preset stop flag ends any listener that did start, so a build
        // that wrongly accepts the arguments returns Ok instead of hanging.
        let args: Vec<OsString> = args.iter().map(|a| (*a).to_owned()).collect();
        match serve_until(&args, &AtomicBool::new(true)) {
            Ok(()) => Err(io::Error::other("the production build served a fixture")),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
            Err(e) => Err(e),
        }
    }

    // Kept: startup-argument decoding and the non-fixture build refusal; the integration tests build with the fixture feature, so no wire test reaches this.
    #[test]
    fn trusted_loopback_fixture_is_not_constructible() -> io::Result<()> {
        let dir = root("prod-fixture")?;
        let loopback = std::ffi::OsStr::new("127.0.0.1");
        refused(&[loopback, "20490".as_ref(), dir.as_os_str(), loopback])?;
        refused(&[
            "--recovery".as_ref(),
            loopback,
            "20490".as_ref(),
            dir.as_os_str(),
            loopback,
        ])
    }

    /// Every local process reaches loopback, so it is no tenant's own path.
    // Kept: startup-argument decoding and the non-fixture build refusal; the integration tests build with the fixture feature, so no wire test reaches this.
    #[test]
    fn an_attested_listener_on_loopback_is_refused() -> io::Result<()> {
        let dir = root("prod-attested")?;
        let loopback = std::ffi::OsStr::new("127.0.0.1");
        refused(&[
            "--recovery".as_ref(),
            "--attested".as_ref(),
            loopback,
            "20491".as_ref(),
            dir.as_os_str(),
            loopback,
        ])
    }

    // Kept: startup-argument decoding and the non-fixture build refusal; the integration tests build with the fixture feature, so no wire test reaches this.
    #[test]
    fn attested_grants_are_one_to_1024_peers_on_a_path() {
        let path = Ipv4Addr::new(10, 1, 0, 1);
        assert!(attested(path, "10.1.0.2").is_ok());
        assert!(attested(path, "").is_err());
        assert!(attested(path, "10.1.0.2,nope").is_err());
        let list = |n: u32| {
            (0..n)
                .map(|i| format!("10.1.{}.{}", i / 256, i % 256))
                .collect::<Vec<_>>()
                .join(",")
        };
        assert!(attested(path, &list(1024)).is_ok());
        assert!(attested(path, &list(1025)).is_err());
        assert!(tenant_path("0.0.0.0").is_err());
        assert!(tenant_path("255.255.255.255").is_err());
        assert!(tenant_path("::1").is_err());
    }

    // Kept: startup-argument decoding and the non-fixture build refusal; the integration tests build with the fixture feature, so no wire test reaches this.
    #[test]
    fn ephemeral_storage_is_not_constructible() -> io::Result<()> {
        let dir = root("prod-ephemeral")?;
        let root = crate::volume::VolumeRoot::open(&dir)?;
        let attached = crate::volume::Volume::attach(
            crate::volume::LockedRoot::lock(root.tree)?,
            &root.private,
            1,
            false,
            crate::volume::Shares::solo(),
        );
        assert!(attached.is_err());
        Ok(())
    }
}
