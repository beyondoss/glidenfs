//! The volume, the server, the relays in front of it and the client processes.
use crate::{
    common::{Log, MOUNTS, Run, at, borrows, check, fail, now_ms, put, sleep_ms},
    manager, port,
};
use glidenfs_client::{fuse, mount, mounts, nfs::Route, probe, service::Store};
use rustix::{
    net::{
        AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect,
        recv, send, socket_with,
    },
    process::{Pid, Signal, WaitOptions, kill_process, waitpid},
};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, PipeWriter, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    os::{fd::OwnedFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub(crate) const ROLE: &str = "GNFS_SOAK_ROLE";
pub(crate) const RUN: &str = "GNFS_SOAK_RUN";
pub(crate) const MOUNT: &str = "GNFS_SOAK_MOUNT";
const SERVER: &str = "GNFS_SOAK_SERVER";
const LENDS: &str = "GNFS_SOAK_LENDS";
/// The ids the volume has.
const IDS: u32 = 1 << 16;
/// The longest a server or a client may take to start or to end.
const STARTS: u64 = 60_000;

/// An ext4 volume on a loop device over an image file, so that filling it
/// fills nothing else.
pub(crate) fn make_volume(run: &Run, mib: u64) -> io::Result<()> {
    let image = run.0.join("volume.img");
    File::create(&image)?.set_len(mib << 20)?;
    let root = run.volume();
    fs::create_dir_all(&root)?;
    command("mkfs.ext4", &["-q", "-F"], &[&image])?;
    command("mount", &["-o", "loop"], &[&image, &root])?;
    fs::create_dir(run.served())?;
    let mut key = [0_u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut key)?;
    for (name, bytes) in [
        (".glidenfs-key", &key[..]),
        (".glidenfs-epoch", b"GNFSNEW1"),
    ] {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(name))?
            .write_all(bytes)?;
    }
    Ok(())
}

pub(crate) fn command(program: &str, args: &[&str], paths: &[&Path]) -> io::Result<()> {
    let status = Command::new(program).args(args).args(paths).status()?;
    check(status.success(), || format!("{program}: {status}"))
}

/// What the server and the clients said: kept in rotated logs, their counters
/// read, and anything that must never be said noted.
#[derive(Clone, Default)]
pub(crate) struct Said {
    pub(crate) counters: Arc<Mutex<BTreeMap<String, u64>>>,
    pub(crate) alarms: Arc<Mutex<Vec<String>>>,
    /// Grants the clients said they took and gave back, by why.
    pub(crate) lent: Arc<Mutex<BTreeMap<String, u64>>>,
}

/// What a line of a client says of its grants, if it does.
fn grant_said(line: &str) -> Option<&'static str> {
    if line.contains("giveback_total{cause=own_outside_call}") {
        Some("given back for a call of our own")
    } else if line.contains("giveback_total{cause=server_recall}") {
        Some("given back for another mount")
    } else if line.contains("giveback_total{cause=") {
        Some("given back for room")
    } else if line.contains("the server no longer has it") {
        Some("lost at the server: a restart or the lease")
    } else {
        let (_, number) = line.split_once("lent: grant ")?;
        number.parse::<u64>().ok().map(|_| "taken")
    }
}

/// Words that are never right in a run: a panic, or a mount that ended.
const NEVER: [&str; 3] = ["panicked", "mount_ended_total", "pool_panic_total"];

impl Said {
    /// A pipe whose other end is logged to `name`.
    pub(crate) fn pipe(&self, run: &Run, name: &'static str) -> io::Result<PipeWriter> {
        let (from, to) = io::pipe()?;
        let mut log = Log::new(run.log(&format!("{name}.log")), 4 << 20)?;
        let said = self.clone();
        thread::spawn(move || {
            for line in BufReader::new(from).split(b'\n') {
                let Ok(line) = line else { return };
                let line = String::from_utf8_lossy(&line);
                said.hear(name, &line);
                if log.line(&line).is_err() {
                    return;
                }
            }
        });
        Ok(to)
    }

    fn hear(&self, who: &str, line: &str) {
        for word in line.split([' ', ':', ',']) {
            if let Some((counter, n)) = word.split_once("_total=")
                && let Ok(n) = n.parse::<u64>()
            {
                let mut all = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
                all.insert(format!("{who} {counter}_total"), n);
            }
        }
        if who.starts_with("client")
            && let Some(what) = grant_said(line)
        {
            let mut all = self.lent.lock().unwrap_or_else(PoisonError::into_inner);
            *all.entry(format!("lent {what}")).or_default() += 1;
        }
        if NEVER.iter().any(|word| line.contains(word)) {
            let mut all = self.alarms.lock().unwrap_or_else(PoisonError::into_inner);
            all.push(format!("{who} said: {line}"));
        }
    }
}

/// The server binary behind its control socket.
pub(crate) struct Server {
    binary: PathBuf,
    args: Vec<String>,
    run: Run,
    to: PipeWriter,
    pub(crate) port: u16,
    /// The one started here; a successor is nobody's child until it is
    /// this process's by inheritance (`PR_SET_CHILD_SUBREAPER`).
    child: Option<Child>,
    pub(crate) pid: u32,
    control: Option<OwnedFd>,
}

fn pid_of(pid: u32) -> io::Result<Pid> {
    i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| fail("no such pid"))
}

/// Wait for `pid`, a child of this process by birth or by inheritance.
fn reap(pid: u32) -> io::Result<bool> {
    match waitpid(Some(pid_of(pid)?), WaitOptions::NOHANG) {
        Ok(status) => Ok(status.is_some()),
        Err(rustix::io::Errno::CHILD) => Ok(
            matches!(fs::metadata(format!("/proc/{pid}")), Err(e) if e.kind() == io::ErrorKind::NotFound),
        ),
        Err(e) => Err(e.into()),
    }
}

impl Server {
    pub(crate) fn new(
        binary: &Path,
        run: &Run,
        lends: bool,
        memory_mib: u64,
        said: &Said,
    ) -> io::Result<Self> {
        let socket = run.0.join("s").display().to_string();
        let memory = memory_mib.to_string();
        let mut args: Vec<String> = ["--control", &socket, "--memory", &memory, "--recovery"]
            .map(str::to_owned)
            .to_vec();
        args.push("--attested".into());
        if lends {
            args.push("--owners".into());
        }
        let mut server = Self {
            binary: binary.to_owned(),
            args,
            run: run.clone(),
            to: said.pipe(run, "server")?,
            port: port::free_port()?,
            child: None,
            pid: 0,
            control: None,
        };
        server.start()?;
        Ok(server)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .env("GLIDENFS_FIXTURE_AS_CLAIMED", "1")
            .env("GLIDENFS_FIXTURE_IDS", IDS.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        command
    }

    /// Start a server from nothing and add the volume, as a launcher does.
    pub(crate) fn start(&mut self) -> io::Result<()> {
        let socket = self.run.0.join("s");
        for path in [socket.clone(), self.run.0.join("s.handoff")] {
            match fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        let mut child = self
            .command()
            .args(&self.args)
            .stderr(self.to.try_clone()?)
            .spawn()?;
        let mut ready = String::new();
        let out = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        BufReader::new(out).read_line(&mut ready)?;
        self.pid = child.id();
        self.child = Some(child);
        check(ready.trim() == "READY", || format!("no server: {ready:?}"))?;
        let control = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        connect(&control, &SocketAddrUnix::new(&socket)?)?;
        let add = format!(
            "ADD 127.0.0.1 {} {} 127.0.0.1 direct",
            self.port,
            self.run.volume().display()
        );
        send(&control, add.as_bytes(), SendFlags::NOSIGNAL)?;
        let ready = format!("READY 127.0.0.1 {}", self.port);
        let mut answer = [0; 512];
        loop {
            let (_, length) = recv(&control, &mut answer[..], RecvFlags::empty())?;
            let answer = String::from_utf8_lossy(answer.get(..length).unwrap_or_default());
            if answer == ready {
                break;
            }
            check(
                !answer.starts_with("REFUSED") && !answer.starts_with("DOWN") && length > 0,
                || format!("the ADD answered {answer:?}"),
            )?;
        }
        self.control = Some(control);
        self.note()
    }

    /// For `run.sh`, should the harness be killed.
    fn note(&self) -> io::Result<()> {
        put(&self.run.ctl("server.pid"), self.pid.to_string().as_bytes())
    }

    /// Whether the process that serves has ended on its own.
    pub(crate) fn ended(&mut self) -> io::Result<bool> {
        match &mut self.child {
            Some(child) => Ok(child.try_wait()?.is_some()),
            None => reap(self.pid),
        }
    }

    fn wait(&mut self, signal: Option<Signal>) -> io::Result<()> {
        if let Some(signal) = signal {
            kill_process(pid_of(self.pid)?, signal)?;
        }
        let began = now_ms();
        while !self.ended()? {
            check(now_ms() < began + STARTS, || {
                format!("HANG: server {} does not end", self.pid)
            })?;
            sleep_ms(5);
        }
        self.child = None;
        Ok(())
    }

    pub(crate) fn kill(&mut self) -> io::Result<()> {
        self.wait(Some(Signal::KILL))
    }

    /// SIGTERM: a clean stop.
    pub(crate) fn stop(&mut self) -> io::Result<()> {
        self.wait(Some(Signal::TERM))
    }

    /// What `systemctl reload` runs: the next server takes over.
    pub(crate) fn upgrade(&mut self) -> io::Result<()> {
        let out = self
            .command()
            .arg("upgrade")
            .args(&self.args)
            .stderr(self.to.try_clone()?)
            .spawn()?
            .wait_with_output()?;
        let said = String::from_utf8_lossy(&out.stdout);
        let next = said
            .trim()
            .strip_prefix("upgraded to process ")
            .and_then(|pid| pid.parse().ok());
        let next = next.ok_or_else(|| fail(format!("no upgrade: {}: {said:?}", out.status)))?;
        self.wait(None)?;
        self.pid = next;
        self.note()
    }
}

/// How a relay treats what passes it.
pub(crate) const PASS: u64 = 0;
/// Connections are closed, and new ones at once.
pub(crate) const CUT: u64 = 1;
/// Connections stay and nothing passes.
pub(crate) const STALL: u64 = 2;
/// Any number above: each piece is this many milliseconds late.
pub(crate) const SLOW_FROM: u64 = 3;

#[derive(Clone)]
pub(crate) struct Relay {
    pub(crate) address: SocketAddr,
    pub(crate) mode: Arc<AtomicU64>,
}

fn pass(mut from: TcpStream, mut to: TcpStream, mode: Arc<AtomicU64>) {
    let mut piece = vec![0; 1 << 16];
    let _ = from.set_read_timeout(Some(Duration::from_millis(100)));
    loop {
        if mode.load(Ordering::Acquire) == CUT {
            break;
        }
        let n = match from.read(&mut piece) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => break,
        };
        while mode.load(Ordering::Acquire) == STALL {
            sleep_ms(20);
        }
        let now = mode.load(Ordering::Acquire);
        if now == CUT {
            break;
        }
        if now >= SLOW_FROM {
            sleep_ms(now);
        }
        if to.write_all(piece.get(..n).unwrap_or_default()).is_err() {
            break;
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

impl Relay {
    pub(crate) fn new(server: u16) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let relay = Self {
            address: listener.local_addr()?,
            mode: Arc::new(AtomicU64::new(PASS)),
        };
        let mode = relay.mode.clone();
        thread::spawn(move || {
            for client in listener.incoming() {
                let Ok(client) = client else { continue };
                if mode.load(Ordering::Acquire) == CUT {
                    continue;
                }
                // No server: the client is refused by the close, and comes again.
                let Ok(upstream) = TcpStream::connect(("127.0.0.1", server)) else {
                    continue;
                };
                let (Ok(c), Ok(u)) = (client.try_clone(), upstream.try_clone()) else {
                    continue;
                };
                let _ = client.set_nodelay(true);
                let _ = upstream.set_nodelay(true);
                for (from, to) in [(client, upstream), (u, c)] {
                    let mode = mode.clone();
                    thread::spawn(move || pass(from, to, mode));
                }
            }
        });
        Ok(relay)
    }
}

/// The process of one mount, started again whenever it dies, with what it
/// stored.
pub(crate) struct Client {
    pub(crate) m: usize,
    run: Run,
    serving: Option<JoinHandle<io::Result<()>>>,
    stopped: Arc<AtomicBool>,
}

impl Client {
    pub(crate) fn mounted(
        run: &Run,
        m: usize,
        server: SocketAddr,
        lends: bool,
        said: &Said,
    ) -> io::Result<Self> {
        const NAMES: [&str; MOUNTS] = [
            "client0", "client1", "client2", "client3", "client4", "client5",
        ];
        let name = NAMES.get(m).ok_or_else(|| fail("no such mount"))?;
        let to = File::from(OwnedFd::from(said.pipe(run, name)?));
        fs::create_dir_all(run.mount(m))?;
        let above = fs::metadata(&run.0)?.dev();
        let pid = run.ctl(&format!("pid.{m}"));
        match fs::remove_file(&pid) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let stopped = Arc::new(AtomicBool::new(false));
        let serving = thread::spawn({
            let (run, stopped) = (run.clone(), stopped.clone());
            let lends = lends && borrows(m);
            move || {
                manager::keep_running(
                    &run.0,
                    || {
                        check(!stopped.load(Ordering::Acquire), || "stopped".into())?;
                        let mut command = Command::new(std::env::current_exe()?);
                        command
                            .env(ROLE, "client")
                            .env(RUN, &run.0)
                            .env(MOUNT, m.to_string())
                            .env(SERVER, server.to_string())
                            .env(LENDS, if lends { "1" } else { "0" });
                        Ok((command, Some(to.try_clone()?)))
                    },
                    |_| {},
                )
            }
        });
        let client = Self {
            m,
            run: run.clone(),
            serving: Some(serving),
            stopped,
        };
        let began = now_ms();
        while client.pid().is_none()
            || !fs::metadata(run.mount(m)).is_ok_and(|of| of.dev() != above)
        {
            check(now_ms() < began + STARTS && !client.ended(), || {
                format!("mount {m} did not come up")
            })?;
            sleep_ms(20);
        }
        Ok(client)
    }

    pub(crate) fn pid(&self) -> Option<u32> {
        let said = fs::read_to_string(self.run.ctl(&format!("pid.{}", self.m))).ok()?;
        said.parse().ok()
    }

    /// Whether the mount's process ended and is not started again.
    pub(crate) fn ended(&self) -> bool {
        self.serving.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// SIGKILL, and wait for the successor to have said its pid.
    pub(crate) fn kill(&self) -> io::Result<()> {
        let was = self.pid().ok_or_else(|| fail("no client to kill"))?;
        kill_process(pid_of(was)?, Signal::KILL)?;
        let began = now_ms();
        while self.pid() == Some(was) {
            check(now_ms() < began + STARTS, || {
                format!("HANG: the client of mount {} was not started again", self.m)
            })?;
            sleep_ms(20);
        }
        Ok(())
    }

    /// Unmount; the process ends well and is not started again. Nothing may be
    /// open on the mount.
    pub(crate) fn unmount(&mut self) -> io::Result<()> {
        let target = self.run.mount(self.m);
        let began = now_ms();
        loop {
            match rustix::mount::unmount(&target, rustix::mount::UnmountFlags::empty()) {
                Ok(()) => break,
                Err(rustix::io::Errno::BUSY) if now_ms() < began + 30_000 => sleep_ms(200),
                Err(e) => return Err(at(&target)(e.into())),
            }
        }
        let Some(serving) = self.serving.take() else {
            return Ok(());
        };
        while !serving.is_finished() {
            check(now_ms() < began + STARTS, || {
                format!(
                    "HANG: the unmounted client of mount {} does not end",
                    self.m
                )
            })?;
            sleep_ms(20);
        }
        serving.join().map_err(|_| fail("the manager panicked"))?
    }

    /// End it however it is: after a fault, or at the end of a failed run.
    pub(crate) fn abandon(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(pid) = self.pid().and_then(|p| pid_of(p).ok()) {
            let _ = kill_process(pid, Signal::KILL);
        }
        let _ = fuse::detach(&self.run.mount(self.m));
    }
}

static APPLIED: AtomicU64 = AtomicU64::new(0);
/// Changes logged in a lent folder, and whether one was logged since the
/// server last answered for the log.
static LOGGED: AtomicU64 = AtomicU64::new(0);
static UNSENT: AtomicBool = AtomicBool::new(false);

/// The role of a mount's process.
pub(crate) fn client() -> io::Result<()> {
    // With the harness gone nothing would end this process.
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
    let variable = |name| std::env::var(name).map_err(io::Error::other);
    let run = Run(variable(RUN)?.into());
    let m: usize = variable(MOUNT)?.parse().map_err(io::Error::other)?;
    let server: SocketAddr = variable(SERVER)?.parse().map_err(io::Error::other)?;
    let lends = variable(LENDS)? == "1";
    probe::watch(|point, _| match point {
        probe::Point::Applied => {
            APPLIED.fetch_add(1, Ordering::Relaxed);
            UNSENT.store(false, Ordering::Relaxed);
        }
        probe::Point::Logged => {
            LOGGED.fetch_add(1, Ordering::Relaxed);
            UNSENT.store(true, Ordering::Relaxed);
        }
        _ => {}
    });
    let mounts = mounts::Mounts::new(Store::from_env())?;
    mounts.adopt()?;
    mounts.add(mounts::Spec {
        target: run.mount(m),
        settings: mount::Settings {
            route: Route {
                server,
                privileged_port: false,
                stall: Duration::from_secs(20),
            },
            folder: vec![b"v000".to_vec()],
            ring: run.0.join(format!("ring{m}")),
            patience: Duration::from_secs(120),
            boot_id: mount::BOOT_ID.into(),
            // A mount told of a page it cannot read borrows no folder.
            snapshots: if lends {
                mount::Snapshots::Never
            } else {
                mount::Snapshots::Told(run.ctl("no-vmclock"))
            },
        },
    })?;
    put(
        &run.ctl(&format!("pid.{m}")),
        std::process::id().to_string().as_bytes(),
    )?;
    let count = run.ctl(&format!("applied.{m}.{}", std::process::id()));
    let lent = run.ctl(&format!("lent.{m}.{}", std::process::id()));
    thread::spawn(move || {
        let mut said = (String::new(), String::new());
        loop {
            let applied = APPLIED.load(Ordering::Relaxed).to_string();
            let logged = format!(
                "{} {}",
                LOGGED.load(Ordering::Relaxed),
                u8::from(UNSENT.load(Ordering::Relaxed))
            );
            for (file, now, was) in [(&count, applied, &mut said.0), (&lent, logged, &mut said.1)] {
                if *was != now {
                    if put(file, now.as_bytes()).is_err() {
                        return;
                    }
                    *was = now;
                }
            }
            sleep_ms(100);
        }
    });
    mounts.wait(false)
}
