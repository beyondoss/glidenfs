//! The server binary as a launcher drives it: its control socket, what it says
//! on stderr, and what it holds open.
use crate::wire::{Boot, Client, Res, fail};
use rustix::net::{
    AddressFamily, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, Shutdown,
    SocketAddrUnix, SocketFlags, SocketType, sendmsg,
};
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::{BufRead, BufReader, IoSlice},
    mem::MaybeUninit,
    net::{TcpListener, TcpStream},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

pub(crate) const LO: &str = "127.0.0.1";
/// Longer than the drain deadline a stop may take.
pub(crate) const WAIT: Duration = Duration::from_secs(60);

/// One export a launcher asks for.
pub(crate) struct Folder {
    pub(crate) port: u16,
    pub(crate) root: PathBuf,
}

impl Folder {
    /// A client of this export that says nothing to it when dropped.
    pub(crate) fn client(&self, owner: &[u8], reclaiming: bool) -> Res<Client> {
        let boot = Boot {
            at: Some((self.port, self.root.clone())),
            verifier: Some(1),
            reclaiming,
            abandon: true,
            ..Boot::default()
        };
        Client::join(2, owner, &boot)
    }

    /// [`Folder::client`] of a volume that is being opened again after a
    /// panic: until it is, a connection may still reach the instance that
    /// ended, which drops it, and a client connects again.
    pub(crate) fn client_reopened(&self, owner: &[u8]) -> Res<Client> {
        let end = Instant::now() + WAIT;
        loop {
            match self.client(owner, true) {
                Err(_) if Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                joined => return joined,
            }
        }
    }

    pub(crate) fn listening(&self) -> bool {
        TcpStream::connect((LO, self.port)).is_ok()
    }
}

pub(crate) struct Launched {
    pub(crate) child: Child,
    /// The control socket.
    control: Option<Arc<OwnedFd>>,
    pub(crate) socket: PathBuf,
    /// What it was started with, after the socket.
    pub(crate) flags: Vec<String>,
    env: Vec<(String, String)>,
    lines: mpsc::Receiver<String>,
    said: Arc<Mutex<String>>,
    /// `BUSY` and `IDLE` lines, which come between any others, not yet asked
    /// for.
    words: RefCell<VecDeque<String>>,
    /// The token of the last `STOPPED ... clean TOKEN`, taken off the line.
    token: RefCell<Option<String>>,
}

impl Launched {
    /// A server with `--recovery`, unconfined, with `folders` added.
    pub(crate) fn start(folders: &[&Folder]) -> Res<Self> {
        Self::with_flags(&["--recovery"], folders)
    }

    pub(crate) fn with_flags(flags: &[&str], folders: &[&Folder]) -> Res<Self> {
        Self::with_env(flags, folders, &[])
    }

    /// The same with `env` added to the server's environment.
    pub(crate) fn with_env(flags: &[&str], folders: &[&Folder], env: &[(&str, &str)]) -> Res<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        // Short: a socket's path has 107 bytes.
        let path = std::env::temp_dir().join(format!(
            "gnfs-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut command = Command::new(env!("CARGO_BIN_EXE_glidenfs"));
        command.arg("--control").arg(&path).args(flags);
        command.envs(env.iter().copied());
        let said = Arc::new(Mutex::new(String::new()));
        let child = spawn(command, &said)?;
        let (control, lines) = connect(&path)?;
        let mut server = Self {
            control: Some(control),
            socket: path,
            flags: flags.iter().map(|&f| f.to_owned()).collect(),
            env: env
                .iter()
                .map(|&(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            child,
            lines,
            said,
            words: RefCell::default(),
            token: RefCell::default(),
        };
        for folder in folders {
            server.add(folder, "")?;
        }
        Ok(server)
    }

    /// Start the next server, which takes over from this one with the same
    /// flags, and wait for this one to exit. The control connection goes on.
    pub(crate) fn hand_over(&mut self) -> Res<()> {
        match self.hand_over_with(&[])? {
            status if status.success() => Ok(()),
            status => fail(format!("the old server: {status}")),
        }
    }

    /// [`Self::hand_over`] to a successor with `env` added: how the old
    /// server ended.
    pub(crate) fn hand_over_with(&mut self, env: &[(&str, &str)]) -> Res<ExitStatus> {
        let mut from = self.socket.clone().into_os_string();
        from.push(".handoff");
        self.hand_over_from(Path::new(&from), env)
    }

    /// [`Self::hand_over_with`] to a successor that asks at `from`: what
    /// stands between the two servers there is what it hears.
    pub(crate) fn hand_over_from(&mut self, from: &Path, env: &[(&str, &str)]) -> Res<ExitStatus> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_glidenfs"));
        command.arg("--handoff-from").arg(from);
        command.arg("--control").arg(&self.socket).args(&self.flags);
        command.envs(self.env.iter().cloned());
        command.envs(env.iter().copied());
        let next = spawn(command, &self.said).map_err(|e| format!("{e}; {}", self.stderr()))?;
        let mut old = std::mem::replace(&mut self.child, next);
        let end = Instant::now() + WAIT;
        loop {
            match old.try_wait().map_err(|e| e.to_string())? {
                Some(status) => return Ok(status),
                None if Instant::now() < end => std::thread::sleep(Duration::from_millis(5)),
                None => {
                    let _ = old.kill();
                    let _ = old.wait();
                    return fail(format!("the old server did not exit: {}", self.stderr()));
                }
            }
        }
    }

    /// One command, which is one message.
    pub(crate) fn tell(&mut self, line: &str) -> Res<()> {
        send(self.control()?, line.as_bytes(), &[])
    }

    fn control(&self) -> Res<BorrowedFd<'_>> {
        Ok(self.control.as_ref().ok_or("the socket is closed")?.as_fd())
    }

    /// `LISTEN`, with the launcher's socket.
    pub(crate) fn listen(&mut self, folder: &Folder, listener: &TcpListener) -> Res<()> {
        let line = format!("LISTEN {LO} {}", folder.port);
        send(self.control()?, line.as_bytes(), &[listener.as_fd()])
    }

    /// The launcher goes away: its connection closes, which the server does
    /// not mind.
    pub(crate) fn hang_up(&mut self) {
        if let Some(control) = self.control.take() {
            // Its reading thread holds it too.
            let _ = rustix::net::shutdown(&*control, Shutdown::Both);
        }
    }

    /// The next launcher connects.
    pub(crate) fn reconnect(&mut self) -> Res<()> {
        let (control, lines) = connect(&self.socket)?;
        self.control = Some(control);
        self.lines = lines;
        self.words.borrow_mut().clear();
        Ok(())
    }

    pub(crate) fn line(&self) -> Res<String> {
        loop {
            let line = self.next()?;
            if !is_word(&line) {
                return Ok(self.without_token(line));
            }
            self.words.borrow_mut().push_back(line);
        }
    }

    /// `STOPPED ADDRESS PORT clean TOKEN` as the outcome alone, the token kept.
    fn without_token(&self, line: String) -> String {
        match line.rsplit_once(' ') {
            Some((said, token)) if line.starts_with("STOPPED ") && said.ends_with(" clean") => {
                *self.token.borrow_mut() = Some(token.to_owned());
                said.to_owned()
            }
            _ => line,
        }
    }

    /// The words of `ADD` that take up what the last clean stop saved.
    pub(crate) fn resume(&self) -> Res<String> {
        let token = self.token.borrow();
        let token = token.as_ref().ok_or("no token was said")?;
        Ok(format!(" resume={token}"))
    }

    fn next(&self) -> Res<String> {
        self.lines
            .recv_timeout(WAIT)
            .map_err(|e| format!("no line: {e}; {}", self.stderr()))
    }

    /// The next `BUSY` or `IDLE` of `folder`, which must be `word`.
    pub(crate) fn hears(&self, word: &str, folder: &Folder) -> Res<()> {
        let of = format!(" {LO} {}", folder.port);
        let kept = {
            let mut words = self.words.borrow_mut();
            let at = words.iter().position(|line| line.ends_with(&of));
            at.and_then(|at| words.remove(at))
        };
        let got = match kept {
            Some(line) => line,
            None => loop {
                let line = self.next()?;
                if !is_word(&line) {
                    return fail(format!("expected {word}, got {line:?}"));
                }
                if line.ends_with(&of) {
                    break line;
                }
                self.words.borrow_mut().push_back(line);
            },
        };
        if got == format!("{word}{of}") {
            Ok(())
        } else {
            fail(format!("expected {word}, got {got:?}"))
        }
    }

    /// Nothing at all is said for `span`.
    pub(crate) fn quiet(&self, span: Duration) -> Res<()> {
        match self.lines.recv_timeout(span) {
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(()),
            got => fail(format!("expected silence, got {got:?}")),
        }
    }

    pub(crate) fn expect(&self, line: &str) -> Res<()> {
        match self.line()? {
            got if got == line => Ok(()),
            got => fail(format!("expected {line:?}, got {got:?}; {}", self.stderr())),
        }
    }

    /// The next lines are `wanted`, in any order.
    pub(crate) fn expect_all(&self, wanted: &[String]) -> Res<()> {
        let mut got = (0..wanted.len())
            .map(|_| self.line())
            .collect::<Res<Vec<_>>>()?;
        let mut wanted = wanted.to_vec();
        got.sort();
        wanted.sort();
        if got == wanted {
            Ok(())
        } else {
            fail(format!("expected {wanted:?}, got {got:?}"))
        }
    }

    /// The `READY` of each export.
    pub(crate) fn ready(&self, folders: &[&Folder]) -> Res<()> {
        let each: Vec<_> = folders
            .iter()
            .map(|f| format!("READY {LO} {}", f.port))
            .collect();
        self.expect_all(&each)
    }

    /// `ADD` the folder, with `extra` words after its grant.
    pub(crate) fn add(&mut self, folder: &Folder, extra: &str) -> Res<()> {
        let root = folder.root.display();
        self.tell(&format!(
            "ADD {LO} {} {root} {LO}{extra} direct",
            folder.port
        ))
    }

    /// `ADD`, then its `READY`.
    pub(crate) fn serve(&mut self, folder: &Folder, extra: &str) -> Res<()> {
        self.add(folder, extra)?;
        self.expect(&format!("READY {LO} {}", folder.port))
    }

    /// `serve` on a port this process has just closed. A process another test
    /// is spawning holds a copy of the closed socket until it execs, so the
    /// bind can be refused for that long (port.rs).
    pub(crate) fn serve_freed(&mut self, folder: &Folder) -> Res<()> {
        let end = Instant::now() + WAIT;
        let refused = format!("REFUSED ADD {LO} {} listen", folder.port);
        loop {
            self.add(folder, "")?;
            let line = self.line()?;
            if line == format!("READY {LO} {}", folder.port) {
                return Ok(());
            }
            if line != refused || Instant::now() >= end {
                return fail(format!("expected READY, got {line:?}; {}", self.stderr()));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn stop(&mut self, folder: &Folder) -> Res<String> {
        self.tell(&format!("STOP {LO} {}", folder.port))?;
        let line = self.line()?;
        let prefix = format!("STOPPED {LO} {} ", folder.port);
        match line.strip_prefix(&prefix) {
            Some(outcome) => Ok(outcome.to_owned()),
            None => fail(format!("expected STOPPED, got {line:?}")),
        }
    }

    pub(crate) fn stderr(&self) -> String {
        self.said
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn says(&self, what: &str) -> Res<()> {
        let end = Instant::now() + WAIT;
        while !self.stderr().contains(what) {
            if Instant::now() >= end {
                return fail(format!("never said {what:?}: {}", self.stderr()));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    /// Whether a volume of the server holds the lock on the folder at
    /// `root`, which it does from before it reads it until it lets it go.
    pub(crate) fn holds(&self, root: &Path) -> Res<bool> {
        use rustix::fs::{FlockOperation, flock};
        let tree = std::fs::File::open(root.join("v000")).map_err(|e| e.to_string())?;
        match flock(&tree, FlockOperation::NonBlockingLockExclusive) {
            // Not by closing: a process another test is spawning holds a copy
            // of the descriptor until it execs, and the lock with it.
            Ok(()) => flock(&tree, FlockOperation::Unlock)
                .map(|()| false)
                .map_err(|e| e.to_string()),
            Err(rustix::io::Errno::WOULDBLOCK) => Ok(true),
            Err(e) => Err(e.to_string()),
        }
    }

    pub(crate) fn exit(&mut self) -> Res<ExitStatus> {
        let end = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().map_err(|e| e.to_string())? {
                return Ok(status);
            }
            if Instant::now() >= end {
                return fail("the server did not exit");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn terminate(&self) -> Res<()> {
        signal(self.child.id(), rustix::process::Signal::TERM)
    }
}

/// A new connection to the control socket at `path`.
pub(crate) fn dial(path: &Path) -> Res<OwnedFd> {
    let socket = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| e.to_string())?;
    let address = SocketAddrUnix::new(path).map_err(|e| e.to_string())?;
    rustix::net::connect(&socket, &address).map_err(|e| e.to_string())?;
    Ok(socket)
}

/// More descriptors than any command takes, and than the server reads.
pub(crate) const MOST_SENT: usize = 8;

/// One message with `fds`.
pub(crate) fn send(socket: impl AsFd, message: &[u8], fds: &[BorrowedFd<'_>]) -> Res<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST_SENT))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
        return fail("no room for the descriptors");
    }
    sendmsg(
        socket,
        &[IoSlice::new(message)],
        &mut ancillary,
        SendFlags::NOSIGNAL,
    )
    .map(drop)
    .map_err(|e| e.to_string())
}

/// The next message; none when the other end has closed.
pub(crate) fn receive(socket: impl AsFd) -> Option<String> {
    let mut buffer = [0; 512];
    loop {
        match rustix::net::recv(&socket, &mut buffer[..], RecvFlags::empty()) {
            Ok((0, _)) => return None,
            Ok((n, _)) => return Some(String::from_utf8_lossy(&buffer[..n]).into_owned()),
            // It closed with messages of ours unread: what it said comes next.
            Err(rustix::io::Errno::INTR | rustix::io::Errno::CONNRESET) => {}
            Err(_) => return None,
        }
    }
}

/// Run `command`, keep what it says on stderr in `said`, and wait for `READY`.
fn spawn(mut command: Command, said: &Arc<Mutex<String>>) -> Res<Child> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let stdout = child.stdout.take().ok_or("no stdout")?;
    let stderr = child.stderr.take().ok_or("no stderr")?;
    let log = Arc::clone(said);
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let mut log = log.lock().unwrap_or_else(PoisonError::into_inner);
            log.push_str(&line);
            log.push('\n');
        }
    });
    let mut ready = String::new();
    BufReader::new(stdout)
        .read_line(&mut ready)
        .map_err(|e| e.to_string())?;
    if ready.trim() != "READY" {
        let _ = child.kill();
        let _ = child.wait();
        return fail(format!("the server did not start: {ready:?}"));
    }
    Ok(child)
}

/// The control socket at `path`, and the lines it says.
fn connect(path: &Path) -> Res<(Arc<OwnedFd>, mpsc::Receiver<String>)> {
    let control = Arc::new(dial(path)?);
    let taken = Arc::clone(&control);
    let (send, lines) = mpsc::channel();
    std::thread::spawn(move || {
        while let Some(line) = receive(&*taken) {
            if send.send(line).is_err() {
                break;
            }
        }
    });
    Ok((control, lines))
}

impl Drop for Launched {
    fn drop(&mut self) {
        // Only the process this test started.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn is_word(line: &str) -> bool {
    line.starts_with("BUSY ") || line.starts_with("IDLE ")
}

pub(crate) fn signal(pid: u32, signal: rustix::process::Signal) -> Res<()> {
    let pid = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or("pid")?;
    rustix::process::kill_process(pid, signal).map_err(|e| e.to_string())
}

/// A name written to the fixture's fault file, whole: the process never reads
/// half of one.
pub(crate) fn fault(root: &Path, name: &str) -> Res<()> {
    let next = root.join(".glidenfs-fault.next");
    std::fs::write(&next, name)
        .and_then(|()| std::fs::rename(&next, root.join(".glidenfs-fault")))
        .map_err(|e| e.to_string())
}
