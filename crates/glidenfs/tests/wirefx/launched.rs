//! The server binary as a launcher drives it: its stdin and stdout, what it
//! says on stderr, and what its processes hold open.
use crate::wire::{Boot, Client, Res, fail};
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::{BufRead, BufReader, IoSlice, Write},
    net::{TcpListener, TcpStream},
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, Mutex, PoisonError, mpsc},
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

    pub(crate) fn listening(&self) -> bool {
        TcpStream::connect((LO, self.port)).is_ok()
    }
}

pub(crate) struct Launched {
    pub(crate) child: Child,
    /// A socket, as a launcher's is, so descriptors can go with a line.
    stdin: Option<UnixStream>,
    lines: mpsc::Receiver<String>,
    said: Arc<Mutex<String>>,
    /// `BUSY` and `IDLE` lines, which come between any others, not yet asked
    /// for.
    words: RefCell<VecDeque<String>>,
    /// The token of the last `STOPPED ... clean TOKEN`, taken off the line.
    token: RefCell<Option<String>>,
}

impl Launched {
    /// `--launcher SLOTS --recovery` with `folders` on the command line.
    pub(crate) fn start(slots: usize, folders: &[&Folder]) -> Res<Self> {
        Self::with_flags(slots, &["--recovery"], folders)
    }

    pub(crate) fn with_flags(slots: usize, flags: &[&str], folders: &[&Folder]) -> Res<Self> {
        Self::with_env(slots, flags, folders, &[])
    }

    /// The same with `env` added to the server's environment.
    pub(crate) fn with_env(
        slots: usize,
        flags: &[&str],
        folders: &[&Folder],
        env: &[(&str, &str)],
    ) -> Res<Self> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_glidenfs"));
        command.args(["--launcher", &slots.to_string()]).args(flags);
        command.envs(env.iter().copied());
        for folder in folders {
            command.arg(LO).arg(folder.port.to_string());
            command.arg(&folder.root).arg(LO);
        }
        let (stdin, theirs) = UnixStream::pair().map_err(|e| e.to_string())?;
        let mut child = command
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        // The command holds the server's end until it is dropped.
        drop(command);
        let stdout = child.stdout.take().ok_or("no stdout")?;
        let stderr = child.stderr.take().ok_or("no stderr")?;
        let (send, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = send.send(line);
            }
        });
        let said = Arc::new(Mutex::new(String::new()));
        let log = Arc::clone(&said);
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let mut log = log.lock().unwrap_or_else(PoisonError::into_inner);
                log.push_str(&line);
                log.push('\n');
            }
        });
        Ok(Self {
            stdin: Some(stdin),
            child,
            lines,
            said,
            words: RefCell::default(),
            token: RefCell::default(),
        })
    }

    pub(crate) fn tell(&mut self, line: &str) -> Res<()> {
        let stdin = self.stdin.as_mut().ok_or("the pipe is closed")?;
        stdin
            .write_all(format!("{line}\n").as_bytes())
            .map_err(|e| e.to_string())
    }

    /// `LISTEN`, with the launcher's socket.
    pub(crate) fn listen(&mut self, folder: &Folder, listener: &TcpListener) -> Res<()> {
        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
        let line = format!("LISTEN {LO} {}\n", folder.port);
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        let fds = [listener.as_fd()];
        if !ancillary.push(SendAncillaryMessage::ScmRights(&fds)) {
            return fail("no room for the descriptor");
        }
        let stdin = self.stdin.as_ref().ok_or("the pipe is closed")?;
        sendmsg(
            stdin,
            &[IoSlice::new(line.as_bytes())],
            &mut ancillary,
            SendFlags::NOSIGNAL,
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// The launcher goes away.
    pub(crate) fn hang_up(&mut self) {
        self.stdin = None;
    }

    /// The next line that is neither `BUSY` nor `IDLE`.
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

    /// The `READY` of each export, then the server's.
    pub(crate) fn ready(&self, folders: &[&Folder]) -> Res<()> {
        let each: Vec<_> = folders
            .iter()
            .map(|f| format!("READY {LO} {}", f.port))
            .collect();
        self.expect_all(&each)?;
        self.expect("READY")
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

    /// The processes this server has started and not reaped.
    pub(crate) fn processes(&self) -> Vec<u32> {
        let pid = self.child.id();
        std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|p| p.parse().ok())
            .collect()
    }

    /// The process serving `folder`.
    pub(crate) fn process(&self, folder: &Folder) -> Res<u32> {
        let port = format!("\0{}\0", folder.port);
        self.processes()
            .into_iter()
            .find(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/cmdline"))
                    .is_ok_and(|line| line.contains(&port))
            })
            .ok_or_else(|| "no process serves the port".to_owned())
    }

    /// Whether the server or a process of it has anything under `root` open:
    /// a launcher could then not unmount it.
    pub(crate) fn holds(&self, root: &Path) -> Res<bool> {
        let mut pids = self.processes();
        pids.push(self.child.id());
        for pid in pids {
            let Ok(open) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            let mut links = open.filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok());
            if links.any(|to| to.starts_with(root)) {
                return Ok(true);
            }
        }
        Ok(false)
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

impl Drop for Launched {
    fn drop(&mut self) {
        // Only the process this test started; its processes die with it.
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
