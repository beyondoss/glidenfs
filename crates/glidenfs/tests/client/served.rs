//! The server binary behind its control socket, which a successor takes over
//! from (`--handoff-from`).
use std::{
    fs::OpenOptions,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect, recv,
    send, socket_with,
};
use std::os::fd::OwnedFd;

/// The longest an old server may take to exit.
const EXITS: Duration = Duration::from_secs(60);

/// How every server of a run is started, the successors too.
#[derive(Clone)]
pub(crate) struct Line {
    pub(crate) flags: Vec<String>,
    pub(crate) env: Vec<(&'static str, String)>,
}

/// A server with a control socket, which a successor takes over from.
pub(crate) struct Served {
    socket: PathBuf,
    said: PathBuf,
    line: Line,
    child: Child,
    control: OwnedFd,
}

/// Start a server process and wait for its `READY`.
fn start(socket: &Path, said: &Path, line: &Line, taking_over: bool) -> io::Result<Child> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_glidenfs"));
    if taking_over {
        let mut from = socket.as_os_str().to_owned();
        from.push(".handoff");
        command.arg("--handoff-from").arg(from);
    }
    command.arg("--control").arg(socket);
    command.args(&line.flags);
    command.envs(line.env.iter().cloned());
    let said = OpenOptions::new().append(true).create(true).open(said)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(said)
        .spawn()?;
    let mut ready = String::new();
    let out = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    BufReader::new(out).read_line(&mut ready)?;
    if ready.trim() != "READY" {
        child.kill()?;
        child.wait()?;
        return Err(io::Error::other(format!("no server: {ready:?}")));
    }
    Ok(child)
}

impl Served {
    /// A server with no volume yet, whose stderr is kept in `said`.
    pub(crate) fn start(socket: PathBuf, said: PathBuf, line: Line) -> io::Result<Self> {
        let child = start(&socket, &said, &line, false)?;
        let control = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        connect(&control, &SocketAddrUnix::new(&socket)?)?;
        Ok(Self {
            socket,
            said,
            line,
            child,
            control,
        })
    }

    /// Add the volume at `root` and wait until it serves.
    pub(crate) fn add(&self, root: &Path, port: u16) -> io::Result<()> {
        let add = format!("ADD 127.0.0.1 {port} {} 127.0.0.1 direct", root.display());
        send(&self.control, add.as_bytes(), SendFlags::NOSIGNAL)?;
        let ready = format!("READY 127.0.0.1 {port}");
        let mut answer = [0; 512];
        loop {
            let (_, length) = recv(&self.control, &mut answer[..], RecvFlags::empty())?;
            let answer = String::from_utf8_lossy(answer.get(..length).unwrap_or_default());
            // What is said of the other volumes comes between.
            if answer == ready {
                return Ok(());
            }
            if answer.starts_with("REFUSED") || answer.starts_with("DOWN") {
                return Err(io::Error::other(format!("the ADD answered {answer}")));
            }
        }
    }

    #[allow(dead_code, reason = "the lent test stops the server it asks for")]
    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }

    pub(crate) fn said(&self) -> &Path {
        &self.said
    }

    /// The next server takes over, and this one exits.
    pub(crate) fn hand_over(&mut self) -> io::Result<()> {
        let next = start(&self.socket, &self.said, &self.line, true)?;
        let mut old = std::mem::replace(&mut self.child, next);
        let began = Instant::now();
        loop {
            if let Some(status) = old.try_wait()? {
                return status
                    .success()
                    .then_some(())
                    .ok_or_else(|| io::Error::other(format!("the old server: {status}")));
            }
            if began.elapsed() > EXITS {
                old.kill()?;
                old.wait()?;
                return Err(io::Error::other("the old server did not exit"));
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        // Only the process this test started.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
