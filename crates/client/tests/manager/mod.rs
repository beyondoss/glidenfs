//! The service manager of a test: it keeps the descriptors the client stores
//! (`FDSTORE=1`), and starts it again with them whenever it dies, as systemd
//! does with `FileDescriptorStoreMax=` and `Restart=on-failure`.
use rustix::{
    fs::Mode,
    io::{Errno, FdFlags},
    net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags},
};
use std::{
    collections::BTreeMap,
    io::{self, IoSliceMut},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::net::UnixDatagram,
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::atomic::{AtomicU32, Ordering},
    thread,
    time::Duration,
};

/// Where the descriptors handed on are duplicated to, past any a shell needs.
const HIGH: i32 = 100;

pub struct Manager {
    socket: UnixDatagram,
    path: PathBuf,
    /// Each descriptor kept, by its name.
    pub kept: BTreeMap<String, OwnedFd>,
}

impl Manager {
    pub fn new(dir: &Path) -> io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = dir.join(format!(
            "notify-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = rustix::fs::unlink(&path);
        #[allow(clippy::disallowed_methods, reason = "this process's own test")]
        let before = rustix::process::umask(Mode::RWXG | Mode::RWXO);
        let socket = UnixDatagram::bind(&path);
        #[allow(clippy::disallowed_methods, reason = "this process's own test")]
        rustix::process::umask(before);
        let socket = socket?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            path,
            kept: BTreeMap::new(),
        })
    }

    /// Take every message that waits.
    pub fn hear(&mut self) -> io::Result<()> {
        loop {
            let mut words = [0; 512];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut ancillary = RecvAncillaryBuffer::new(&mut space);
            let message = match rustix::net::recvmsg(
                &self.socket,
                &mut [IoSliceMut::new(&mut words)],
                &mut ancillary,
                RecvFlags::CMSG_CLOEXEC,
            ) {
                Ok(message) => message,
                Err(Errno::AGAIN) => return Ok(()),
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            };
            let fd = ancillary.drain().find_map(|m| match m {
                RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
                _ => None,
            });
            let said = String::from_utf8_lossy(words.get(..message.bytes).unwrap_or_default());
            let name = said.lines().find_map(|l| l.strip_prefix("FDNAME="));
            let Some(name) = name.map(str::to_owned) else {
                continue;
            };
            match fd {
                Some(fd) if said.starts_with("FDSTORE=1") => {
                    self.kept.insert(name, fd);
                }
                _ => {
                    self.kept.remove(&name);
                }
            }
        }
    }

    /// Start `command`, a process of the client, with what is kept. `bash`
    /// puts the descriptors from 3 on, which `std` cannot.
    pub fn spawn(&mut self, command: &Command, said: Option<std::fs::File>) -> io::Result<Child> {
        self.hear()?;
        let mut handed = Vec::new();
        let mut script = String::new();
        for (at, (name, fd)) in self.kept.iter().enumerate() {
            let high = rustix::io::fcntl_dupfd_cloexec(fd, HIGH)?;
            rustix::io::fcntl_setfd(&high, FdFlags::empty())?;
            let from = high.as_raw_fd();
            script.push_str(&format!("exec {}<&{from} {from}<&-; ", at + 3));
            handed.push((name.clone(), high));
        }
        let mut shell = Command::new("bash");
        script.push_str("LISTEN_PID=$$ exec \"$0\" \"$@\"");
        shell.arg("-c").arg(script);
        shell.arg(command.get_program()).args(command.get_args());
        for (key, value) in command.get_envs() {
            match value {
                Some(value) => shell.env(key, value),
                None => shell.env_remove(key),
            };
        }
        let names: Vec<&str> = handed.iter().map(|(name, _)| name.as_str()).collect();
        shell
            .env("NOTIFY_SOCKET", &self.path)
            .env("LISTEN_FDS", handed.len().to_string())
            .env("LISTEN_FDNAMES", names.join(":"));
        if let Some(said) = said {
            shell.stderr(said);
        }
        shell.spawn()
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        let _ = rustix::fs::unlink(&self.path);
    }
}

/// Keep a client running until it ends well: once nothing is mounted. `next`
/// is the command of one; `looked` sees what is kept whenever it is heard.
pub fn keep_running(
    dir: &Path,
    mut next: impl FnMut() -> io::Result<(Command, Option<std::fs::File>)>,
    mut looked: impl FnMut(&BTreeMap<String, OwnedFd>),
) -> io::Result<()> {
    let mut manager = Manager::new(dir)?;
    loop {
        let (command, said) = next()?;
        let mut child = manager.spawn(&command, said)?;
        let status = loop {
            manager.hear()?;
            looked(&manager.kept);
            if let Some(status) = child.try_wait()? {
                break status;
            }
            thread::sleep(Duration::from_millis(5));
        };
        if status.success() {
            return Ok(());
        }
    }
}
