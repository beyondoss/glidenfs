//! The service manager's descriptor store (`sd_notify(3)`, `FDSTORE=1`): what
//! a process of ours hands it stays open when the process ends, and the next
//! one is started with it (`sd_listen_fds(3)`). systemd offers it with
//! `FileDescriptorStoreMax=`; any init of ours can, with the same two words.
//! This module is `unsafe` only to take the descriptors the manager left open.
#![allow(unsafe_code)]
use rustix::net::{
    AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketType,
};
use std::{
    ffi::OsString,
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
};

/// Where the first descriptor handed to a process is.
const FIRST: RawFd = 3;

/// Where to store descriptors, if the process was started by a manager that
/// keeps them.
#[derive(Debug)]
pub struct Store {
    to: Option<OsString>,
}

impl Store {
    /// What `NOTIFY_SOCKET` names. Without it nothing is kept: a process that
    /// dies ends its mounts.
    pub fn from_env() -> Self {
        Self {
            to: std::env::var_os("NOTIFY_SOCKET").filter(|to| !to.is_empty()),
        }
    }

    /// Whether anything is kept.
    pub fn keeps(&self) -> bool {
        self.to.is_some()
    }

    /// Say the process serves (`Type=notify`).
    pub fn ready(&self) -> io::Result<()> {
        self.say("READY=1\n", &[])
    }

    /// Have `fd` outlive the process, under `name`. `FDPOLL=0`: a descriptor
    /// that reports an error stays, so that a mount aborted by hand is ended
    /// by us and said.
    pub fn keep(&self, name: &str, fd: BorrowedFd<'_>) -> io::Result<()> {
        self.say(&format!("FDSTORE=1\nFDNAME={name}\nFDPOLL=0\n"), &[fd])
    }

    /// Close what was kept under `name`.
    pub fn forget(&self, name: &str) -> io::Result<()> {
        self.say(&format!("FDSTOREREMOVE=1\nFDNAME={name}\n"), &[])
    }

    fn say(&self, words: &str, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
        let Some(to) = &self.to else {
            return Ok(());
        };
        let address = match to.as_bytes() {
            [b'@', name @ ..] => SocketAddrUnix::new_abstract_name(name)?,
            path => SocketAddrUnix::new(path)?,
        };
        let socket = rustix::net::socket(AddressFamily::UNIX, SocketType::DGRAM, None)?;
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        if !fds.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
            return Err(io::Error::other("too many descriptors for one message"));
        }
        let words = [io::IoSlice::new(words.as_bytes())];
        rustix::net::sendmsg_addr(
            socket.as_fd(),
            &address,
            &words,
            &mut ancillary,
            SendFlags::NOSIGNAL,
        )?;
        Ok(())
    }
}

/// The descriptors the manager started this process with, each with its name.
/// Once: they are owned by the caller.
pub fn taken() -> io::Result<Vec<(String, OwnedFd)>> {
    static TAKEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let var = |name| std::env::var(name).unwrap_or_default();
    let ours = var("LISTEN_PID") == std::process::id().to_string();
    let count: usize = var("LISTEN_FDS").parse().unwrap_or(0);
    if !ours || TAKEN.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return Ok(Vec::new());
    }
    let names = var("LISTEN_FDNAMES");
    let mut names = names.split(':');
    (FIRST..)
        .take(count)
        .map(|fd| {
            // SAFETY: the manager left this descriptor open for this process,
            // which `LISTEN_PID` names, and it is taken only once.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
            Ok((names.next().unwrap_or_default().to_owned(), fd))
        })
        .collect()
}
