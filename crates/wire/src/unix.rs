//! The Unix sockets of the server and of the in-sandbox client: `SOCK_SEQPACKET`,
//! where one command or answer is one message and carries its own descriptors
//! (`SCM_RIGHTS`).
use rustix::{
    fs::Mode,
    io::Errno,
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags,
        SocketType, recvmsg, sendmsg,
    },
};
use std::{
    fs::File,
    io::{self, IoSlice, IoSliceMut, Seek, Write},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
};

/// A new socket, close-on-exec and with `flags` besides.
pub fn socket(flags: SocketFlags) -> rustix::io::Result<OwnedFd> {
    rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        flags | SocketFlags::CLOEXEC,
        None,
    )
}

/// Bind a nonblocking socket at `path`, mode 0600, over a socket nobody
/// answers on. It does not listen yet.
pub fn bind(path: &Path) -> io::Result<OwnedFd> {
    let address = SocketAddrUnix::new(path)?;
    // Nonblocking: a process too busy to accept still answers.
    match rustix::net::connect(&socket(SocketFlags::NONBLOCK)?, &address) {
        Ok(()) | Err(Errno::AGAIN) => {
            return Err(io::Error::other("a process already answers on it"));
        }
        // `PROTOTYPE`: a socket of another type, which nothing here listens on.
        Err(Errno::CONNREFUSED | Errno::PROTOTYPE) => rustix::fs::unlink(path)?,
        Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    let socket = socket(SocketFlags::NONBLOCK)?;
    bind_private(&socket, &address)?;
    Ok(socket)
}

/// Bind `socket` at `address`, mode 0600 from the first. The file takes the
/// mode of the socket, so the process's umask is left alone: another thread may
/// be making a file.
pub fn bind_private(socket: impl AsFd, address: &SocketAddrUnix) -> rustix::io::Result<()> {
    rustix::fs::fchmod(&socket, Mode::RUSR | Mode::WUSR)?;
    rustix::net::bind(socket, address)
}

/// The most descriptors one message carries: the kernel takes 253.
pub const MOST: usize = 250;

/// One message: `payload` with `fds`.
pub fn send(socket: impl AsFd, payload: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(io::Error::other("too many descriptors for one message"));
    }
    sendmsg(
        socket,
        &[IoSlice::new(payload)],
        &mut ancillary,
        SendFlags::NOSIGNAL,
    )?;
    Ok(())
}

/// What one read of a socket brought.
pub struct Message {
    /// How much of the payload it filled.
    pub len: usize,
    /// The descriptors that came with it, close-on-exec.
    pub fds: Vec<OwnedFd>,
    /// The kernel cut it short: the payload or the descriptors did not fit.
    pub cut: Option<Cut>,
}

/// What of a [`Message`] did not fit, and is lost.
#[derive(Clone, Copy)]
pub enum Cut {
    /// The payload.
    Payload,
    /// Also when this process had no room for one more descriptor.
    Descriptors,
}

/// What to do when nothing has come.
#[derive(Clone, Copy)]
pub enum Empty {
    /// Wait for it: only on a thread that has nothing else to serve.
    Wait,
    /// [`io::ErrorKind::WouldBlock`].
    Refuse,
}

/// One read of `socket` into `payload`.
#[allow(clippy::disallowed_methods, reason = "the one place that receives")]
pub fn message(socket: impl AsFd, payload: &mut [u8], empty: Empty) -> io::Result<Message> {
    let flags = match empty {
        Empty::Wait => RecvFlags::CMSG_CLOEXEC,
        Empty::Refuse => RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
    };
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let message = recvmsg(
        socket,
        &mut [IoSliceMut::new(payload)],
        &mut ancillary,
        flags,
    )?;
    let fds = ancillary
        .drain()
        .filter_map(|message| match message {
            RecvAncillaryMessage::ScmRights(fds) => Some(fds),
            _ => None,
        })
        .flatten()
        .collect();
    let cut = if message.flags.contains(ReturnFlags::CTRUNC) {
        Some(Cut::Descriptors)
    } else {
        message
            .flags
            .contains(ReturnFlags::TRUNC)
            .then_some(Cut::Payload)
    };
    Ok(Message {
        len: message.bytes.min(payload.len()),
        fds,
        cut,
    })
}

/// The memory file a `metrics` command sends with its question: the text can be
/// larger than a message, so the answerer writes it there and then answers.
pub fn page() -> io::Result<File> {
    let flags = rustix::fs::MemfdFlags::CLOEXEC;
    Ok(File::from(rustix::fs::memfd_create(
        "glidenfs-metrics",
        flags,
    )?))
}

/// Write `text` to `page`. Only a memory file is taken: a pipe or a file on a
/// disk could keep the writer waiting.
pub fn put(page: OwnedFd, text: &str) -> io::Result<()> {
    rustix::fs::fcntl_get_seals(&page)?;
    File::from(page).write_all(text.as_bytes())
}

/// Copy what was put in `page` to `out`.
pub fn print(mut page: File, out: &mut impl Write) -> io::Result<()> {
    page.rewind()?;
    io::copy(&mut page, out)?;
    out.flush()
}
