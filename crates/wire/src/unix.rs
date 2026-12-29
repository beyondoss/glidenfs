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
    io::{self, IoSlice, IoSliceMut},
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
    let before = rustix::process::umask(Mode::RWXG | Mode::RWXO | Mode::XUSR);
    let bound = rustix::net::bind(&socket, &address);
    rustix::process::umask(before);
    bound?;
    Ok(socket)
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

/// One read of `socket` into `payload`.
pub fn message(socket: impl AsFd, payload: &mut [u8]) -> io::Result<Message> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let message = recvmsg(
        socket,
        &mut [IoSliceMut::new(payload)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC,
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
