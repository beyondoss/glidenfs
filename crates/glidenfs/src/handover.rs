//! Descriptors passed over a Unix socket (`SCM_RIGHTS`): `glidenfs add` sends a
//! volume's mounts to the server, a launcher its listener, and a server
//! everything it holds to its successor.
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use std::{
    io::{self, IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

/// The most descriptors one message carries: the kernel takes 253.
pub(crate) const MOST: usize = 250;

/// One message: `payload` with `fds`.
pub(crate) fn send(socket: impl AsFd, payload: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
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
pub(crate) struct Message {
    /// How much of the payload it filled.
    pub(crate) len: usize,
    /// The descriptors that came with it, close-on-exec.
    pub(crate) fds: Vec<OwnedFd>,
    /// The kernel cut it short: the payload or the descriptors did not fit.
    pub(crate) cut: Option<Cut>,
}

/// What of a [`Message`] did not fit, and is lost.
#[derive(Clone, Copy)]
pub(crate) enum Cut {
    Payload,
    /// Also when this process had no room for one more descriptor.
    Descriptors,
}

/// One read of `socket` into `payload`.
pub(crate) fn message(socket: impl AsFd, payload: &mut [u8]) -> io::Result<Message> {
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
