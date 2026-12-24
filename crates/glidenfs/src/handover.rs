//! Descriptors passed between processes over a socket (`SCM_RIGHTS`): the
//! preparation program to the supervisor, and the supervisor to the processes
//! of one export.
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketFlags, SocketType, recvmsg, sendmsg, socketpair,
};
use std::{
    io::{self, IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

/// The most descriptors one message carries: a listener, a namespace, two
/// mounts and the lanes of an open helper.
const MOST: usize = 4 + glidenfs_kernels::handle::MAX_LANES;

#[allow(dead_code, reason = "the preparation program compiles this file too")]
/// The exit status of an export's process whose open helper is gone.
pub(crate) const HELPER_GONE: i32 = 3;

#[allow(dead_code, reason = "the preparation program compiles this file too")]
/// A connected pair of the sockets everything here is sent over.
pub(crate) fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    Ok(socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

#[allow(dead_code, reason = "the preparation program compiles this file too")]
/// Give the open helper behind `control` `count` lanes and keep their ends.
/// The first brings it where to report to: this process's stderr.
pub(crate) fn lanes(control: &OwnedFd, count: usize) -> io::Result<Vec<OwnedFd>> {
    let said = u8::try_from(count).map_err(io::Error::other)?;
    let errors = io::stderr();
    let mut kept = Vec::with_capacity(count);
    for lane in 0..count {
        let (ours, theirs) = pair()?;
        let mut fds = vec![theirs.as_fd()];
        fds.extend((lane == 0).then(|| errors.as_fd()));
        send(control, &[said], &fds)?;
        kept.push(ours);
    }
    Ok(kept)
}

/// The cgroup of the open helper of the export whose cgroup is `cell`.
pub(crate) fn opener_cell(cell: &std::path::Path) -> std::path::PathBuf {
    let mut name = cell.as_os_str().to_owned();
    name.push(".open");
    name.into()
}

/// The length, the cgroup and the volume root of a claim on host ids, as the
/// preparation program writes them into the file whose locked descriptor it
/// hands over, a newline after each of the first two.
pub(crate) fn claim_fields(bytes: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let mut fields = bytes.splitn(3, |&b| b == b'\n');
    Some((fields.next()?, fields.next()?, fields.next()?))
}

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

/// One message: how much of `payload` it filled, and its `N` descriptors,
/// close-on-exec. Any other number of them is an error.
pub(crate) fn receive<const N: usize>(
    socket: impl AsFd,
    payload: &mut [u8],
) -> io::Result<(usize, [OwnedFd; N])> {
    let (bytes, fds) = message(socket, payload)?;
    let fds = fds.try_into().map_err(|got: Vec<OwnedFd>| {
        io::Error::other(format!("expected {N} descriptors, got {}", got.len()))
    })?;
    Ok((bytes, fds))
}

/// What one read of `socket` brings: how much of `payload` it filled and the
/// descriptors that came with it, close-on-exec.
pub(crate) fn message(socket: impl AsFd, payload: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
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
    Ok((message.bytes, fds))
}
