//! Descriptors passed between processes over a socket (`SCM_RIGHTS`): the
//! preparation program to the supervisor, and the supervisor to the processes
//! of one export.
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use std::{
    io::{self, IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

/// The most descriptors one message carries: a listener, a namespace, two
/// mounts and the lanes of an open helper.
const MOST: usize = 4 + glidenfs_kernels::handle::MAX_LANES;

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
