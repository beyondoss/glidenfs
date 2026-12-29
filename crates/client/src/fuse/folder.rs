//! The folder of the mount kept open, for `syncfs`. A process that serves a
//! mount may never ask it anything once programs can: killed while it waits
//! for its own answer it cannot die, and with the device kept by the service
//! manager no successor would ever be started to answer. So it is opened once,
//! as the mount is made and before anything is kept, on a clone of the mount
//! that is in no mount table: it makes no `umount` busy.
//!
//! The thread that opens it has its own table of descriptors, without the
//! device: a process killed while it waits closes the device's last reference,
//! which ends the wait. This module is `unsafe` for that alone.
#![allow(unsafe_code)]
use super::Config;
use super::abi::{self, opcode};
use super::reply::{self, Stat};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{CWD, Mode, OFlags},
    io::Errno,
    mount::OpenTreeFlags,
    thread::UnshareFlags,
};
use std::{
    io,
    os::fd::{AsFd, AsRawFd, OwnedFd},
    path::Path,
    sync::Arc,
    thread,
    time::Duration,
};

/// How often the opening thread is looked at while nothing is asked.
const LOOK: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 1_000_000,
};

/// Open the root folder of the mount just made at `target` over `fuse`, which
/// has answered INIT only, answering what the opening asks.
pub(super) fn open(fuse: &OwnedFd, target: &Path, config: Config) -> io::Result<OwnedFd> {
    let flags = OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC;
    let tree = rustix::mount::open_tree(CWD, target, flags)?;
    let (ours, theirs) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )?;
    let device = fuse.as_raw_fd();
    // The thread's table has a copy of each descriptor, so one it dropped
    // last would stay open here: the clone, and with it the folder's mount.
    let (tree, theirs) = (Arc::new(tree), Arc::new(theirs));
    let (cloned, line) = (Arc::clone(&tree), Arc::clone(&theirs));
    let opening = thread::Builder::new().spawn(move || -> io::Result<()> {
        // SAFETY: this thread alone leaves the shared table, and uses none of
        // the descriptors it then closes: `device` is its own copy's.
        unsafe {
            rustix::thread::unshare_unsafe(UnshareFlags::FILES)?;
            rustix::io::close(device);
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let folder = rustix::fs::openat(&*cloned, ".", flags, Mode::empty())?;
        send(&line, &folder)
    })?;
    // The kernel takes no read into less than its largest request.
    let mut request = vec![0; config.max_write as usize + abi::HEADROOM];
    let mut out = [0; abi::OUT_HEADER + 128];
    while !opening.is_finished() {
        match poll(&mut [PollFd::new(fuse, PollFlags::IN)], Some(&LOOK)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Ok(_) => {}
            Err(e) => return Err(e.into()),
        }
        match rustix::io::read(fuse, &mut request) {
            Ok(_) => {}
            Err(Errno::NOENT | Errno::INTR | Errno::AGAIN) => continue,
            Err(e) => return Err(e.into()),
        }
        let Some(header) = abi::Header::read(&request) else {
            continue;
        };
        answer(fuse, &mut out, header)?;
    }
    opening
        .join()
        .map_err(|_| io::Error::other("the folder's opening panicked"))??;
    drop((tree, theirs));
    receive(&ours)
}

/// What the opening asks, answered as an empty root. Anything else is a
/// program that looked in the instant the mount appeared: `ESTALE` makes the
/// kernel look again.
fn answer(fuse: &OwnedFd, out: &mut [u8], header: abi::Header) -> io::Result<()> {
    let root = Stat {
        ino: 1,
        mode: 0o040_755,
        nlink: 2,
        ..Stat::default()
    };
    let (error, data): (i32, Vec<u8>) = match header.opcode {
        opcode::GETATTR => (0, reply::attributes(Duration::ZERO, &root).to_vec()),
        opcode::OPENDIR => (0, reply::opened(0, 0).to_vec()),
        opcode::FORGET | opcode::BATCH_FORGET | opcode::INTERRUPT => return Ok(()),
        _ => (abi::error_of(Errno::STALE), Vec::new()),
    };
    match abi::reply(fuse.as_fd(), out, header.unique, error, &data) {
        // It was interrupted meanwhile.
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn send(line: &OwnedFd, folder: &OwnedFd) -> io::Result<()> {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    let fds = [folder.as_fd()];
    if !ancillary.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("no room for the folder's descriptor"));
    }
    let byte = [std::io::IoSlice::new(b"f")];
    rustix::net::sendmsg(line, &byte, &mut ancillary, SendFlags::NOSIGNAL)?;
    Ok(())
}

fn receive(line: &OwnedFd) -> io::Result<OwnedFd> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0; 1];
    rustix::net::recvmsg(
        line,
        &mut [std::io::IoSliceMut::new(&mut byte)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let folder = ancillary.drain().find_map(|message| match message {
        RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
        _ => None,
    });
    folder.ok_or_else(|| io::Error::other("the folder was not opened"))
}
