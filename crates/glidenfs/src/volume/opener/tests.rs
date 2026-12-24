//! The helper's threads. A unit test: the one way to stop it at one lane is to
//! hold that lane's other end and not read it.
use super::*;
use glidenfs_kernels::handle::MAX_LANES;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendFlags};
use std::{io::IoSliceMut, mem::MaybeUninit, time::Instant};

/// An inode that no file has: the helper asks the file system, which refuses,
/// so the answer is that of a real open without a descriptor to read.
const ASKED: [u8; NATIVE] = [0xfe, 0xff, 0xff, 0x0f, 1, 0, 0, 0];

fn reply(lane: &OwnedFd) -> io::Result<()> {
    let mut reply = [0; NATIVE + 4];
    let (length, _) = handover::message(lane, &mut reply)?;
    assert_eq!(length, reply.len());
    Ok(())
}

/// The helper's process, from the credentials on one reply.
fn helper(lane: &OwnedFd) -> io::Result<i32> {
    sockopt::set_socket_passcred(lane, true)?;
    handover::send(lane, &ASKED, &[])?;
    let mut reply = [0; NATIVE + 4];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    rustix::net::recvmsg(
        lane,
        &mut [IoSliceMut::new(&mut reply)],
        &mut ancillary,
        RecvFlags::empty(),
    )?;
    sockopt::set_socket_passcred(lane, false)?;
    ancillary
        .drain()
        .find_map(|message| match message {
            RecvAncillaryMessage::ScmCredentials(from) => Some(from.pid.as_raw_nonzero().get()),
            _ => None,
        })
        .ok_or_else(|| io::Error::other("a reply with no sender"))
}

/// Wait until the process has `count` threads.
fn threads(pid: i32, count: usize) -> io::Result<()> {
    let end = Instant::now() + REPLY;
    loop {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
        let now = status
            .lines()
            .find_map(|line| line.strip_prefix("Threads:"))
            .and_then(|n| n.trim().parse::<usize>().ok());
        if now == Some(count) {
            return Ok(());
        }
        assert!(Instant::now() < end, "{now:?} threads, not {count}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Send on `lane` until the helper takes no more, its replies unread.
fn stall(lane: &OwnedFd) -> io::Result<()> {
    let mut refused = 0;
    while refused < 3 {
        match rustix::net::send(lane, &ASKED, SendFlags::DONTWAIT) {
            Ok(_) => refused = 0,
            Err(Errno::AGAIN) => {
                refused += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Take every reply left on a lane that was stalled.
fn drain(lane: &OwnedFd) -> io::Result<()> {
    let mut rest = [0; NATIVE + 4];
    // Until nothing has come for a while: it was stuck with requests queued.
    sockopt::set_socket_timeout(
        lane,
        sockopt::Timeout::Recv,
        Some(Duration::from_millis(500)),
    )?;
    while rustix::net::recv(lane, &mut rest[..], RecvFlags::empty()).is_ok() {}
    Ok(sockopt::set_socket_timeout(
        lane,
        sockopt::Timeout::Recv,
        Some(REPLY),
    )?)
}

/// ARCHITECTURE "The open helper": a request on one lane never waits for one
/// on another, there are as many threads as overlap needs, and an idle helper
/// has one.
#[test]
fn a_stuck_lane_delays_no_other_and_idle_is_one_thread() -> io::Result<()> {
    let root = File::open(std::env::temp_dir())?;
    let lanes = fixture::lanes(&root, MAX_LANES)?;
    for lane in &lanes {
        sockopt::set_socket_timeout(lane, sockopt::Timeout::Recv, Some(REPLY))?;
    }
    let [stuck @ .., last] = lanes.as_slice() else {
        return Err(io::Error::other("no lane"));
    };
    let [first, others @ ..] = stuck else {
        return Err(io::Error::other("one lane"));
    };
    let pid = helper(last)?;
    threads(pid, 1)?;
    stall(first)?;
    for lane in others.iter().chain([last]) {
        handover::send(lane, &ASKED, &[])?;
    }
    for lane in others.iter().chain([last]) {
        reply(lane)?;
    }
    // The stuck one and the one that waits.
    threads(pid, 2)?;
    // Every lane stuck but one, which still answers: a thread each.
    std::thread::scope(|scope| {
        let stalls: Vec<_> = others
            .iter()
            .map(|lane| scope.spawn(|| stall(lane)))
            .collect();
        stalls.into_iter().try_for_each(|stalled| {
            stalled
                .join()
                .map_err(|_panic| io::Error::other("a stall that panicked"))?
        })
    })?;
    handover::send(last, &ASKED, &[])?;
    reply(last)?;
    threads(pid, MAX_LANES)?;
    for lane in stuck {
        drain(lane)?;
    }
    threads(pid, 1)?;
    // And it still answers, on a lane that was stuck too.
    handover::send(first, &ASKED, &[])?;
    reply(first)
}
