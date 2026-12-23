//! Ports for a server a test starts by number.
//!
//! The probe that picks a port is bound and never listens. A process that
//! another test spawns holds a copy of every descriptor until it execs
//! (`close-on-exec` closes it only then), so a probe can outlive its `close`.
//! A listening probe then accepts the connection a fixture makes to see
//! whether its server is up, resets it at the exec, and refuses the server's
//! own bind until then. A bound socket does neither: nothing connects to it,
//! and it shares the port with the server's bind (both set `SO_REUSEADDR`).
//!
//! The probe is not closed when the port is picked. While it is bound the
//! kernel gives the port to no other listener (bind to 0) and to no
//! connection's source port, so no other test can take it before the server
//! binds it. The thread that picked it holds it, which for libtest is the test.

#![allow(dead_code, reason = "each binary that includes this uses its own part")]

use rustix::net::{AddressFamily, SocketAddr, SocketFlags, SocketType, bind, getsockname, sockopt};
use std::{
    cell::RefCell,
    collections::VecDeque,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    os::fd::OwnedFd,
};

/// Hold `port` on loopback (0: one the kernel picks) without listening, and
/// say which it is. Dropping the descriptor gives it up.
pub(crate) fn hold(port: u16) -> io::Result<(OwnedFd, u16)> {
    let socket = rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    sockopt::set_socket_reuseaddr(&socket, true)?;
    bind(&socket, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
    let SocketAddr::V4(at) = SocketAddr::try_from(getsockname(&socket)?)? else {
        return Err(io::Error::other("a loopback probe without an IPv4 address"));
    };
    Ok((socket, at.port()))
}

/// Probes a thread keeps: more than one test has servers that have not yet
/// bound, and few enough that a property's many cases stay under the
/// descriptor limit. The oldest goes first.
const HELD: usize = 64;

thread_local! {
    static PICKED: RefCell<VecDeque<OwnedFd>> = const { RefCell::new(VecDeque::new()) };
}

/// `count` distinct free loopback ports, each held by this thread.
pub(crate) fn free_ports(count: usize) -> io::Result<Vec<u16>> {
    if count > HELD {
        return Err(io::Error::other(format!("more than {HELD} ports at once")));
    }
    let probes = (0..count)
        .map(|_| hold(0))
        .collect::<io::Result<Vec<_>>>()?;
    let ports = probes.iter().map(|(_, port)| *port).collect();
    PICKED.with_borrow_mut(|picked| {
        picked.extend(probes.into_iter().map(|(probe, _)| probe));
        picked.drain(..picked.len().saturating_sub(HELD));
    });
    Ok(ports)
}

/// One free loopback port, held by this thread.
pub(crate) fn free_port() -> io::Result<u16> {
    free_ports(1)?
        .pop()
        .ok_or_else(|| io::Error::other("no port picked"))
}
