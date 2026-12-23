//! Ports for a server a test starts by number.
//!
//! The probe that picks a port is bound and never listens. A process that
//! another test spawns holds a copy of every descriptor until it execs
//! (`close-on-exec` closes it only then), so a probe can outlive its `close`.
//! A listening probe then accepts the connection a fixture makes to see
//! whether its server is up, resets it at the exec, and refuses the server's
//! own bind until then. A bound socket does neither: nothing connects to it,
//! and it shares the port with the server's bind (both set `SO_REUSEADDR`).

#![allow(dead_code, reason = "each binary that includes this uses its own part")]

use rustix::net::{AddressFamily, SocketAddr, SocketFlags, SocketType, bind, getsockname, sockopt};
use std::{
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

/// `count` distinct free loopback ports: every probe is held until all are
/// chosen.
pub(crate) fn free_ports(count: usize) -> io::Result<Vec<u16>> {
    let probes = (0..count)
        .map(|_| hold(0))
        .collect::<io::Result<Vec<_>>>()?;
    Ok(probes.iter().map(|(_, port)| *port).collect())
}

/// One free loopback port.
pub(crate) fn free_port() -> io::Result<u16> {
    Ok(hold(0)?.1)
}
