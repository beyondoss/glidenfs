//! Helpers shared by the real-TCP attack tests.
#![allow(dead_code)]

use rustix::net::{self, AddressFamily, SocketAddrV4, SocketType, sockopt};
use std::{io, net::Ipv4Addr, net::TcpStream};

/// A connection to `127.0.0.1:port` made from the loopback address `source`
/// (the whole 127.0.0.0/8 block is local), so one test can be several peers.
/// `receive_buffer`, when given, shrinks the client's receive buffer before
/// connecting, so a peer that never reads backs the server up quickly.
pub fn connect_from(port: u16, source: Ipv4Addr, receive_buffer: Option<usize>) -> io::Result<TcpStream> {
    let socket = net::socket(AddressFamily::INET, SocketType::STREAM, None)?;
    if let Some(size) = receive_buffer {
        sockopt::set_socket_recv_buffer_size(&socket, size)?;
    }
    net::bind(&socket, &SocketAddrV4::new(source, 0))?;
    net::connect(&socket, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
    Ok(TcpStream::from(socket))
}

/// A loopback port nothing listens on yet.
pub fn free_port() -> io::Result<u16> {
    Ok(std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port())
}
