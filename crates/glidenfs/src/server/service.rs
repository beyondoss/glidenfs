//! What the service manager is told (`sd_notify`): that a server started from
//! nothing is ready, and which process is the server after a handover. Without
//! `NOTIFY_SOCKET` both say nothing.
use crate::report::report;
use rustix::net::{AddressFamily, SendFlags, SocketAddrUnix, SocketFlags, SocketType};
use std::{
    io,
    os::{fd::OwnedFd, unix::ffi::OsStrExt},
};

/// The manager's socket, connected while this process still sees the host's
/// files: the confined server only sends on it.
#[derive(Default)]
pub(super) struct Manager(Option<OwnedFd>);

impl Manager {
    pub(super) fn connect() -> io::Result<Self> {
        let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
            return Ok(Self(None));
        };
        // `@name` is a socket in the abstract namespace.
        let address = match path.as_bytes().split_first() {
            Some((b'@', name)) => SocketAddrUnix::new_abstract_name(name)?,
            _ => SocketAddrUnix::new(&path)?,
        };
        let socket = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        )?;
        rustix::net::connect(&socket, &address)?;
        Ok(Self(Some(socket)))
    }

    /// A server started from nothing takes commands.
    pub(super) fn ready(&self) {
        self.tell("READY=1");
    }

    /// The server is `process` from now on. Only the process the manager knows
    /// may say so, so the old server says it, between its commit and its exit;
    /// the manager reads it before it sees the exit.
    pub(super) fn moved_to(&self, process: i32) {
        self.tell(&format!("MAINPID={process}\nREADY=1"));
    }

    fn tell(&self, state: &str) {
        let Some(socket) = &self.0 else {
            return;
        };
        if let Err(e) = rustix::net::send(socket, state.as_bytes(), SendFlags::NOSIGNAL) {
            report(format_args!(
                "the service manager was not told {state:?}: {e}"
            ));
        }
    }
}
