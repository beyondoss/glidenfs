//! What an operator graphs of the server, and `glidenfs metrics`, which prints
//! it.
//!
//! [`Stats`] is one volume's. Its [`crate::account::Account`] holds it from
//! `ADD` to the volume's end, so its series go with the volume. A request
//! records where its operations end; nothing else reads it.
use crate::handover;
use glidenfs_kernels::opcode::OpCode;
use glidenfs_wire::metrics::{By, Histogram, Label, Text};
use rustix::net::{SocketAddrUnix, SocketFlags, sockopt};
use std::{ffi::OsString, io, os::fd::AsFd, path::Path, time::Duration};

/// How long `glidenfs metrics` waits for the server.
const ANSWER: Duration = Duration::from_secs(10);

/// An operation as a label: NFS numbers each below [`Op::APPEND`] but ours.
#[derive(Clone, Copy)]
pub(crate) struct Op(pub(crate) OpCode);

impl Op {
    const APPEND: usize = OpCode::ReclaimComplete as usize + 1;
    const ILLEGAL: usize = 0;
}

impl Label for Op {
    const KEY: &'static str = "op";
    const SLOTS: usize = Self::APPEND + 1;

    fn at(self) -> usize {
        match self.0 {
            OpCode::Append => Self::APPEND,
            OpCode::Illegal => Self::ILLEGAL,
            code => usize::try_from(code.wire()).unwrap_or(Self::ILLEGAL),
        }
    }

    fn value(at: usize) -> Option<String> {
        let code = match at {
            Self::ILLEGAL => OpCode::Illegal,
            Self::APPEND => OpCode::Append,
            _ => OpCode::from_wire(u32::try_from(at).ok()?)?,
        };
        Some(format!("{code:?}").to_ascii_lowercase())
    }
}

/// What a timed request does.
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Read,
    Write,
    Namespace,
}

impl Label for Kind {
    const KEY: &'static str = "kind";
    const SLOTS: usize = 3;

    fn at(self) -> usize {
        self as usize
    }

    fn value(at: usize) -> Option<String> {
        ["read", "write", "namespace"].get(at).map(|&v| v.to_owned())
    }
}

glidenfs_wire::metrics! {
    /// One volume's.
    pub(crate) struct Stats {
        pub(crate) operations: By<Op> =
            "glidenfs_operations_total", "NFS operations answered.";
        pub(crate) latency: By<Kind, Histogram> =
            "glidenfs_request_seconds",
            "From a request taking its slot to its operations being done.";
    }
}

/// The text of each volume's, under the labels that name it.
pub(crate) fn text(volumes: &[(&str, &Stats)]) -> Text {
    let mut text = Text::default();
    Stats::print(volumes, &mut text);
    text
}

/// `glidenfs metrics --control SOCKET`.
pub(crate) fn run(args: &[OsString]) -> io::Result<()> {
    let usage = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected metrics --control SOCKET",
        )
    };
    let [control, socket] = args else {
        return Err(usage());
    };
    if control != "--control" {
        return Err(usage());
    }
    let server = handover::socket(SocketFlags::empty())?;
    sockopt::set_socket_timeout(&server, sockopt::Timeout::Recv, Some(ANSWER))?;
    sockopt::set_socket_timeout(&server, sockopt::Timeout::Send, Some(ANSWER))?;
    rustix::net::connect(&server, &SocketAddrUnix::new(Path::new(socket))?)?;
    let page = handover::page()?;
    handover::send(&server, b"METRICS", &[page.as_fd()])?;
    let mut buffer = [0; 512];
    loop {
        let len = handover::message(&server, &mut buffer, handover::Empty::Wait)?.len;
        // A client that connects is told of the volumes too.
        match buffer.get(..len).unwrap_or_default() {
            b"" => return Err(io::Error::other("the server closed the control socket")),
            b"METRICS" => break,
            // An older server takes it for no command.
            said if said.starts_with(b"REFUSED ME") => {
                let said = String::from_utf8_lossy(said);
                return Err(io::Error::other(format!("the server said {said}")));
            }
            _ => {}
        }
    }
    handover::print(page, &mut io::stdout().lock())
}
