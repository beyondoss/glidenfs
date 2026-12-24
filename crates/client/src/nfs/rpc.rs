//! One TCP connection to the server: RFC 5531 record marking, the NFS program
//! and AUTH_SYS. One request is outstanding on it at a time.
use glidenfs_wire::xdr::{Input, Output};
use rustix::net::{
    AddressFamily, RecvFlags, SocketType, bind, connect, recv, socket,
    sockopt::{Timeout, set_socket_timeout},
};
use std::{
    io::{self, IoSlice, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream},
    time::Duration,
};

/// The record mark's last-fragment bit (RFC 5531 §11).
const LAST: u32 = 1 << 31;
/// The largest reply taken: a transfer and what surrounds it, with room.
const MAX_REPLY: usize = (1 << 20) + (1 << 16);
/// The source ports only a privileged process can bind, which an export may
/// require of AUTH_SYS callers.
const PRIVILEGED: std::ops::Range<u16> = 600..1024;

/// The user a call is made as (RFC 5531 §14).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cred {
    /// User ID.
    pub uid: u32,
    /// Group ID.
    pub gid: u32,
    /// Supplementary groups; only the first 16 are sent.
    pub groups: Vec<u32>,
}

/// How to reach the server.
#[derive(Clone, Copy, Debug)]
pub struct Route {
    /// The export's listener.
    pub server: SocketAddr,
    /// Connect from a source port below 1024, which needs privilege.
    pub privileged_port: bool,
    /// The longest one read or write of the socket may stall.
    pub stall: Duration,
}

pub(super) struct Conn {
    stream: TcpStream,
    xid: u32,
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn privileged(server: SocketAddr, stall: Duration) -> io::Result<TcpStream> {
    let SocketAddr::V4(server) = server else {
        return Err(invalid("a privileged source port needs an IPv4 server"));
    };
    let start = u16::try_from(std::process::id() % u32::from(PRIVILEGED.end - PRIVILEGED.start))
        .unwrap_or(0);
    let ports = PRIVILEGED.len();
    for port in PRIVILEGED.cycle().skip(usize::from(start)).take(ports) {
        let fd = socket(AddressFamily::INET, SocketType::STREAM, None)?;
        // Bounds the connect, and every write after it (socket(7)).
        set_socket_timeout(&fd, Timeout::Send, Some(stall))?;
        let source = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
        let connected = bind(&fd, &source).and_then(|()| connect(&fd, &server));
        match connected {
            Ok(()) => {
                return Ok(TcpStream::from(fd));
            }
            // The port, or this pair of addresses on it, is taken.
            Err(rustix::io::Errno::ADDRINUSE | rustix::io::Errno::ADDRNOTAVAIL) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "no privileged source port is free",
    ))
}

/// A TCP connection to the server, with its stall bound both ways.
pub(crate) fn dial(route: &Route) -> io::Result<TcpStream> {
    let stream = if route.privileged_port {
        privileged(route.server, route.stall)?
    } else {
        let stream = TcpStream::connect_timeout(&route.server, route.stall)?;
        stream.set_write_timeout(Some(route.stall))?;
        stream
    };
    stream.set_read_timeout(Some(route.stall))?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

impl Conn {
    pub(super) fn open(route: &Route) -> io::Result<Self> {
        let stream = dial(route)?;
        Ok(Self { stream, xid: 0 })
    }

    /// Whether the peer closed or reset this idle connection. A request sent
    /// on it would never arrive, yet count as one that may have run.
    pub(super) fn closed(&self) -> bool {
        let mut byte = [0_u8; 1];
        let flags = RecvFlags::PEEK | RecvFlags::DONTWAIT;
        // Nothing to read is the one healthy answer: no reply is outstanding.
        !matches!(
            recv(&self.stream, &mut byte, flags),
            Err(rustix::io::Errno::AGAIN)
        )
    }

    /// Send one call of NFSv4's COMPOUND; `arguments` are its bytes.
    pub(super) fn send(&mut self, cred: &Cred, arguments: &[u8]) -> io::Result<()> {
        self.xid = self.xid.wrapping_add(1);
        let mut auth = Output::default();
        auth.word(0);
        auth.opaque(b"glidenfs")
            .map_err(|_| invalid("credential"))?;
        auth.words(&[cred.uid, cred.gid]);
        let groups = cred
            .groups
            .get(..cred.groups.len().min(16))
            .unwrap_or_default();
        auth.word(u32::try_from(groups.len()).unwrap_or(0));
        auth.words(groups);
        let mut head = Output::default();
        // Mark, xid, CALL, RPC version 2, NFS, version 4, COMPOUND, AUTH_SYS.
        head.words(&[0, self.xid, 0, 2, 100_003, 4, 1, 1]);
        head.opaque(&auth.0).map_err(|_| invalid("credential"))?;
        head.words(&[0, 0]);
        let length = head.0.len() - 4 + arguments.len();
        let mark = u32::try_from(length).map_err(|_| invalid("request too long"))?;
        head.patch(0, LAST | mark)
            .map_err(|_| invalid("record mark"))?;
        // Both in one write, without copying the arguments behind the head.
        let mut both = [IoSlice::new(&head.0), IoSlice::new(arguments)];
        let mut left = both.as_mut_slice();
        while !left.is_empty() {
            match self.stream.write_vectored(left) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => IoSlice::advance_slices(&mut left, n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// The reply to the call sent last, as its COMPOUND4res bytes.
    pub(super) fn receive(&mut self) -> io::Result<Reply> {
        let mut record = Vec::new();
        loop {
            let mut mark = [0; 4];
            self.stream.read_exact(&mut mark)?;
            let mark = u32::from_be_bytes(mark);
            let length = usize::try_from(mark & !LAST).map_err(|_| invalid("record mark"))?;
            let start = record.len();
            if length > MAX_REPLY - start {
                return Err(invalid("reply too long"));
            }
            record.reserve_exact(length);
            let read = Read::by_ref(&mut self.stream)
                .take(u64::from(mark & !LAST))
                .read_to_end(&mut record)?;
            if read != length {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if mark & LAST != 0 {
                break;
            }
        }
        let body = accepted(&record, self.xid)?;
        Ok(Reply { record, body })
    }
}

/// Where the results start in an accepted, successful reply to `xid`. The
/// error says how it was refused (RFC 5531 §9).
fn accepted(record: &[u8], xid: u32) -> io::Result<usize> {
    let mut x = Input(record);
    let short = |_| invalid("a reply too short");
    let [their, kind, stat] = [
        x.word().map_err(short)?,
        x.word().map_err(short)?,
        x.word().map_err(short)?,
    ];
    if (their, kind) != (xid, 1) {
        return Err(invalid("a reply to another call"));
    }
    if stat != 0 {
        let (why, detail) = (x.word().map_err(short)?, x.word().map_err(short)?);
        let refused = format!("the call was denied: reject {why}, detail {detail}");
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, refused));
    }
    x.word().map_err(short)?;
    x.opaque(400).map_err(short)?;
    match x.word().map_err(short)? {
        0 => Ok(record.len() - x.0.len()),
        status => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the call was not accepted: accept_stat {status}"),
        )),
    }
}

/// A reply record.
pub(super) struct Reply {
    record: Vec<u8>,
    body: usize,
}

impl Reply {
    pub(super) fn body(&self) -> &[u8] {
        self.record.get(self.body..).unwrap_or_default()
    }
}
