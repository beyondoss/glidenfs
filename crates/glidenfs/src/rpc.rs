//! RFC 5531 record marking and the two RFC 8881 procedures.
#[cfg(feature = "krb5i")]
pub(crate) mod krb5i;
use crate::xdr::{BAD_XDR, Input, Output, Result};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

const LAST: u32 = 1 << 31;
/// RFC 8881 §2.6: the NFS program number and the minor-version-bearing RPC
/// version it is served at.
const NFS_PROGRAM: u32 = 100003;
const NFS_VERSION: u32 = 4;
/// RFC 5531 §8.2: an `opaque_auth` body is at most 400 bytes.
const AUTH_BODY_MAX: usize = 400;
/// RFC 5531 §9: `accept_stat` PROC_UNAVAIL and GARBAGE_ARGS.
const PROC_UNAVAIL: u32 = 3;
const GARBAGE_ARGS: u32 = 4;
const MAX_RECORD: usize = 1024 * 1024;
const BAD_RECORD: &str = "malformed RPC record";

/// A malformed record, keeping the decoder's reason.
fn malformed(reason: impl std::fmt::Debug) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{reason:?}"))
}

fn read_record(input: &mut impl Read, buf: &mut Vec<u8>) -> io::Result<()> {
    buf.clear();
    for _ in 0..256 {
        let mut header = [0; 4];
        input.read_exact(&mut header)?;
        let mark = u32::from_be_bytes(header);
        let start = buf.len();
        if !glidenfs_kernels::session_replay::reserve_fragment(buf, mark, MAX_RECORD) {
            return Err(crate::invalid(BAD_RECORD));
        }
        input.read_exact(
            buf.get_mut(start..)
                .ok_or_else(|| crate::invalid(BAD_RECORD))?,
        )?;
        if mark & LAST != 0 {
            return Ok(());
        }
    }
    Err(crate::invalid(BAD_RECORD))
}

pub(crate) const IDLE: std::time::Duration = std::time::Duration::from_secs(180);

/// How long the owner of a back connection sleeps for a wakeup or the
/// client's data: [`IDLE`]. The library's own tests bound it to ten seconds,
/// so a wakeup that never arrives fails the test with a timeout error where
/// it would otherwise hold the test for the whole idle limit.
pub(crate) const BACK_WAIT: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_secs(10)
} else {
    IDLE
};

/// A connection with no authenticated RPC yet gets this long to make one
/// (RFC 2203 negotiation included), then the normal idle timeout applies.
pub(crate) const PRE_AUTH: std::time::Duration = std::time::Duration::from_secs(5);

/// What the transport tells the RPC layer about its peer.
pub(crate) struct Link<'a> {
    #[cfg_attr(not(feature = "krb5i"), allow(dead_code))]
    pub(crate) source: Option<std::net::IpAddr>,
    /// The attested peer, for listeners that admit at accept.
    pub(crate) principal: Option<std::sync::Arc<glidenfs_kernels::admission::Principal>>,
    /// Called once, after the first authenticated RPC. A failure ends the
    /// connection: it must not stay on the pre-authentication limits.
    #[cfg_attr(not(feature = "krb5i"), allow(dead_code))]
    pub(crate) on_auth: &'a mut dyn FnMut() -> io::Result<()>,
}

/// Reads and writes fail with `TimedOut` once the total pre-authentication
/// deadline has passed, however slowly the peer sends or reads. A drip of
/// bytes, or a peer that never reads its replies, cannot keep a connection
/// (and its thread) alive.
struct Deadline<'a> {
    stream: &'a std::net::TcpStream,
    until: &'a std::cell::Cell<Option<std::time::Instant>>,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(left) = self.left()? {
            self.stream.set_read_timeout(Some(left))?;
        }
        let mut stream = self.stream;
        stream.read(buf)
    }
}

impl Deadline<'_> {
    /// The time left before the deadline, or `TimedOut` once it has passed.
    fn left(&self) -> io::Result<Option<std::time::Duration>> {
        self.until
            .get()
            .map(|until| {
                until
                    .checked_duration_since(std::time::Instant::now())
                    .filter(|left| !left.is_zero())
                    .ok_or_else(|| io::ErrorKind::TimedOut.into())
            })
            .transpose()
    }
}

impl Write for Deadline<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(left) = self.left()? {
            self.stream.set_write_timeout(Some(left))?;
        }
        let mut stream = self.stream;
        stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn tcp_connection(
    stream: &std::net::TcpStream,
    sessions: &crate::server::Export,
    stop: &AtomicBool,
    preauth: Option<crate::server::PreAuthSlot>,
    principal: Option<std::sync::Arc<glidenfs_kernels::admission::Principal>>,
) -> io::Result<()> {
    let mut bindings = crate::session::Bindings::default();
    let until = std::cell::Cell::new(
        preauth
            .as_ref()
            .map(|_| std::time::Instant::now() + PRE_AUTH),
    );
    let mut slot = preauth;
    let mut authenticated = || -> io::Result<()> {
        if slot.take().is_some() {
            until.set(None);
            stream.set_read_timeout(Some(IDLE))?;
            stream.set_write_timeout(Some(IDLE))?;
        }
        Ok(())
    };
    let result = drive(
        io::BufReader::with_capacity(
            8192,
            Deadline {
                stream,
                until: &until,
            },
        ),
        Deadline {
            stream,
            until: &until,
        },
        sessions,
        stop,
        &mut bindings,
        |reader, bindings| {
            if reader.buffer().is_empty() {
                bindings.back.wait(stream)
            } else {
                Ok(true)
            }
        },
        &mut Link {
            source: stream.peer_addr().ok().map(|a| a.ip()),
            principal,
            on_auth: &mut authenticated,
        },
    );
    // End the old transport before dropping its bindings can requeue
    // an unacknowledged callback onto a surviving connection.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    result
}

#[cfg(test)]
pub(crate) fn connection(
    input: impl Read,
    socket: impl Write,
    sessions: &crate::server::Export,
    stop: &AtomicBool,
) -> io::Result<()> {
    drive(
        input,
        socket,
        sessions,
        stop,
        &mut crate::session::Bindings::default(),
        |_, _| Ok(true),
        &mut Link {
            source: None,
            principal: Some(std::sync::Arc::new(crate::session::test_principal())),
            on_auth: &mut || Ok(()),
        },
    )
}

pub(crate) fn send(out: &mut Output, socket: &mut impl Write) -> io::Result<()> {
    let len = u32::try_from(out.0.len() - 4).map_err(malformed)?;
    out.patch(0, LAST | len).map_err(malformed)?;
    socket.write_all(&out.0)
}

fn drive<R: Read>(
    mut input: R,
    mut socket: impl Write,
    sessions: &crate::server::Export,
    stop: &AtomicBool,
    bindings: &mut crate::session::Bindings,
    mut ready: impl FnMut(&R, &crate::session::Bindings) -> io::Result<bool>,
    link: &mut Link<'_>,
) -> io::Result<()> {
    let mut request = Vec::new();
    let mut out = Output::default();
    while !stop.load(Ordering::Acquire) {
        bindings.back.flush(&mut out, &mut socket)?;
        if !ready(&input, bindings)? {
            continue;
        }
        read_record(&mut input, &mut request)?;
        // Admission point. A stop after this check lets this RPC finish,
        // including write_all, but never dispatches another buffered record.
        if stop.load(Ordering::Acquire) {
            break;
        }
        let mut x = Input(&request);
        let xid = x.word().map_err(malformed)?;
        match x.word().map_err(malformed)? {
            0 => {}
            1 => {
                backchannel_reply(xid, x.0, sessions, bindings)?;
                continue;
            }
            _ => return Err(crate::invalid(BAD_RECORD)),
        }
        out.0.clear();
        out.words(&[0, xid, 1]);
        bindings.principal.clone_from(&link.principal);
        //= rfc8881.txt#section-18.36.3
        //# This size represents the XDR encoded size of the
        //# request, including the RPC headers (including security flavor
        //# credentials and verifiers) but excludes any RPC transport
        //# framing headers.
        let mut call = crate::nfs::Call::unauthenticated(request.len(), bindings);
        call.source = link.source;
        #[cfg(feature = "krb5i")]
        if let Some(acceptor) = &sessions.sessions.integrity {
            // Include the entire send in the revocation barrier, even for
            // a replay. Idle readers and partial records never hold it.
            let Some(_permit) = acceptor.grant.enter() else {
                out.words(&[1, 1, 1]);
                send(&mut out, &mut socket)?;
                continue;
            };
            let reply = acceptor.dispatch(&request, &mut out, sessions, &mut call);
            if call.authenticated {
                (link.on_auth)()?;
            }
            if reply {
                send(&mut out, &mut socket)?;
            }
            continue;
        }
        if dispatch(&mut x, &mut out, sessions, &mut call).is_err() {
            out.0.truncate(12);
            out.words(&[0, 0, 0, GARBAGE_ARGS]);
        }
        send(&mut out, &mut socket)?;
    }
    Ok(())
}

/// A reply carries no call, so it never meets the revocation barrier in
/// [`drive`]. It changes callback state, so it enters the same way: after
/// revocation the connection closes.
fn backchannel_reply(
    xid: u32,
    payload: &[u8],
    sessions: &crate::server::Export,
    bindings: &mut crate::session::Bindings,
) -> io::Result<()> {
    #[cfg(feature = "krb5i")]
    let _permit = sessions
        .sessions
        .integrity
        .as_ref()
        .map(|acceptor| {
            acceptor
                .grant
                .enter()
                .ok_or(io::ErrorKind::PermissionDenied)
        })
        .transpose()?;
    bindings
        .back
        .reply(xid, payload, sessions)
        .map_err(malformed)
}

fn dispatch(
    input: &mut Input<'_>,
    out: &mut Output,
    sessions: &crate::server::Export,
    call: &mut crate::nfs::Call<'_>,
) -> Result<()> {
    if input.word()? != 2 {
        out.words(&[1, 0, 2, 2]);
        return Ok(());
    }
    let prog = input.word()?;
    let vers = input.word()?;
    let proc = input.word()?;
    let flavor = input.word()?;
    let cred = input.opaque(AUTH_BODY_MAX)?;
    let verifier = input.word()?;
    let mac = input.opaque(AUTH_BODY_MAX)?;
    if verifier != 0 || !mac.is_empty() {
        out.words(&[1, 1, 3]);
        return Ok(());
    }
    match flavor {
        0 if cred.is_empty() && proc == 0 => {}
        1 => {
            let mut auth = Input(cred);
            auth.word()?;
            auth.opaque(255)?;
            let (uid, gid) = (auth.word()?, auth.word()?);
            let count = auth.word()?;
            let Ok(words) = usize::try_from(count) else {
                return Err(BAD_XDR);
            };
            if words > crate::session::AUTH_SYS_MAX_GIDS {
                return Err(BAD_XDR);
            }
            let mut gids = [0; crate::session::AUTH_SYS_MAX_GIDS];
            for gid in gids.iter_mut().take(words) {
                *gid = auth.word()?;
            }
            auth.end()?;
            // Only the replay check reads it (RFC 8881 §2.10.6.1.3.1); the
            // body never selects a principal (verify/isolation-design.md §3.1).
            call.sys = Some(crate::session::SysCred {
                uid,
                gid,
                gids,
                count: words,
            });
        }
        _ => {
            out.words(&[1, 1, 1]);
            return Ok(());
        }
    }
    out.words(&[0, 0, 0]);
    match (prog, vers, proc) {
        (NFS_PROGRAM, NFS_VERSION, 0) => {
            input.end()?;
            out.word(0);
        }
        (NFS_PROGRAM, NFS_VERSION, 1) => {
            out.word(0);
            crate::nfs::compound(input, out, sessions, call)?;
        }
        (NFS_PROGRAM, NFS_VERSION, _) => out.word(PROC_UNAVAIL),
        (NFS_PROGRAM, _, _) => out.words(&[2, 4, 4]),
        _ => out.word(1),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Writer<'a>(&'a AtomicBool, Vec<u8>);
    impl Write for Writer<'_> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.store(true, Ordering::Release);
            let prefix = data.get(..3).unwrap_or(data);
            self.1.extend_from_slice(prefix);
            Ok(prefix.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn stop_during_reply_finishes_one_record_and_excludes_the_pipeline() -> io::Result<()> {
        let export = crate::server::Export {
            sessions: crate::session::Sessions::new()?,
            volume: crate::volume::Volume::new(std::path::Path::new("."))?,
        };
        let mut requests = Output::default();
        for xid in [2, 3] {
            requests.words(&[LAST | 40, xid, 0, 2, 100003, 4, 0, 0, 0, 0, 0]);
        }
        let stop = AtomicBool::new(false);
        let mut writer = Writer(&stop, Vec::new());
        connection(requests.0.as_slice(), &mut writer, &export, &stop)?;
        let mut expected = Output::default();
        expected.words(&[LAST | 24, 2, 1, 0, 0, 0, 0]);
        assert_eq!(writer.1, expected.0);
        Ok(())
    }

    #[test]
    fn record_limits_precede_allocation() {
        let mut buf = Vec::new();
        assert!(read_record(&mut [0xff; 4].as_slice(), &mut buf).is_err());
        assert_eq!(buf.capacity(), 0);
        assert!(read_record(&mut [0; 1024].as_slice(), &mut buf).is_err());
    }
}

#[cfg(test)]
mod timing;

#[cfg(test)]
mod null_procedure {
    use super::*;

    fn call(records: &[u32]) -> io::Result<Vec<u8>> {
        let export = crate::server::Export {
            sessions: crate::session::Sessions::new()?,
            volume: crate::volume::Volume::new(std::path::Path::new("."))?,
        };
        let mut input = Output::default();
        input.words(records);
        let mut sent = Vec::new();
        // The input ends after the last record: the only legal failure.
        let end = connection(
            input.0.as_slice(),
            &mut sent,
            &export,
            &AtomicBool::new(false),
        );
        assert_eq!(end.map_err(|e| e.kind()), Err(io::ErrorKind::UnexpectedEof));
        Ok(sent)
    }

    // RFC 8881 §16.1: NULL has a void argument and a void result, and the
    // server should do no unnecessary work: the reply is the bare accepted
    // header (RC01, RC02). Trailing argument bytes are not void.
    // Kept: already RPC-record in, record out through `connection`; no COMPOUND is involved.
    #[test]
    fn null_takes_and_returns_nothing() -> io::Result<()> {
        let mut expected = Output::default();
        expected.words(&[LAST | 24, 2, 1, 0, 0, 0, 0]);
        // AUTH_NONE, then AUTH_SYS with a minimal credential.
        assert_eq!(
            call(&[LAST | 40, 2, 0, 2, 100003, 4, 0, 0, 0, 0, 0])?,
            expected.0
        );
        let sys = [LAST | 60, 2, 0, 2, 100003, 4, 0, 1, 20, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(call(&sys)?, expected.0);
        // One word of arguments: GARBAGE_ARGS (RPC accept_stat 4).
        let reply = call(&[LAST | 44, 2, 0, 2, 100003, 4, 0, 0, 0, 0, 0, 7])?;
        let mut garbage = Output::default();
        garbage.words(&[LAST | 24, 2, 1, 0, 0, 0, 4]);
        assert_eq!(reply, garbage.0);
        Ok(())
    }
}
