//! RFC 5531 record marking and the two RFC 8881 procedures.
mod exec;
#[cfg(test)]
pub(crate) use exec::WORKER_NAME;
mod frame;
#[cfg(feature = "krb5i")]
pub(crate) mod krb5i;
use crate::xdr::{BAD_XDR, Input, Output, Result};
pub(crate) use frame::ReplyFrame;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

const LAST: u32 = 1 << 31;
/// RFC 8881 §2.6: the NFS program number and the minor-version-bearing RPC
/// version it is served at.
const NFS_PROGRAM: u32 = 100003;
const NFS_VERSION: u32 = 4;
/// RFC 5531 §8.2: an `opaque_auth` body is at most 400 bytes.
const AUTH_BODY_MAX: usize = 400;
/// RFC 5531 §9: `accept_stat` PROC_UNAVAIL.
const PROC_UNAVAIL: u32 = 3;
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

/// The total pre-authentication deadline of a connection: it ends at the
/// first authenticated RPC (see [`Link::on_auth`]) and never returns. Read by
/// the reader and by every thread that writes a reply.
struct PreAuth {
    until: Option<std::time::Instant>,
    cleared: AtomicBool,
}

impl PreAuth {
    fn new(armed: bool) -> Self {
        Self {
            until: armed.then(|| std::time::Instant::now() + PRE_AUTH),
            cleared: AtomicBool::new(false),
        }
    }

    fn clear(&self) {
        self.cleared.store(true, Ordering::Release);
    }

    /// The time left before the deadline, or `TimedOut` once it has passed.
    fn left(&self) -> io::Result<Option<std::time::Duration>> {
        if self.cleared.load(Ordering::Acquire) {
            return Ok(None);
        }
        self.until
            .map(|until| {
                until
                    .checked_duration_since(std::time::Instant::now())
                    .filter(|left| !left.is_zero())
                    .ok_or_else(|| io::ErrorKind::TimedOut.into())
            })
            .transpose()
    }
}

/// Reads and writes fail with `TimedOut` once the total pre-authentication
/// deadline has passed, however slowly the peer sends or reads. A drip of
/// bytes, or a peer that never reads its replies, cannot keep a connection
/// (and its thread) alive.
struct Deadline<'a> {
    stream: &'a std::net::TcpStream,
    until: &'a PreAuth,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(left) = self.until.left()? {
            self.stream.set_read_timeout(Some(left))?;
        }
        let mut stream = self.stream;
        stream.read(buf)
    }
}

impl Write for Deadline<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(left) = self.until.left()? {
            self.stream.set_write_timeout(Some(left))?;
        }
        let mut stream = self.stream;
        stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The socket's write side, shared by the reader, the workers and callbacks.
/// Each record is written whole under the lock (RFC 5531 §11: a record's
/// fragments are contiguous), and no other lock is held across the write.
///
/// The first failed write ends the connection. It may have left part of a
/// record on the stream, and a peer would read whatever followed as the rest of
/// that record, so before the lock is released the socket is shut down in both
/// directions and no later write reaches it. The shutdown wakes the reader.
pub(crate) struct Wire<'a, W> {
    socket: std::sync::Mutex<W>,
    /// What failed. Set under `socket`; read without it, so the reader never
    /// waits behind a write.
    failed: std::sync::OnceLock<io::ErrorKind>,
    /// The connection to shut down; none for an in-memory transport.
    link: Option<&'a std::net::TcpStream>,
}

impl<'a, W: Write> Wire<'a, W> {
    pub(crate) fn new(socket: W, link: Option<&'a std::net::TcpStream>) -> Self {
        Self {
            socket: std::sync::Mutex::new(socket),
            failed: std::sync::OnceLock::new(),
            link,
        }
    }

    /// The failure that ended this connection's writes, if any.
    pub(crate) fn failure(&self) -> io::Result<()> {
        self.failed.get().map_or(Ok(()), |&kind| Err(kind.into()))
    }

    pub(crate) fn send(&self, out: &mut Output) -> io::Result<()> {
        self.write_with(|socket| send(out, socket))
    }

    fn write_with<T>(&self, write: impl FnOnce(&mut W) -> io::Result<T>) -> io::Result<T> {
        let mut socket = crate::sync::lock_io(&self.socket)?;
        self.failure()?;
        write(&mut socket).inspect_err(|e| {
            if e.kind() == io::ErrorKind::Interrupted {
                return;
            }
            let _first = self.failed.get_or_init(|| e.kind());
            if let Some(link) = self.link {
                // Fails only when the connection is already gone.
                drop(link.shutdown(std::net::Shutdown::Both));
            }
        })
    }
}

/// For callbacks: `write_all` of one record is atomic with the replies.
impl<W: Write> Write for &Wire<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_with(|socket| socket.write(buf))
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.write_with(|socket| socket.write_all(buf))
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
    executors: Option<&crate::pool::Share>,
) -> io::Result<()> {
    let mut bindings = crate::session::Bindings::default();
    let until = PreAuth::new(preauth.is_some());
    let mut slot = preauth;
    let mut authenticated = || -> io::Result<()> {
        if slot.take().is_some() {
            until.clear();
            stream.set_read_timeout(Some(IDLE))?;
            stream.set_write_timeout(Some(IDLE))?;
        }
        Ok(())
    };
    let wire = Wire::new(
        Deadline {
            stream,
            until: &until,
        },
        Some(stream),
    );
    let workers = exec::Workers::new();
    let result = std::thread::scope(|scope| {
        let _closing = exec::Closing(&workers);
        drive(
            io::BufReader::with_capacity(
                8192,
                Deadline {
                    stream,
                    until: &until,
                },
            ),
            &exec::Exec::new(scope, &workers, sessions, &wire, stop, executors),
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
        )
    });
    // End the old transport before dropping its bindings can requeue
    // an unacknowledged callback onto a surviving connection.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    // A reply that failed to go out is why the connection ended, whatever the
    // reader saw after the shutdown.
    wire.failure().and(result)
}

#[cfg(test)]
pub(crate) fn connection(
    input: impl Read,
    socket: impl Write + Send,
    sessions: &crate::server::Export,
    stop: &AtomicBool,
) -> io::Result<()> {
    drive_serial(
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

/// [`drive`] on the calling thread alone: no executor, every request runs on
/// the reader.
#[cfg(test)]
pub(crate) fn drive_serial<R: Read>(
    input: R,
    socket: impl Write + Send,
    sessions: &crate::server::Export,
    stop: &AtomicBool,
    bindings: &mut crate::session::Bindings,
    ready: impl FnMut(&R, &crate::session::Bindings) -> io::Result<bool>,
    link: &mut Link<'_>,
) -> io::Result<()> {
    let wire = Wire::new(socket, None);
    let workers = exec::Workers::new();
    std::thread::scope(|scope| {
        drive(
            input,
            &exec::Exec::new(scope, &workers, sessions, &wire, stop, None),
            bindings,
            ready,
            link,
        )
    })
}

pub(crate) fn send(out: &mut Output, socket: &mut impl Write) -> io::Result<()> {
    let len = u32::try_from(out.0.len() - 4).map_err(malformed)?;
    out.patch(0, LAST | len).map_err(malformed)?;
    socket.write_all(&out.0)
}

/// What became of one call record.
enum Step {
    /// The reply is in the frame, for the reader to send.
    Reply,
    /// Sent, or not owed (an RPCSEC_GSS call that gets no reply).
    #[cfg_attr(not(feature = "krb5i"), allow(dead_code))]
    Sent,
    /// SEQUENCE admitted it and the rest is left to run.
    Admitted(crate::nfs::Admitted),
}

fn drive<R: Read, W: Write + Send>(
    mut input: R,
    exec: &exec::Exec<'_, '_, W>,
    bindings: &mut crate::session::Bindings,
    mut ready: impl FnMut(&R, &crate::session::Bindings) -> io::Result<bool>,
    link: &mut Link<'_>,
) -> io::Result<()> {
    let (mut request, mut out) = (Vec::new(), ReplyFrame::default());
    while !exec.stop().load(Ordering::Acquire) {
        exec.failure()?;
        bindings.back.flush(&mut out, &mut exec.wire())?;
        if !ready(&input, bindings)? {
            continue;
        }
        read_record(&mut input, &mut request)?;
        // Admission point. A stop after this check lets this RPC finish,
        // including write_all, but never dispatches another buffered record.
        if exec.stop().load(Ordering::Acquire) {
            break;
        }
        let mut x = Input(&request);
        let xid = x.word().map_err(malformed)?;
        match x.word().map_err(malformed)? {
            0 => {}
            1 => {
                backchannel_reply(xid, x.0, exec.export(), bindings)?;
                continue;
            }
            _ => return Err(crate::invalid(BAD_RECORD)),
        }
        match call_record(&request, xid, &mut out, exec, bindings, link)? {
            Step::Sent => {}
            Step::Reply => exec.send(&mut out)?,
            Step::Admitted(admitted) if admitted.needs_connection() => {
                let conn = crate::nfs::Connection {
                    bindings,
                    principal: link.principal.clone(),
                };
                if admitted
                    .run(&request, &mut out, exec.export(), Some(conn))
                    .is_err()
                {
                    out.garbage_args();
                }
                exec.send(&mut out)?;
            }
            Step::Admitted(admitted) => {
                let job = Box::new(exec::Job::new(
                    admitted,
                    std::mem::take(&mut request),
                    std::mem::take(&mut out),
                ));
                (request, out) = match exec.submit(job) {
                    Ok(()) => exec.spare(),
                    // No worker to take it: this thread runs it.
                    Err(job) => exec.run(*job),
                };
            }
        }
    }
    Ok(())
}

/// Answer one call record, as far as the reader goes: the whole reply, or the
/// admitted COMPOUND whose operations are left to run.
fn call_record<W: Write + Send>(
    request: &[u8],
    xid: u32,
    out: &mut ReplyFrame,
    exec: &exec::Exec<'_, '_, W>,
    bindings: &mut crate::session::Bindings,
    link: &mut Link<'_>,
) -> io::Result<Step> {
    let sessions = exec.export();
    let mut x = Input(request);
    // The call header words, read once for the xid and the message type.
    x.take(8).map_err(malformed)?;
    out.begin(xid);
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
        // The integrity branch stays serial: RPCSEC_GSS verification and
        // sealing are per-context and ordered, and it never parks a call.
        //
        // Include the entire send in the revocation barrier, even for
        // a replay. Idle readers and partial records never hold it.
        let Some(_permit) = acceptor.grant.enter() else {
            out.words(&[1, 1, 1]);
            exec.send(out)?;
            return Ok(Step::Sent);
        };
        let reply = acceptor.dispatch(request, out, sessions, &mut call);
        if call.authenticated {
            (link.on_auth)()?;
        }
        out.hold(call.take_pin());
        if reply && out.seal() {
            exec.send(out)?;
        }
        return Ok(Step::Sent);
    }
    call.defer = true;
    let failed = dispatch(&mut x, out, sessions, &mut call).is_err();
    let admitted = call.deferred.take();
    out.hold(call.take_pin());
    // Dropping an admitted request with a failed reply records that its
    // sequence ID was spent.
    if failed {
        out.garbage_args();
    } else if let Some(admitted) = admitted {
        return Ok(Step::Admitted(admitted));
    }
    Ok(Step::Reply)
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
    out: &mut ReplyFrame,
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
    out.accept();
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
