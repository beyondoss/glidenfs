//! RFC 5531 record marking and the two RFC 8881 procedures.
#[cfg(feature = "krb5i")]
pub(crate) mod krb5i;
use crate::xdr::{BAD_XDR, Input, Output, Result};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

const LAST: u32 = 1 << 31;
const MAX_RECORD: usize = 1024 * 1024;
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn read_record(input: &mut impl Read, buf: &mut Vec<u8>) -> io::Result<()> {
    buf.clear();
    for _ in 0..256 {
        let mut header = [0; 4];
        input.read_exact(&mut header)?;
        let mark = u32::from_be_bytes(header);
        let start = buf.len();
        if !glidenfs_kernels::session_replay::reserve_fragment(buf, mark, MAX_RECORD) {
            return Err(invalid());
        }
        input.read_exact(buf.get_mut(start..).ok_or_else(invalid)?)?;
        if mark & LAST != 0 {
            return Ok(());
        }
    }
    Err(invalid())
}

pub(crate) const IDLE: std::time::Duration = std::time::Duration::from_secs(180);

pub(crate) fn tcp_connection(
    stream: &std::net::TcpStream,
    sessions: &crate::server::Export,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut bindings = crate::session::Bindings::default();
    let result = drive(
        io::BufReader::with_capacity(8192, stream),
        stream,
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
    )
}

pub(crate) fn send(out: &mut Output, socket: &mut impl Write) -> io::Result<()> {
    let len = u32::try_from(out.0.len() - 4).map_err(|_| invalid())?;
    out.patch(0, LAST | len).map_err(|_| invalid())?;
    socket.write_all(&out.0)
}

fn drive<R: Read>(
    mut input: R,
    mut socket: impl Write,
    sessions: &crate::server::Export,
    stop: &AtomicBool,
    bindings: &mut crate::session::Bindings,
    mut ready: impl FnMut(&R, &crate::session::Bindings) -> io::Result<bool>,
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
        let xid = x.word().map_err(|_| invalid())?;
        match x.word().map_err(|_| invalid())? {
            0 => {}
            1 => {
                bindings
                    .back
                    .reply(xid, x.0, sessions)
                    .map_err(|_| invalid())?;
                continue;
            }
            _ => return Err(invalid()),
        }
        out.0.clear();
        out.words(&[0, xid, 1]);
        //= rfc8881.txt#section-18.36.3
        //# This size represents the XDR encoded size of the
        //# request, including the RPC headers (including security flavor
        //# credentials and verifiers) but excludes any RPC transport
        //# framing headers.
        let mut call = crate::nfs::Call::new(request.len(), bindings);
        #[cfg(feature = "krb5i")]
        if let Some(acceptor) = &sessions.sessions.integrity {
            // Include the entire send in the revocation barrier, even for
            // a replay. Idle readers and partial records never hold it.
            let Some(_permit) = acceptor.grant.enter() else {
                out.words(&[1, 1, 1]);
                send(&mut out, &mut socket)?;
                continue;
            };
            if acceptor.dispatch(&request, &mut out, sessions, &mut call) {
                send(&mut out, &mut socket)?;
            }
            continue;
        }
        if dispatch(&mut x, &mut out, sessions, &mut call).is_err() {
            out.0.truncate(12);
            out.words(&[0, 0, 0, 4]);
        }
        send(&mut out, &mut socket)?;
    }
    Ok(())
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
    let cred = input.opaque(400)?;
    let verifier = input.word()?;
    let mac = input.opaque(400)?;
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
            auth.take(8)?;
            let count = auth.word()?;
            if count > 16 {
                return Err(BAD_XDR);
            }
            auth.take(usize::try_from(count).map_err(|_| BAD_XDR)? * 4)?;
            auth.end()?;
        }
        _ => {
            out.words(&[1, 1, 1]);
            return Ok(());
        }
    }
    out.words(&[0, 0, 0]);
    match (prog, vers, proc) {
        (100003, 4, 0) => {
            input.end()?;
            out.word(0);
        }
        (100003, 4, 1) => {
            out.word(0);
            crate::nfs::compound(input, out, sessions, call)?;
        }
        (100003, 4, _) => out.word(3),
        (100003, _, _) => out.words(&[2, 4, 4]),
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
