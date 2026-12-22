//! RFC 5531 record marking on TCP. Captures preserve each unframed RPC
//! as a big-endian length and payload, alternating CALL and REPLY.

use super::{Result, ensure};
use std::io::{Read, Write};
use std::net::TcpStream;

/// The largest record the server can grant a session (`ca_maxrequestsize`,
/// `ca_maxresponsesize`, RFC 8881 §18.36.3): one 1 MiB transfer and 4 KiB of
/// headers, the record mark aside. Nothing larger is sent or captured. A case
/// that draws REQ_TOO_BIG offers 1 MiB and sends one word over that grant.
const MAX: usize = (1 << 20) + 4096;
const LAST: u32 = 1 << 31;

fn io(e: std::io::Error) -> String {
    e.to_string()
}

#[cfg(test)]
/// What a read at a record boundary found.
pub(super) enum Next {
    Record(Vec<u8>),
    /// The peer closed the connection before the first byte of a record: a clean end of stream or a reset.
    Closed,
}

#[cfg(test)]
/// Whether `error` is the peer ending or resetting the connection (a write that meets one means the
/// server already closed it).
pub(super) fn peer_closed(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset, UnexpectedEof};
    matches!(error.kind(), UnexpectedEof | ConnectionReset | BrokenPipe)
}

#[cfg(test)]
/// Read exactly `n` more bytes, appending every byte actually read to `raw` even when the read fails.
fn take(reader: &mut dyn Read, n: usize, raw: &mut Vec<u8>) -> std::io::Result<()> {
    let end = raw.len() + n;
    while raw.len() < end {
        let mut chunk = vec![0; (end - raw.len()).min(1 << 16)];
        match reader.read(&mut chunk) {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(got) => raw.extend_from_slice(chunk.get(..got).unwrap_or_default()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
/// The outcome of a read that failed with `e` after `raw` bytes of a record: a close only when nothing of
/// the record had arrived.
fn cut(raw: &[u8], e: &std::io::Error, capture: &mut dyn Write) -> Result<Next> {
    use std::io::ErrorKind::{ConnectionReset, UnexpectedEof};
    if raw.is_empty() && matches!(e.kind(), UnexpectedEof | ConnectionReset) {
        return Ok(Next::Closed);
    }
    write_frame(capture, raw, 0)?;
    Err(format!("a record was cut after {} bytes: {e}", raw.len()))
}

#[cfg(test)]
/// `record`, but a connection the peer closed before the first byte of the record is `Closed`, not an
/// error. Anything that ends a record part-way (a cut marker, fragment or reply) is a failure, never a
/// close: the bytes read so far go to `capture` as one frame so the cut stays in the evidence, and the
/// decoder rejects it.
pub(super) fn record_or_closed(reader: &mut dyn Read, capture: &mut dyn Write) -> Result<Next> {
    let mut raw = Vec::new();
    let mut bytes = Vec::new();
    for _ in 0..256 {
        let at = raw.len();
        if let Err(e) = take(reader, 4, &mut raw) {
            return cut(&raw, &e, capture);
        }
        let marker = u32::from_be_bytes(
            raw.get(at..at + 4)
                .and_then(|w| w.try_into().ok())
                .ok_or("marker")?,
        );
        let n = usize::try_from(marker & !LAST).map_err(|_| "invalid fragment length")?;
        ensure(n <= MAX - bytes.len(), "RPC exceeds the largest grant")?;
        if let Err(e) = take(reader, n, &mut raw) {
            return cut(&raw, &e, capture);
        }
        bytes.extend_from_slice(raw.get(at + 4..).ok_or("fragment")?);
        if marker & LAST != 0 {
            return Ok(Next::Record(bytes));
        }
    }
    Err("exceeded 256 fragments per record".into())
}

fn read_word(reader: &mut dyn Read) -> Result<u32> {
    let mut data = [0; 4];
    reader.read_exact(&mut data).map_err(io)?;
    Ok(u32::from_be_bytes(data))
}

fn append(reader: &mut dyn Read, bytes: &mut Vec<u8>, length: u32) -> Result<()> {
    let n = usize::try_from(length).map_err(|_| "invalid fragment length")?;
    let start = bytes.len();
    ensure(n <= MAX - start, "RPC exceeds the largest grant")?;
    bytes.resize(start + n, 0);
    reader
        .read_exact(bytes.get_mut(start..).ok_or("bad fragment offset")?)
        .map_err(io)
}

pub(super) fn record(reader: &mut dyn Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for _ in 0..256 {
        let marker = read_word(reader)?;
        append(reader, &mut bytes, marker & !LAST)?;
        if marker & LAST != 0 {
            return Ok(bytes);
        }
    }
    Err("exceeded 256 fragments per record".into())
}

fn read_frame(reader: &mut dyn Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let n = read_word(reader)?;
    append(reader, &mut bytes, n)?;
    Ok(bytes)
}

pub(super) fn write_frame(writer: &mut dyn Write, bytes: &[u8], mask: u32) -> Result<()> {
    ensure(bytes.len() <= MAX, "RPC exceeds the largest grant")?;
    let len = u32::try_from(bytes.len()).map_err(|_| "invalid frame length")?;
    writer.write_all(&(mask | len).to_be_bytes()).map_err(io)?;
    writer.write_all(bytes).map_err(io)
}

pub(super) fn send_call(stream: &mut TcpStream, req: &[u8]) -> Result<()> {
    write_frame(stream, req, LAST)
}

#[cfg(test)]
/// `send_call` with the typed error, for a caller that must tell a closed connection from a failure.
pub(super) fn send_call_io(stream: &mut TcpStream, req: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(req.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    stream.write_all(&(LAST | len).to_be_bytes())?;
    stream.write_all(req)
}

pub(super) enum Channel<'a> {
    #[cfg(feature = "krb5i")]
    Signed(Box<super::integrity::Client<'a>>),
    Live {
        stream: &'a mut TcpStream,
        capture: &'a mut dyn Write,
    },
    Replay {
        capture: &'a mut dyn Read,
        pending: Option<Vec<u8>>,
    },
}

impl Channel<'_> {
    // Replay discovers only the generator nonce and the first miss prefix.
    // The entire frame, including these fields, is then regenerated and checked.
    pub(super) fn peek(&mut self) -> Result<&[u8]> {
        match self {
            Self::Replay { capture, pending } => {
                let bytes = read_frame(*capture)?;
                Ok(pending.insert(bytes))
            }
            _ => Err("missing live request parameters".into()),
        }
    }

    pub(super) fn send(&mut self, req: &[u8]) -> Result<Vec<u8>> {
        match self {
            #[cfg(feature = "krb5i")]
            Self::Signed(_) => Err("raw RPC unavailable on signed channel".into()),
            Self::Live { stream, capture } => {
                write_frame(*capture, req, 0)?;
                send_call(stream, req).map_err(|e| format!("sending RPC call: {e}"))?;
                let reply = record(*stream).map_err(|e| format!("receiving RPC reply: {e}"))?;
                write_frame(*capture, &reply, 0)?;
                Ok(reply)
            }
            Self::Replay { capture, pending } => {
                let call = match pending.take() {
                    Some(call) => call,
                    None => read_frame(*capture)?,
                };
                if call != req {
                    let pos = call.iter().zip(req).take_while(|(a, b)| a == b).count();
                    return Err(format!("CALL differs from script at byte {pos}"));
                }
                read_frame(*capture)
            }
        }
    }

    pub(super) fn finish(self) -> Result<()> {
        match self {
            #[cfg(feature = "krb5i")]
            Self::Signed(mut client) => client.destroy(),
            Self::Live { capture, .. } => capture.flush().map_err(io),
            Self::Replay { capture, pending } => ensure(
                pending.is_none() && capture.read(&mut [0]).map_err(io)? == 0,
                "trailing capture data",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_exchange_preserves_call_and_reports_reply_phase() -> Result<()> {
        use std::net::{Shutdown, TcpListener};
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(io)?;
        let mut stream = TcpStream::connect(listener.local_addr().map_err(io)?).map_err(io)?;
        let (mut peer, _) = listener.accept().map_err(io)?;
        peer.shutdown(Shutdown::Write).map_err(io)?;
        let mut capture = Vec::new();
        let mut channel = Channel::Live {
            stream: &mut stream,
            capture: &mut capture,
        };
        assert!(
            channel
                .send(b"call")
                .is_err_and(|e| e.starts_with("receiving RPC reply"))
        );
        assert_eq!(record(&mut peer)?, b"call");
        let mut frames = capture.as_slice();
        assert_eq!(read_frame(&mut frames)?, b"call");
        assert!(frames.is_empty());
        Ok(())
    }

    #[test]
    fn fragmented_records_are_bounded_and_exact() -> Result<()> {
        let mut stream = Vec::new();
        write_frame(&mut stream, b"first", 0)?;
        write_frame(&mut stream, b"second", LAST)?;
        write_frame(&mut stream, b"next", LAST)?;
        let mut bytes = stream.as_slice();
        assert_eq!(record(&mut bytes)?, b"firstsecond");
        assert_eq!(record(&mut bytes)?, b"next");
        assert!(bytes.is_empty());
        assert!(record(&mut [0xff; 4].as_slice()).is_err());
        assert!(record(&mut [0; 1024].as_slice()).is_err());
        assert!(record(&mut [0x80, 0, 0, 4, 9].as_slice()).is_err());
        Ok(())
    }

    /// verify/EVIDENCE.md "Closed connections": only a stream that ends before the first byte of a record is
    /// a close; a cut marker, fragment or payload fails and keeps its bytes in the capture.
    #[test]
    fn only_an_end_before_a_record_is_a_close() -> Result<()> {
        let mut capture = Vec::new();
        assert!(matches!(
            record_or_closed(&mut [].as_slice(), &mut capture)?,
            Next::Closed
        ));
        assert!(capture.is_empty());
        let whole = [0x80, 0, 0, 3, 1, 2, 3];
        assert!(matches!(
            record_or_closed(&mut whole.as_slice(), &mut capture)?,
            Next::Record(bytes) if bytes == [1, 2, 3]
        ));
        for cut in [&whole[..2], &whole[..5], &[0, 0, 0, 1, 7][..]] {
            let mut capture = Vec::new();
            assert!(record_or_closed(&mut &cut[..], &mut capture).is_err());
            let mut kept = capture.as_slice();
            assert_eq!(read_frame(&mut kept)?, cut);
        }
        Ok(())
    }

    // RFC 8881 §18.36.3: a record of the largest grant is within what the
    // server granted; one byte more is not, sending or reading.
    #[test]
    fn a_record_of_the_largest_grant_passes_and_one_byte_more_does_not() {
        let mut sent = Vec::new();
        assert!(write_frame(&mut sent, &vec![0; MAX], LAST).is_ok());
        assert_eq!(record(&mut sent.as_slice()).map(|r| r.len()), Ok(MAX));
        assert!(write_frame(&mut Vec::new(), &vec![0; MAX + 1], LAST).is_err());
        let over = (LAST | (u32::try_from(MAX + 1).unwrap_or(0))).to_be_bytes();
        assert!(record(&mut over.as_slice()).is_err());
    }
}
