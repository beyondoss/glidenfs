//! RFC 5531 record marking on TCP. Captures preserve each unframed RPC
//! as a big-endian length and payload, alternating CALL and REPLY.

use super::{Result, ensure};
use std::io::{Read, Write};
use std::net::TcpStream;

const MAX: usize = 1 << 20;
const LAST: u32 = 1 << 31;

fn io(e: std::io::Error) -> String {
    e.to_string()
}

/// Whether `error` (from `record` or `send_call`) says the peer closed the connection: the end of the
/// stream before a whole record, or a reset or broken pipe.
#[cfg(test)]
pub(super) fn peer_closed(error: &str) -> bool {
    [
        "failed to fill whole buffer",
        "Connection reset",
        "Broken pipe",
    ]
    .iter()
    .any(|text| error.contains(text))
}

fn read_word(reader: &mut dyn Read) -> Result<u32> {
    let mut data = [0; 4];
    reader.read_exact(&mut data).map_err(io)?;
    Ok(u32::from_be_bytes(data))
}

fn append(reader: &mut dyn Read, bytes: &mut Vec<u8>, length: u32) -> Result<()> {
    let n = usize::try_from(length).map_err(|_| "invalid fragment length")?;
    let start = bytes.len();
    ensure(n <= MAX - start, "RPC exceeds 1 MiB")?;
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
    ensure(bytes.len() <= MAX, "RPC exceeds 1 MiB")?;
    let len = u32::try_from(bytes.len()).map_err(|_| "invalid frame length")?;
    writer.write_all(&(mask | len).to_be_bytes()).map_err(io)?;
    writer.write_all(bytes).map_err(io)
}

pub(super) fn send_call(stream: &mut TcpStream, req: &[u8]) -> Result<()> {
    write_frame(stream, req, LAST)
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
}
