//! RFC 8881 §§2.10.6.1.3 and 2.10.6.2. Lose an uncached COMMIT error
//! and resend the same slot and sequence on a different connection.
use super::*;
use std::net::Shutdown;
use std::time::{Duration, Instant};

// Observe a complete RPC without consuming any bytes on the client socket.
// A short peek can contain just part of a fragment, even after TCP wakeup.
fn observe_reply(stream: &TcpStream) -> Result<Vec<u8>> {
    let io = |e: std::io::Error| e.to_string();
    let timeout = stream
        .read_timeout()
        .map_err(io)?
        .ok_or("missing RPC timeout")?;
    let start = Instant::now();
    // AUTH_NONE reply, empty tag, SEQUENCE result, COMMIT error. Allow
    // every fragment header supported by transport::record.
    let mut packet = [0; 24 + 12 + 44 + 8 + 256 * 4];
    loop {
        let n = stream.peek(&mut packet).map_err(io)?;
        ensure(n > 0, "disconnected before COMMIT reply")?;
        let mut bytes = packet.get(..n).ok_or("invalid peek length")?;
        if let Ok(reply) = transport::record(&mut bytes) {
            ensure(bytes.is_empty(), "unexpected data after COMMIT reply")?;
            return Ok(reply);
        }
        ensure(
            n < packet.len() && start.elapsed() < timeout,
            "incomplete COMMIT reply",
        )?;
        std::thread::sleep(Duration::from_millis(1));
    }
}

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    log: &mut impl Write,
    reconnect: impl FnOnce() -> Result<TcpStream>,
) -> Result<()> {
    let mut t = Trace::new(
        Channel::Live {
            stream: &mut stream,
            capture: &mut capture,
        },
        nonce,
        "uncached".into(),
    );
    let (client, owner, dir) = t.setup()?;
    let file = t.open(&dir, client, &owner, "data", false, None)?;
    // PUTFH here would move the replay error to PUTFH. OPEN in the
    // previous compound leaves no current handle in this one.
    let mut req = t.sequence("uncached COMMIT without FH", 3, false)?;
    req.args.words(&[5, 0, 37, 601, 10]);
    let xid = t.number(&mut req, false)?;
    let Channel::Live { stream, capture } = &mut t.channel else {
        return Err("uncached COMMIT requires a live connection".into());
    };
    let io = |e: std::io::Error| e.to_string();
    let addr = stream.peer_addr().map_err(io)?;
    let old = stream.local_addr().map_err(io)?.port();
    transport::write_frame(*capture, &req.args.0, 0)?;
    transport::send_call(stream, &req.args.0)?;
    let observed = observe_reply(stream)?;
    transport::write_frame(*capture, &observed, 0)?;
    stream.shutdown(Shutdown::Both).map_err(io)?;
    **stream = reconnect()?;
    let new = stream.local_addr().map_err(io)?.port();
    ensure(
        old != new && stream.peer_addr().map_err(io)? == addr,
        "invalid COMMIT reconnect",
    )?;
    let retry = t.exchange(&mut req, true)?;

    // Decode the withheld reply only after retrying. Linux may preserve
    // the original error even when caching was not requested.
    let mut original = Xdr(&observed);
    original.expect("original XID", xid)?;
    let mut header = Xdr(&retry);
    header.take(20)?; // RPC reply after XID, checked in response below.
    let status = header.word()?;
    ensure(
        status == 10068 || (peer == Peer::Linux && status == 10020),
        "unexpected uncached COMMIT status",
    )?;
    for (reply, code) in [(original.0, 10020), (retry.as_slice(), status)] {
        let mut result = Xdr(t.response(reply, &req, code, 2)?);
        result.expect("COMMIT", 5)?;
        result.expect("COMMIT status", code)?;
        result.end()?;
    }
    //= rfc8881.txt#section-2.10.6.1.3
    //= type=test
    //# Whether or not the requester requests the reply to be cached has no effect on
    //# the slot processing.
    t.close(&file, false)?;
    writeln!(
        log,
        "UNCACHED ports={old},{new} original=10020 retry={status} next={}",
        t.sequence
    )
    .map_err(io)?;
    t.destroy(client)
}
