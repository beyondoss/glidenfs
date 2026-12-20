//! RFC 8881 §18.3.1. End each RPC record at a different byte of COMMIT4args.
use super::*;

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    log: &mut impl Write,
) -> Result<()> {
    let mut t = Trace::new(
        Channel::Live {
            stream: &mut stream,
            capture: &mut capture,
        },
        nonce,
        "args".into(),
    );
    let (client, owner, dir) = t.setup()?;
    let file = t.open(&dir, client, &owner, "data", false, None)?;
    let mut garbage = Call::default();
    garbage.words(&[1, 0, 0, 0, 4]); // MSG_ACCEPTED, GARBAGE_ARGS
    let mut args = Call::default();
    args.words(&[0x0102_0304, 0x0506_0708, 0x090a_0b0c]);
    for bytes in 0..args.0.len() {
        let mut req = t.sequence("partial COMMIT4args", 3, true)?;
        req.args.putfh(&file.handle)?;
        req.args.words(&[5]);
        req.args
            .0
            .extend_from_slice(args.0.get(..bytes).ok_or("partial argument")?);
        let seq = t.sequence;
        let first = t.exchange(&mut req, false)?;
        let retry = t.exchange(&mut req, true)?;
        let result = if first == garbage.0 {
            ensure(
                peer == Peer::Linux && !bytes.is_multiple_of(4) && retry == first,
                "unexpected RPC argument rejection",
            )?;
            // Neither call reached SEQUENCE.
            t.sequence -= 1;
            "GARBAGE_ARGS"
        } else {
            let body = t.response(&first, &req, 10036, 3)?;
            let mut res = Xdr(body);
            res.op(22)?;
            res.expect("operation", 5)?;
            res.expect("BADXDR", 10036)?;
            res.end()?;
            ensure(
                t.response(&retry, &req, 10036, 3)? == body,
                "BADXDR replay changed",
            )?;
            "BADXDR"
        };
        writeln!(log, "COMMIT bytes={bytes} seq={seq} result={result}")
            .map_err(|e| e.to_string())?;
    }
    let mut req = t.commit_request(&file.handle, 37, 601)?;
    let first = t.exchange(&mut req, false)?;
    let body = t.response(&first, &req, 0, 4)?;
    let mut res = Xdr(body);
    res.op(22)?;
    res.op(5)?;
    res.quad()?;
    t.handle(res, Some(&file.handle))?;
    let retry = t.exchange(&mut req, true)?;
    ensure(
        t.response(&retry, &req, 0, 4)? == body,
        "complete COMMIT replay changed",
    )?;
    writeln!(log, "COMMIT bytes=12 seq={} result=OK", t.sequence).map_err(|e| e.to_string())?;
    t.close(&file, false)?;
    t.destroy(client)
}
