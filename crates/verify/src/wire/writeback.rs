//! COMMIT after a writeback error observed by a different file description.
use super::*;

pub(crate) fn anonymous_write(
    stream: &mut TcpStream,
    capture: &mut impl Write,
    nonce: u64,
) -> Result<()> {
    let mut trace = Trace::new(Channel::Live { stream, capture }, nonce, "held".into());
    let (client, _, dir) = trace.setup()?;
    let file = Open {
        state: [0; 16],
        handle: trace.resolve(Some(&dir), "data")?,
    };
    trace.write_payload(&file, 0, 2, &[0x74; BLOCK])?;
    trace.destroy(client)
}

pub(crate) fn neighbor(stream: &mut TcpStream, capture: &mut impl Write, nonce: u64) -> Result<()> {
    let mut trace = Trace::new(Channel::Live { stream, capture }, nonce, "neighbor".into());
    let (client, owner, dir) = trace.setup()?;
    let file = trace.open(&dir, client, &owner, "item", false, None)?;
    trace.read(&file, 0, 31, Some(&[b'x'; 31]))?;
    trace.close(&file, false)?;
    trace.destroy(client)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Commit {
    Error(u32),
    SameVerifier,
    NewVerifier,
}

impl Trace<'_> {
    fn delayed_commit(&mut self, handle: &[u8]) -> Result<Commit> {
        let mut req = self.sequence("COMMIT after writeback", 3, true)?;
        req.args.putfh(handle)?;
        req.args.words(&[5, 0, 0, 0]);
        let reply = self.exchange(&mut req, false)?;
        let status = Xdr(reply.get(20..).ok_or("missing status")?).word()?;
        let body = self.response(&reply, &req, status, 3)?;
        let mut res = Xdr(body);
        res.op(22)?;
        res.expect("COMMIT", 5)?;
        res.expect("COMMIT status", status)?;
        let outcome = if status != 0 {
            Commit::Error(status)
        } else if Some(res.quad()?) == self.verifier {
            Commit::SameVerifier
        } else {
            Commit::NewVerifier
        };
        res.end()?;
        let repeat = self.exchange(&mut req, true)?;
        ensure(
            self.response(&repeat, &req, status, 3)? == body,
            "COMMIT retry changed result",
        )?;
        Ok(outcome)
    }

    fn expect_write_error(&mut self, handle: &[u8]) -> Result<()> {
        let mut req = self.sequence("WRITE to fenced export", 3, true)?;
        req.args.putfh(handle)?;
        req.args.words(&[38, 0, 0, 0, 0]);
        req.args.quad(4096);
        req.args.words(&[2]);
        req.args.opaque(b"next")?;
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, 5, 3)?);
        res.op(22)?;
        res.expect("WRITE", 38)?;
        res.expect("WRITE status", 5)?;
        res.end()
    }
}

pub(crate) fn exercise(
    stream: &mut TcpStream,
    capture: &mut impl Write,
    nonce: u64,
    close: bool,
    candidate: bool,
    inject: impl FnOnce() -> Result<()>,
) -> Result<[Commit; 2]> {
    let mut trace = Trace::new(Channel::Live { stream, capture }, nonce, "writeback".into());
    let (client, owner, dir) = trace.setup()?;
    let file = trace.open(&dir, client, &owner, "data", false, None)?;
    let payload = [0x4d; BLOCK];
    ensure(
        trace.write_payload(&file, 0, 1, &payload)? == 0,
        "test needs actual UNSTABLE result",
    )?;
    trace.update(0, &payload)?;
    trace.read(&file, 0, BLOCK, None)?;
    if close {
        trace.close(&file, false)?;
    }
    inject()?;
    let outcomes = [
        trace.delayed_commit(&file.handle)?,
        trace.delayed_commit(&file.handle)?,
    ];
    if candidate && outcomes == [Commit::Error(5), Commit::Error(5)] {
        trace.expect_write_error(&file.handle)?;
    }
    Ok(outcomes)
}
