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
        let mut req = self.commit_request(handle, 0, 0)?;
        let reply = self.exchange(&mut req, false)?;
        let status = Xdr(reply.get(20..).ok_or("missing status")?).word()?;
        let completed = if status == 0 { 4 } else { 3 };
        let body = self.response(&reply, &req, status, completed)?;
        let mut res = Xdr(body);
        res.op(22)?;
        res.expect("COMMIT", 5)?;
        res.expect("COMMIT status", status)?;
        let outcome = if status != 0 {
            res.end()?;
            Commit::Error(status)
        } else {
            let same = Some(res.quad()?) == self.verifier;
            self.handle(res, Some(handle))?;
            if same {
                Commit::SameVerifier
            } else {
                Commit::NewVerifier
            }
        };
        let repeat = self.exchange(&mut req, true)?;
        ensure(
            self.response(&repeat, &req, status, completed)? == body,
            "COMMIT retry changed result",
        )?;
        Ok(outcome)
    }

    fn expect_write_error(&mut self, handle: &[u8]) -> Result<()> {
        let mut req = self.sequence("WRITE to fenced export", 4, true)?;
        req.args.putfh(handle)?;
        req.args.words(&[38, 0, 0, 0, 0]);
        req.args.quad(4096);
        req.args.words(&[2]);
        req.args.opaque(b"next")?;
        req.args.words(&[10]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, 5, 3)?);
        res.op(22)?;
        res.expect("WRITE", 38)?;
        res.expect("WRITE status", 5)?;
        res.end()
    }
}

fn open_data<'a>(
    stream: &'a mut TcpStream,
    capture: &'a mut dyn Write,
    nonce: u64,
) -> Result<(Trace<'a>, Open)> {
    let mut trace = Trace::new(Channel::Live { stream, capture }, nonce, "writeback".into());
    trace.check_replays = false;
    let (client, owner, dir) = trace.setup()?;
    let file = trace.open(&dir, client, &owner, "data", false, None)?;
    Ok((trace, file))
}

pub(crate) struct Original {
    nonce: u64,
    session: Id,
    handle: Vec<u8>,
    verifier: u64,
}

impl Original {
    pub(crate) fn reattached(self, stream: &mut TcpStream, capture: &mut impl Write) -> Result<()> {
        let (mut trace, file) = open_data(stream, capture, self.nonce)?;
        ensure(trace.session != self.session, "reattachment reused session")?;
        ensure(
            file.handle == self.handle,
            "reattachment changed filehandle",
        )?;
        // Compare both COMMIT replies with the original primary WRITE.
        // No WRITE is sent on the new session before reading the lost
        // block and the block targeted by the refused stable WRITE.
        trace.verifier = Some(self.verifier);
        ensure(
            trace.delayed_commit(&file.handle)? == Commit::NewVerifier,
            "reattached COMMIT did not succeed with a new verifier",
        )?;
        trace.read(&file, 0, 2 * BLOCK, None)
    }
}

pub(crate) fn exercise(
    stream: &mut TcpStream,
    healthy: Option<&mut TcpStream>,
    capture: &std::fs::File,
    nonce: u64,
    close: bool,
    inject: impl FnOnce() -> Result<()>,
) -> Result<([Commit; 2], Original)> {
    // Append both streams to one file in issue order.
    let (mut primary, mut other) = (capture, capture);
    let (mut trace, file) = open_data(stream, &mut primary, nonce)?;
    // Keep the second session and open alive across the writeback failure.
    let neighbor = healthy
        .map(|socket| open_data(socket, &mut other, !nonce))
        .transpose()?;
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
    let first = trace.delayed_commit(&file.handle)?;
    let candidate = neighbor.is_some();
    if let Some((mut peer, data)) = neighbor {
        ensure(
            peer.session != trace.session && file.handle != data.handle,
            "aliased writeback exports",
        )?;
        let mut bytes = [0x72; BLOCK];
        bytes[..8].copy_from_slice(&(!nonce).to_be_bytes());
        ensure(
            peer.write_payload(&data, 0, 1, &bytes)? == 0,
            "neighbor WRITE not unstable",
        )?;
        peer.commit_range(
            &data.handle,
            0,
            0,
            peer.verifier.ok_or("missing neighbor verifier")?,
        )?;
        peer.update(0, &bytes)?;
        peer.read(&data, 0, BLOCK, None)?;
    }
    let outcomes = [first, trace.delayed_commit(&file.handle)?];
    if candidate && outcomes == [Commit::Error(5), Commit::Error(5)] {
        trace.expect_write_error(&file.handle)?;
    }
    let original = Original {
        nonce,
        session: trace.session,
        handle: file.handle,
        verifier: trace.verifier.ok_or("missing primary WRITE verifier")?,
    };
    Ok((outcomes, original))
}
