//! RFC 8881 §18.3. Observe range requests, current FH and the write
//! verifier. Only a separate storage cut can establish persistence.
use super::*;

enum Target<'a> {
    Missing,
    Directory(&'a [u8]),
    Root,
}

impl Trace<'_> {
    fn commit_success(&mut self, body: &[u8], handle: &[u8], verifier: u64) -> Result<()> {
        let mut result = Xdr(body);
        result.op(22)?;
        result.op(5)?;
        //= rfc8881.txt#section-18.3.2
        //= type=test
        //# struct COMMIT4resok {
        //#     verifier4 writeverf;
        //# };
        ensure(result.quad()? == verifier, "COMMIT verifier changed")?;
        //= rfc8881.txt#section-18.3.3
        //= type=test
        //# On success, the current filehandle retains its value.
        self.handle(result, Some(handle))?;
        Ok(())
    }

    fn commit_range(
        &mut self,
        handle: &[u8],
        offset: u64,
        count: u32,
        verifier: u64,
    ) -> Result<()> {
        let mut req = self.sequence(&format!("COMMIT {offset}+{count} GETFH"), 4, true)?;
        req.replay = true;
        req.args.putfh(handle)?;
        req.args.words(&[5]);
        req.args.quad(offset);
        req.args.words(&[count, 10]);
        let body = self.rpc(req)?;
        self.commit_success(&body, handle, verifier)
    }

    fn reject_commit(&mut self, target: Target<'_>) -> Result<()> {
        let (label, op, status) = match target {
            Target::Missing => ("COMMIT without FH", None, 10020),
            Target::Directory(_) => ("COMMIT directory", Some(22), 21),
            Target::Root => ("COMMIT root", Some(24), 21),
        };
        let count = if op.is_some() { 4 } else { 3 };
        let mut req = self.sequence(label, count, true)?;
        match target {
            Target::Missing => {}
            Target::Directory(handle) => req.args.putfh(handle)?,
            Target::Root => req.args.words(&[24]),
        }
        req.args.words(&[5, 0, 0, 0, 10]);
        let reply = self.exchange(&mut req, false)?;
        let body = self.response(&reply, &req, status, count - 1)?;
        let mut result = Xdr(body);
        if let Some(code) = op {
            result.op(code)?;
        }
        result.expect("COMMIT", 5)?;
        result.expect("COMMIT status", status)?;
        result.end()?;
        let retry = self.exchange(&mut req, true)?;
        ensure(
            self.response(&retry, &req, status, count - 1)? == body,
            "COMMIT error changed on retry",
        )
    }

    pub(super) fn commit_cases(
        &mut self,
        observer: &mut Trace<'_>,
        dir: &[u8],
        item: &[u8],
        file: &Open,
        log: &mut impl Write,
    ) -> Result<()> {
        // Dirty a byte in each requested range before committing it.
        // A valid implementation may also flush bytes outside that range.
        for (start, byte, offset, count) in [
            (0, 0x45, 37, 601),
            (FILE - BLOCK, 0xab, 4097, 0),
            (FILE - BLOCK, 0, 0, 0),
        ] {
            let block = [byte; BLOCK];
            let committed = self.write_payload(file, start, 1, &block)?;
            ensure(
                committed == 0,
                "COMMIT coverage requires an UNSTABLE4 reply",
            )?;
            let verifier = self.verifier.ok_or("missing WRITE verifier")?;
            self.update(start, &block)?;
            observer.commit_range(item, 0, 0, verifier)?;
            observer.commit_range(&file.handle, offset, count, verifier)?;
            self.commit_range(&file.handle, offset, count, verifier)?;
            self.read(file, start, BLOCK, None)?;
            writeln!(log, "COMMIT offset={offset} count={count} after UNSTABLE4 at {start}, observer, repeat, GETFH and replay")
                .map_err(|e| e.to_string())?;
        }
        self.reject_commit(Target::Missing)?;
        self.reject_commit(Target::Directory(dir))?;
        self.reject_commit(Target::Root)?;
        writeln!(
            log,
            "COMMIT stopped before GETFH, missing FH 10020, directory and root 21, replay matched"
        )
        .map_err(|e| e.to_string())
    }
}

#[test]
fn commit_reply_requires_verifier_and_unchanged_handle() -> Result<()> {
    let mut input: &[u8] = &[];
    let mut trace = Trace::new(
        Channel::Replay {
            capture: &mut input,
            pending: None,
        },
        1,
        "commit".into(),
    );
    let mut reply = Call::default();
    reply.words(&[22, 0, 5, 0]);
    reply.quad(0x1234);
    let check =
        |trace: &mut Trace<'_>, reply: &Call| trace.commit_success(&reply.0, b"data", 0x1234);
    assert!(check(&mut trace, &reply).is_err());
    reply.words(&[10, 0]);
    reply.opaque(b"data")?;
    check(&mut trace, &reply)?;
    assert_eq!(
        trace.commit_success(&reply.0, b"item", 0x1234),
        Err("data handle changed".into())
    );
    assert_eq!(
        trace.commit_success(&reply.0, b"data", 0x1235),
        Err("COMMIT verifier changed".into())
    );
    reply.words(&[0]);
    assert_eq!(check(&mut trace, &reply), Err("trailing XDR bytes".into()));
    Ok(())
}
