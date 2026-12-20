//! RFC 8881 §18.3. Observe range requests, current FH and the write
//! verifier. Only a separate storage cut can establish persistence.
use super::*;

pub(super) enum Target<'a> {
    Missing,
    Directory(&'a [u8]),
    Root,
    Symlink(&'a [u8]),
    Fifo(&'a [u8]),
    Socket(&'a [u8]),
    Short(&'a [u8], u32),
}

impl Trace<'_> {
    pub(in crate::wire) fn commit_success(
        &mut self,
        body: &[u8],
        handle: &[u8],
        verifier: u64,
    ) -> Result<()> {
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

    pub(in crate::wire) fn commit_range(
        &mut self,
        handle: &[u8],
        offset: u64,
        count: u32,
        verifier: u64,
    ) -> Result<()> {
        let req = self.commit_request(handle, offset, count)?;
        let body = self.rpc(req)?;
        self.commit_success(&body, handle, verifier)
    }

    pub(in crate::wire) fn commit_request(
        &mut self,
        handle: &[u8],
        offset: u64,
        count: u32,
    ) -> Result<Request> {
        let mut req = self.sequence(&format!("COMMIT {offset}+{count} GETFH"), 4, true)?;
        req.replay = true;
        req.args.putfh(handle)?;
        //= rfc8881.txt#section-18.3.1
        //= type=test
        //# struct COMMIT4args {
        //#     /* CURRENT_FH: file */
        //#     offset4 offset;
        //#     count4 count;
        //# };
        req.args.words(&[5]);
        req.args.quad(offset);
        req.args.words(&[count, 10]);
        Ok(req)
    }

    pub(super) fn reject_commit(&mut self, target: Target<'_>) -> Result<()> {
        let (label, kind, status) = match target {
            Target::Missing => ("COMMIT without FH", None, 10020),
            Target::Directory(_) => ("COMMIT directory", None, 21),
            Target::Root => ("COMMIT root", None, 21),
            Target::Symlink(_) => ("COMMIT symlink", Some(5), 10029),
            Target::Fifo(_) => ("COMMIT FIFO", Some(7), 10083),
            Target::Socket(_) => ("COMMIT socket", Some(6), 10083),
            Target::Short(..) => ("truncated COMMIT", None, 10036),
        };
        let getfh = !matches!(target, Target::Short(..));
        let completed =
            2 + u32::from(!matches!(target, Target::Missing)) + u32::from(kind.is_some());
        let mut req = self.sequence(label, completed + u32::from(getfh), true)?;
        match target {
            Target::Missing => {}
            Target::Root => req.args.words(&[24]),
            Target::Directory(handle)
            | Target::Symlink(handle)
            | Target::Socket(handle)
            | Target::Fifo(handle)
            | Target::Short(handle, _) => req.args.putfh(handle)?,
        }
        if kind.is_some() {
            req.args.words(&[9, 1, 2]); // GETATTR(type)
        }
        if let Target::Short(_, words) = target {
            // A following GETFH would be consumed as part of the arguments.
            req.args.words(&[5]);
            for _ in 0..words {
                req.args.words(&[0]);
            }
        } else {
            req.args.words(&[5, 0, 0, 0, 10]);
        }
        let reply = self.exchange(&mut req, false)?;
        let body = self.response(&reply, &req, status, completed)?;
        let mut result = Xdr(body);
        match target {
            Target::Missing => {}
            Target::Root => result.op(24)?,
            _ => result.op(22)?,
        }
        if let Some(expected) = kind {
            result.op(9)?;
            ensure(optional::bitmap(&mut result)? == 2, "expected type")?;
            result.expect("type size", 4)?;
            result.expect("type", expected)?;
        }
        //= rfc8881.txt#section-18.3.2
        //= type=test
        //# union COMMIT4res switch (nfsstat4 status) {
        //# case NFS4_OK:
        //#     COMMIT4resok resok4;
        //# default:
        //#     void;
        //# };
        result.expect("COMMIT", 5)?;
        result.expect("COMMIT status", status)?;
        //= rfc8881.txt#section-16.2.3
        //= type=test
        //# The server continues this
        //# process until there are no more operations to be executed or until
        //# one of the operations has a status value other than NFS4_OK.
        result.end()?;
        let retry = self.exchange(&mut req, true)?;
        ensure(
            self.response(&retry, &req, status, completed)? == body,
            "COMMIT error changed on retry",
        )
    }

    // RFC 8881 §§16.2.3.1.1, 18.3, 18.27 and 18.28. A directory in
    // either position makes selection of the wrong handle observable.
    fn saved_commit(
        &mut self,
        saved: &[u8],
        current: &[u8],
        dir: &[u8],
        restore_first: bool,
        verifier: u64,
    ) -> Result<()> {
        let target = if restore_first { saved } else { current };
        let status = if target == dir { 21 } else { 0 };
        // Always request GETFH after COMMIT. An error must suppress it.
        let restore_after = !restore_first && status == 0;
        let count = 6 + u32::from(restore_first) + 2 * u32::from(restore_after);
        let mut req = self.sequence("COMMIT with saved handle", count, true)?;
        req.args.putfh(saved)?;
        req.args.words(&[32]);
        req.args.putfh(current)?;
        if restore_first {
            req.args.words(&[31]);
        }
        req.args.words(&[5, 0, 0, 0, 10]);
        if restore_after {
            req.args.words(&[31, 10]);
        }

        let completed = count - u32::from(status != 0);
        let reply = self.exchange(&mut req, false)?;
        let body = self.response(&reply, &req, status, completed)?;
        let mut res = Xdr(body);
        res.op(22)?;
        res.op(32)?;
        res.op(22)?;
        if restore_first {
            res.op(31)?;
        }
        res.expect("COMMIT", 5)?;
        res.expect("COMMIT status", status)?;
        if status == 0 {
            ensure(res.quad()? == verifier, "COMMIT verifier changed")?;
            if restore_after {
                res.op(10)?;
                ensure(res.opaque(128)? == current, "COMMIT changed current handle")?;
                res.op(31)?;
            }
            self.handle(res, Some(saved))?;
        } else {
            res.end()?;
        }
        let retry = self.exchange(&mut req, true)?;
        ensure(
            self.response(&retry, &req, status, completed)? == body,
            "saved-handle COMMIT changed on retry",
        )
    }

    fn reject_write_stability(&mut self, file: &Open, stable: u32) -> Result<()> {
        let mut req = self.sequence(&format!("WRITE invalid stable_how4={stable}"), 4, true)?;
        req.args.putfh(&file.handle)?;
        req.args.words(&[38]);
        req.args.0.extend_from_slice(&file.state);
        req.args.quad(0);
        req.args.words(&[stable]);
        req.args.opaque(&[0x61; BLOCK])?;
        req.args.words(&[10]);
        // RFC 8881 §15.1.1.1 permits RPC rejection by a pre-parsing server.
        // Both fixtures report BADXDR at WRITE and stop before GETFH.
        let reply = self.exchange(&mut req, false)?;
        let body = self.response(&reply, &req, 10036, 3)?;
        let mut result = Xdr(body);
        result.op(22)?;
        result.expect("WRITE", 38)?;
        result.expect("WRITE BADXDR", 10036)?;
        result.end()?;
        // Deliberate duplicate after a reply, a robustness probe only.
        let retry = self.exchange(&mut req, true)?;
        ensure(
            self.response(&retry, &req, 10036, 3)? == body,
            "WRITE error changed on duplicate",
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
        // A zero-length request beyond EOF should preserve size, change and mtime.
        let initial = self.size_attrs(&file.handle)?;
        for stable in 0..=2 {
            let level = self.write_request(file, FILE + 37, stable, false, &[])?;
            ensure(
                self.size_attrs(&file.handle)? == initial,
                "zero-length WRITE changed attributes",
            )?;
            writeln!(log, "WRITE stable={stable} count=0 committed={level}")
                .map_err(|e| e.to_string())?;
        }
        // Require one byte of progress for this readback fixture. Test short
        // writes separately. Restore the original contents before later probes.
        for (stable, byte) in [(0, 0x41), (1, 0x42), (2, 0)] {
            let level = self.write_request(file, 0, stable, false, &[byte])?;
            self.update(0, &[byte])?;
            self.read(file, 0, BLOCK, None)?;
            writeln!(log, "WRITE stable={stable} count=1 committed={level}")
                .map_err(|e| e.to_string())?;
        }
        self.read(file, 0, BLOCK, None)?;
        let before = self.size_attrs(&file.handle)?;
        for stable in [3, u32::MAX] {
            self.reject_write_stability(file, stable)?;
            self.read(file, 0, BLOCK, None)?;
            ensure(
                self.size_attrs(&file.handle)? == before,
                "invalid WRITE changed file attributes",
            )?;
            writeln!(log, "WRITE stable_how4={stable} BADXDR, robustness duplicate, bytes and attributes unchanged")
                .map_err(|e| e.to_string())?;
        }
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
        let verifier = self.verifier.ok_or("missing WRITE verifier")?;
        // RFC 8881 §3. The final all-ones request is a fixture-specific
        // robustness observation beyond the maximum regular-file offset.
        const MAX_FILE_OFFSET: u64 = u64::MAX - 1;
        for (offset, count) in [
            (MAX_FILE_OFFSET, 1),
            (MAX_FILE_OFFSET, 0),
            (0, u32::MAX),
            (u64::MAX, u32::MAX),
        ] {
            self.commit_range(&file.handle, offset, count, verifier)?;
        }
        // Both fixtures return operation-level BADXDR. §15.1.1.1 also
        // permits RPC-level rejection by a server that pre-parses the call.
        for words in 0..3 {
            self.reject_commit(Target::Short(&file.handle, words))?;
        }
        self.reject_commit(Target::Missing)?;
        self.reject_commit(Target::Directory(dir))?;
        self.reject_commit(Target::Root)?;
        let data = file.handle.as_slice();
        ensure(
            data != item && data != dir && item != dir,
            "aliased COMMIT handles",
        )?;
        ensure(
            self.limits.ops >= 8,
            "insufficient operations for saved COMMIT",
        )?;
        let handles = [data, item, dir];
        for restore_first in [false, true] {
            for saved in handles {
                for current in handles {
                    if saved != current {
                        self.saved_commit(saved, current, dir, restore_first, verifier)?;
                    }
                }
            }
        }
        writeln!(log, "COMMIT with six distinct ordered handle pairs, before and after RESTOREFH, replay matched")
            .map_err(|e| e.to_string())?;
        writeln!(
            log,
            "COMMIT boundary ranges, short arguments 10036, missing FH 10020, directory and root 21, replay matched"
        )
        .map_err(|e| e.to_string())
    }

    // RFC 8881 §16.2.3.1.2. Neither GETFH nor COMMIT sets a new
    // filehandle or returns a stateid. CLOSE must still use OPEN's state.
    pub(super) fn commit_current_stateid(
        &mut self,
        dir: &[u8],
        client: u64,
        data: &[u8],
    ) -> Result<()> {
        ensure(
            self.limits.ops >= 6,
            "insufficient operations for current stateid",
        )?;
        let mut req = self.sequence("OPEN GETFH COMMIT CLOSE current stateid", 6, true)?;
        req.args.putfh(dir)?;
        req.args.words(&[18, 0, 3, 0]);
        req.args.quad(client);
        req.args.opaque(b"commit-current")?;
        req.args.words(&[0, 0]); // NOCREATE, CLAIM_NULL
        req.args.opaque(b"data")?;
        req.args.words(&[10, 5, 0, 0, 0]);
        //= rfc8881.txt#section-16.2.3.1.2
        //= type=test
        //# The current stateid may only be changed by an
        //# operation that modifies the current filehandle or returns a stateid.
        req.args.words(&[4, 0, 1, 0, 0, 0]);

        let reply = self.rpc(req)?;
        // Successful COMMIT and CLOSE results have fixed widths including their
        // operation numbers and statuses (16 and 24 bytes respectively).
        let (prefix, tail) = reply.split_last_chunk::<40>().ok_or("short COMMIT CLOSE")?;
        let opened = self.open_result(prefix, false, Some(data))?;
        let mut res = Xdr(tail);
        res.op(5)?;
        ensure(
            Some(res.quad()?) == self.verifier,
            "COMMIT verifier changed",
        )?;
        res.op(4)?;
        let seq = res.word()?;
        let other = res.take(12)?;
        ensure(
            (seq == u32::MAX && other == [0; 12])
                || (seq == 2 && Some(other) == opened.state.get(4..)),
            "unrelated CLOSE stateid",
        )?;
        res.end()?;
        self.test_ids(&opened.state, &[10025; 4])
    }

    // RFC 8881 §§16.2.3 and 18.13.4. LOOKUP on the regular file must
    // fail after a successful COMMIT and determine the compound status.
    pub(super) fn commit_before_lookup(&mut self, data: &[u8]) -> Result<()> {
        let mut req = self.sequence("COMMIT then LOOKUP on regular file", 6, true)?;
        req.args.putfh(data)?;
        req.args.words(&[5, 0, 37, 601, 10, 15]);
        req.args.opaque(b"child")?;
        req.args.words(&[10]);

        let reply = self.exchange(&mut req, false)?;
        //= rfc8881.txt#section-16.2.3
        //= type=test
        //# If the
        //# results array length is non-zero, this status must be equivalent to
        //# the status of the last operation that was executed within the
        //# COMPOUND procedure.
        let body = self.response(&reply, &req, 20, 5)?;
        let mut res = Xdr(body);
        res.op(22)?;
        res.op(5)?;
        ensure(
            Some(res.quad()?) == self.verifier,
            "COMMIT verifier changed",
        )?;
        //= rfc8881.txt#section-16.2.3
        //= type=test
        //# If an operation is executed by the server
        //# and the status of that operation is NFS4_OK, then the next operation
        //# in the COMPOUND procedure is executed.
        res.op(10)?;
        ensure(res.opaque(128)? == data, "COMMIT changed current handle")?;
        res.expect("LOOKUP", 15)?;
        res.expect("LOOKUP on regular file", 20)?;
        res.end()?;
        let retry = self.exchange(&mut req, true)?;
        ensure(
            self.response(&retry, &req, 20, 5)? == body,
            "COMMIT and LOOKUP results changed on retry",
        )
    }

    // RFC 8881 §18.46.3. A first-position COMMIT must fail before
    // checking the missing filehandle, even on a session's connection.
    pub(super) fn sessionless_commit(&mut self, log: &mut impl Write) -> Result<()> {
        for count in [1, 2] {
            let mut req = Request::new("COMMIT without SEQUENCE", count)?;
            req.args.words(&[5, 0, 37, 601]);
            if count == 2 {
                req.args.words(&[10]);
            }
            let reply = self.exchange(&mut req, false)?;
            let mut res = Xdr(self.response(&reply, &req, 10071, 1)?);
            res.expect("COMMIT", 5)?;
            res.expect("OP_NOT_IN_SESSION", 10071)?;
            res.end()?;
        }
        writeln!(
            log,
            "COMMIT alone and before GETFH returned OP_NOT_IN_SESSION (10071)"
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
