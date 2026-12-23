//! Independent operation-level expectations for live fixtures.
use super::*;

mod attributes;
mod commit;
#[cfg(test)]
pub(crate) mod commit_access;
mod declines;
pub(crate) mod delegation;
mod exclusive;
#[cfg(test)]
pub(crate) use exclusive::orders;
mod layouts;
mod links;
pub(crate) mod lock_retirement;
mod namespace;
#[cfg(test)]
pub(crate) use namespace::{devices, moves, owners};
mod optional;
mod resize;
#[cfg(test)]
#[path = "../../../../verify/fixtures/share_spec.rs"]
mod share_spec;
#[cfg(test)]
pub(crate) mod shares;
mod special;
mod times;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Peer {
    Linux,
    GlideNfs,
}

pub(crate) enum Backing<'a> {
    Local(&'a std::path::Path),
    Guest(&'a mut dyn FnMut(&str) -> Result<()>),
}

impl Backing<'_> {
    /// Whether `peer` lets the file's owner retry an exclusive create whatever
    /// the mode now says (design: real file owners, section 4.3). Linux nfsd
    /// does, and so does the server as it ships, which is what a guest runs.
    /// The unconfined fixture, on a local tree, answers ACCESS.
    fn owner_retries(&self, peer: Peer) -> bool {
        peer == Peer::Linux || matches!(self, Self::Guest(_))
    }
}

pub(crate) fn conformance(
    mut clients: [(TcpStream, impl Write); 2],
    nonce: u64,
    peer: Peer,
    backing: Backing<'_>,
    log: &mut impl Write,
) -> Result<Option<String>> {
    let [(stream, capture), (other, witness)] = &mut clients;
    let mut observer = Trace::new(
        Channel::Live {
            stream: other,
            capture: witness,
        },
        nonce ^ 3,
        "guard-observer".into(),
    );
    if peer == Peer::GlideNfs {
        let mut pending = Trace::new(
            Channel::Live { stream, capture },
            nonce ^ 2,
            "pending".into(),
        );
        pending
            .pending_after_bad_xdr(log)
            .map_err(|e| format!("pending client {}: {e}", pending.step))?;
    }
    let mut trace = Trace::new(Channel::Live { stream, capture }, nonce, "ops".into());
    let finding = trace
        .conditions(peer, &mut observer, backing, log)
        .map_err(|e| format!("{}: {e}", trace.step))?;
    let mut small = Trace::new(trace.channel, nonce ^ 1, "overflow".into());
    small
        .overflow_rename(log)
        .map_err(|e| format!("overflow {}: {e}", small.step))?;
    small
        .sessionless_commit(log)
        .map_err(|e| format!("{}: {e}", small.step))?;
    Ok(finding)
}

impl Trace<'_> {
    // The old server already reported BADXDR. Only confirming the original
    // client distinguishes a clean rejection from a late decode error.
    fn pending_after_bad_xdr(&mut self, log: &mut impl Write) -> Result<()> {
        let (client, first, owner, _) = self.identify_with_flags()?;
        let mut req = Request::new("EXCHANGE_ID with trailing word", 1)?;
        req.args.words(&[42]);
        req.args.quad(!self.report.nonce);
        req.args.opaque(owner.as_bytes())?;
        req.args.words(&[0, 0, 0, 99]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, 10036, 1)?);
        res.expect("EXCHANGE_ID", 42)?;
        res.expect("trailing word", 10036)?;
        res.end()?;
        self.confirm(client, first, 4096)?;
        self.destroy(client)?;
        writeln!(
            log,
            "EXCHANGE_ID trailing word returned BADXDR, pending client confirmed and retired"
        )
        .map_err(|e| e.to_string())
    }

    // RFC 8881 §18.35.3 requires integrity or privacy for either protected
    // mode. Keep the pending owner and change its verifier. If either
    // rejection replaced the client, the following CREATE_SESSION will fail.
    fn unsigned_protection(&mut self, peer: Peer, owner: &str, log: &mut impl Write) -> Result<()> {
        for how in [1, 2] {
            let mut req = Request::new("unsigned EXCHANGE_ID", 1)?;
            req.args.words(&[42]);
            req.args.quad(!self.report.nonce);
            req.args.opaque(owner.as_bytes())?;
            req.args.words(&[0, how, 2, 0, 0x0200_1b00, 1, 16]);
            if how == 2 {
                // One standard OID per list, without EID50's extra invalid OID.
                req.args.words(&[1]);
                req.args
                    .opaque(&[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1])?;
                req.args.words(&[1]);
                req.args
                    .opaque(&[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 42])?;
                req.args.words(&[4, 2]);
            }
            req.args.words(&[0]);
            let status = match (peer, how) {
                (Peer::Linux, 2) => 10079,
                _ => 22,
            };
            let reply = self.exchange(&mut req, false)?;
            let mut res = Xdr(self.response(&reply, &req, status, 1)?);
            res.expect("EXCHANGE_ID", 42)?;
            res.expect("unsigned protection", status)?;
            res.end()?;
            writeln!(
                log,
                "AUTH_SYS EXCHANGE_ID mode {how} rejected with {status}"
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn conditions(
        &mut self,
        peer: Peer,
        observer: &mut Trace<'_>,
        mut witness: Backing<'_>,
        log: &mut impl Write,
    ) -> Result<Option<String>> {
        let (client, first, owner, flags) = self.identify_with_flags()?;
        peer.check_role(flags, log)?;
        self.unsigned_protection(peer, &owner, log)?;
        let dir = self.confirm(client, first, 4096)?;
        let item = self.resolve(Some(&dir), "item")?;
        let backing = match &witness {
            Backing::Local(path) => Some(*path),
            Backing::Guest(_) => None,
        };
        self.time_updates(&item, backing, log)?;
        self.namespace(peer, &dir, &item, log)?;
        let conflicts = self.rename_conflicts(peer, &dir, &item, log)?;
        self.attributes(peer, &dir, &item, log)?;
        self.access_rights(&dir, &item, client, log)?;
        let (other, _, parent) = observer.setup()?;
        ensure(
            client != other && self.session != observer.session && parent == dir,
            "observer must be a second client of the same directory",
        )?;
        self.commit_before_create(observer, &dir, &mut witness, log)?;
        self.guarded_updates(observer, client, &dir, &item, backing, log)?;
        self.exclusive_permissions(peer, &dir, client, observer, &mut witness, log)?;
        let finding = self.hard_links(peer, &dir, &item, backing, log)?;
        self.special_modes(peer, &dir, backing, log)?;
        let modes = self.sticky_modes(peer, &dir, client, &owner, backing, log)?;
        self.declines(peer, &dir, &item, client, log)?;
        // RFC 8881 §§18.15 and 18.31. A successful comparison must preserve
        // current FH. On failure the final GETFH must be absent.
        for (name, attrs, verify, nverify) in [
            ("type+size equal", &[1, 0x12, 12, 1, 0, 31][..], 0, 10009),
            ("size differs", &[1, 0x12, 12, 1, 0, 32], 10027, 0),
            ("type differs", &[1, 0x12, 12, 2, 0, 31], 10027, 0),
            ("rdattr_error", &[1, 1 << 11, 4, 0], 22, 22),
            ("time_access_set", &[2, 0, 1 << 16, 4, 0], 22, 22),
            ("time_modify_set", &[2, 0, 1 << 22, 4, 0], 22, 22),
            ("padded type", &[5, 2, 0, 0, 0, 0, 4, 1], 0, 10009),
        ] {
            for (op, status) in [(37, verify), (17, nverify)] {
                let label = format!("op {op} {name}");
                self.predicate(&label, &item, op, attrs, status)?;
                writeln!(log, "{label} status={status}").map_err(|e| e.to_string())?;
            }
        }
        self.state_changes(&dir, client, &owner, &item)?;
        self.resize_cases(peer, &dir, client, &owner, backing, log)?;
        let file = self.open(&dir, client, &owner, "data", false, None)?;
        self.operation_support(peer, &dir, &file, log)?;
        self.layouts(peer, &dir, &file, log)?;
        self.commit_cases(observer, &dir, &item, &file, log)?;
        observer.destroy(other)?;
        // The second client can only observe this RENAME once the preceding
        // COMMIT and GETFH have succeeded. Preserve the dirty file for READ.
        let payload = [0x79; BLOCK];
        ensure(
            self.write_payload(&file, 0, 1, &payload)? == 0,
            "need unstable WRITE",
        )?;
        self.update(0, &payload)?;
        self.last_change = Some(self.object_change(&dir)?);
        self.lost_rename(
            &dir,
            &item,
            rename::Scenario::AfterCommit(&file.handle),
            log,
        )?;
        self.read(&file, 0, BLOCK, None)?;
        self.file_changes(&dir, &file)?;
        self.close(&file, false)?;
        self.commit_current_stateid(&dir, client, &file.handle)?;
        self.commit_before_lookup(&file.handle)?;
        writeln!(
            log,
            "32 rapid overwrites, contents and GETATTR/READDIR change matched"
        )
        .map_err(|e| e.to_string())?;
        let exclusion = self.exclusive_creates(peer, &dir, client, &owner, witness, log)?;
        writeln!(log, "OPEN upgrade, OPEN_DOWNGRADE, TEST_STATEID and CLOSE")
            .map_err(|e| e.to_string())?;
        self.lost_rename(&dir, &item, rename::Scenario::Plain, log)?;
        let issues = [conflicts.as_deref(), finding, modes, exclusion.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        Ok((!issues.is_empty()).then(|| issues.join(". ")))
    }

    fn predicate(
        &mut self,
        label: &str,
        fh: &[u8],
        op: u32,
        attrs: &[u32],
        status: u32,
    ) -> Result<()> {
        let mut req = self.sequence(label, 4, true)?;
        req.args.putfh(fh)?;
        req.args.words(&[op]);
        req.args.words(attrs);
        req.args.words(&[10]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, status, if status == 0 { 4 } else { 3 })?);
        res.op(22)?;
        res.expect("opcode", op)?;
        res.expect("operation status", status)?;
        if status == 0 {
            self.handle(res, Some(fh))?;
        } else {
            res.end()?;
        }
        Ok(())
    }

    // RFC 8881 §18.1.3. Both fixtures map the caller to the owner.
    // Reuse the handle through permission changes to catch stale grants.
    fn access_rights(
        &mut self,
        dir: &[u8],
        item: &[u8],
        client: u64,
        log: &mut impl Write,
    ) -> Result<()> {
        self.access_mask(dir, 63, 31, 31, log)?;
        let mut req = self.sequence("invalid ACCESS flag", 4, false)?;
        req.args.putfh(item)?;
        req.args.words(&[3, 1 << 31, 10]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, 22, 3)?);
        res.op(22)?;
        res.expect("ACCESS", 3)?;
        res.expect("INVAL", 22)?;
        res.end()?;
        for (mode, granted) in [(0o400, 1), (0o700, 45), (0, 0), (0o600, 13)] {
            let mut req = self.sequence("SETATTR and read back mode", 4, true)?;
            req.args.putfh(item)?;
            req.args
                .words(&[34, 0, 0, 0, 0, 2, 0, 2, 4, mode, 9, 2, 0, 2]);
            let reply = self.rpc(req)?;
            let mut res = Xdr(&reply);
            res.op(22)?;
            for op in [34, 9] {
                res.op(op)?;
                res.expect("mode bitmap length", 2)?;
                res.expect("mode low bits", 0)?;
                res.expect("mode high bits", 2)?;
            }
            res.expect("mode length", 4)?;
            res.expect("mode", mode)?;
            res.end()?;
            writeln!(log, "owner mode={mode:o}").map_err(|e| e.to_string())?;
            self.access_mask(item, 63, 45, granted, log)?;
            for request in [0, 1, 2, 4, 8, 16, 32] {
                self.access_mask(item, request, request & 45, request & granted, log)?;
            }
            if mode == 0o400 {
                // Verify the operation as well as the advisory mask. No prior
                // open, delegation or share reservation may supply access.
                let mut read = self.sequence("read-only READ", 3, false)?;
                read.args.putfh(item)?;
                read.args.words(&[25, 0, 0, 0, 0, 0, 0, 31]);
                let reply = self.rpc(read)?;
                let mut res = Xdr(&reply);
                res.op(22)?;
                res.op(25)?;
                ensure(
                    res.boolean()? && res.opaque(31)? == [b'x'; 31],
                    "read-only READ",
                )?;
                res.end()?;
                let mut write = self.sequence("read-only OPEN for write", 4, true)?;
                write.args.putfh(dir)?;
                write.args.words(&[18, 0, 2, 0]);
                write.args.quad(client);
                write.args.opaque(b"read-only-check")?;
                write.args.words(&[0, 0]);
                write.args.opaque(b"item")?;
                write.args.words(&[10]);
                let reply = self.exchange(&mut write, false)?;
                let mut res = Xdr(self.response(&reply, &write, 13, 3)?);
                res.op(22)?;
                res.expect("OPEN", 18)?;
                res.expect("ACCESS", 13)?;
                res.end()?;
                writeln!(log, "READ succeeded, write OPEN denied").map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    fn access_mask(
        &mut self,
        handle: &[u8],
        request: u32,
        supported: u32,
        granted: u32,
        log: &mut impl Write,
    ) -> Result<()> {
        let mut req = self.sequence("ACCESS GETFH", 4, false)?;
        req.args.putfh(handle)?;
        req.args.words(&[3, request, 10]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(3)?;
        let actual = (res.word()?, res.word()?);
        writeln!(log, "ACCESS {request} returned {actual:?}").map_err(|e| e.to_string())?;
        ensure(
            actual == (supported, granted),
            "unexpected supported or granted rights",
        )?;
        self.handle(res, Some(handle))?;
        Ok(())
    }

    // RFC 8881 §5.8.1.4. A timestamp alone may repeat for different
    // data. Keep size fixed and verify the bytes before judging the value.
    fn file_changes(&mut self, dir: &[u8], file: &Open) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        seen.insert(self.object_change(&file.handle)?);
        for value in (1..=31).chain([0]) {
            let block = [value; BLOCK];
            self.write_payload(file, 0, 1, &block)?;
            self.update(0, &block)?;
            self.read(file, 0, BLOCK, None)?;
            let change = self.object_change(&file.handle)?;
            ensure(seen.insert(change), "same-size overwrite reused change")?;
            self.check_listed_change(dir, b"data", change)?;
        }
        self.commit(file)
    }

    fn check_listed_change(&mut self, dir: &[u8], target: &[u8], expected: u64) -> Result<()> {
        let mut req = self.sequence("READDIR change without filehandle", 3, false)?;
        req.args.putfh(dir)?;
        req.args.words(&[26, 0, 0, 0, 0, 2048, 4096, 1, 1 << 3]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(26)?;
        res.quad()?;
        let mut found = false;
        while res.boolean()? {
            res.quad()?;
            let name = res.opaque(255)?;
            res.expect("bitmap length", 1)?;
            res.expect("change bitmap", 1 << 3)?;
            res.expect("change width", 8)?;
            let change = res.quad()?;
            if name == target {
                ensure(
                    !found && expected == change,
                    "READDIR disagrees with GETATTR change",
                )?;
                found = true;
            }
        }
        ensure(found && res.boolean()?, "incomplete fixture enumeration")?;
        res.end()
    }

    fn state_changes(&mut self, dir: &[u8], client: u64, owner: &str, item: &[u8]) -> Result<()> {
        let mut state = [0; 16];
        for access in [1, 2] {
            let mut req = self.sequence("OPEN item", 4, true)?;
            req.args.putfh(dir)?;
            req.args.words(&[18, 0, access, 0]);
            req.args.quad(client);
            req.args.opaque(owner.as_bytes())?;
            req.args.words(&[0, 0]);
            req.args.opaque(b"item")?;
            req.args.words(&[10]);
            let reply = self.rpc(req)?;
            let mut res = Xdr(&reply);
            res.op(22)?;
            res.op(18)?;
            let next: Id = res.fixed()?;
            ensure(
                access == 1 || next.get(4..) == state.get(4..),
                "upgrade replaced state identity",
            )?;
            Xdr(&next).expect("open seqid", access)?;
            state = next;
            self.change(&mut res, false)?;
            res.word()?;
            let n = res.word()?;
            ensure(n <= 4, "attrset too large")?;
            for _ in 0..n {
                res.expect("empty attrset", 0)?;
            }
            res.expect("no delegation", 0)?;
            self.handle(res, Some(item))?;
        }
        self.test_ids(&state, &[0, 0, 10025, 10025])?;
        let mut req = self.sequence("OPEN_DOWNGRADE to read", 4, true)?;
        req.args.putfh(item)?;
        req.args.words(&[21]);
        req.args.0.extend_from_slice(&state);
        req.args.words(&[0, 1, 0, 10]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(21)?;
        let next: Id = res.fixed()?;
        Xdr(&next).expect("downgrade seqid", 3)?;
        ensure(
            next.get(4..) == state.get(4..),
            "downgrade replaced state identity",
        )?;
        self.handle(res, Some(item))?;
        self.test_ids(&next, &[0, 0, 10025, 10025])?;
        self.reject_size("SETATTR on read-only OPEN", item, &next, 0, 10038)?;
        self.close(
            &Open {
                state: next,
                handle: item.to_vec(),
            },
            false,
        )?;
        self.test_ids(&next, &[10025; 4])
    }

    fn test_ids(&mut self, id: &Id, expected: &[u32]) -> Result<()> {
        let mut req = self.sequence("TEST_STATEID", 3, true)?;
        req.args.words(&[55, 4]);
        req.args.0.extend_from_slice(id);
        req.args.words(&[0]);
        req.args
            .0
            .extend_from_slice(id.get(4..).ok_or("short stateid")?);
        req.args.0.extend_from_slice(&[0; 16]);
        req.args.0.extend_from_slice(&[0xff; 16]);
        req.args.words(&[24]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(55)?;
        res.expect("status count", size(expected.len())?)?;
        for &status in expected {
            res.expect("stateid status", status)?;
        }
        res.op(24)?;
        res.end()
    }
}
