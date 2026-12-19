//! RFC 8881 §§18.30–31. Guard a resize with VERIFY and inspect each effect.
use super::*;
use std::{os::unix::fs::MetadataExt, path::Path};

const NAME: &str = "resize";
const LOW: u32 = (1 << 3) | (1 << 4) | (1 << 20) | (1 << 27);
const HIGH: u32 = (1 << 1) | (1 << 21);

#[derive(Debug, Eq, PartialEq)]
pub(in crate::wire) struct Snapshot {
    change: u64,
    pub(in crate::wire) len: u64,
    pub(in crate::wire) ino: u64,
    max: u64,
    mode: u32,
    pub(in crate::wire) mtime: (i64, u32),
}

impl Snapshot {
    fn read(x: &mut Xdr<'_>) -> Result<Self> {
        x.op(9)?;
        ensure(
            optional::bitmap(x)? == u128::from(LOW) | (u128::from(HIGH) << 32),
            "missing resize attrs",
        )?;
        let mut attrs = Xdr(x.opaque(48)?);
        let snapshot = Self {
            change: attrs.quad()?,
            len: attrs.quad()?,
            ino: attrs.quad()?,
            max: attrs.quad()?,
            mode: attrs.word()?,
            mtime: links::stamp(&mut attrs)?,
        };
        attrs.end()?;
        Ok(snapshot)
    }

    fn check(&self, content: &[u8], mode: u32, backing: Option<&Path>) -> Result<()> {
        ensure(
            self.len == u64::from(size(content.len())?)
                && self.len <= self.max
                && self.mode == mode,
            "incorrect size, maximum or mode",
        )?;
        if let Some(root) = backing {
            let path = root.join(NAME);
            let stat = path.symlink_metadata().map_err(|e| e.to_string())?;
            ensure(
                stat.is_file()
                    && stat.ino() == self.ino
                    && stat.len() == self.len
                    && stat.mode() & 0o7777 == mode
                    && (stat.mtime(), stat.mtime_nsec()) == (self.mtime.0, i64::from(self.mtime.1)),
                "resize backing metadata mismatch",
            )?;
            ensure(
                std::fs::read(path).map_err(|e| e.to_string())? == content,
                "resize backing bytes mismatch",
            )?;
        }
        Ok(())
    }
}

fn setattr(args: &mut Call, state: &Id, len: u64, mode: u32) {
    args.words(&[34]);
    args.0.extend_from_slice(state);
    args.words(&[2, 16, 2, 12]);
    args.quad(len);
    args.words(&[mode]);
}

impl Trace<'_> {
    pub(super) fn reject_size(
        &mut self,
        label: &str,
        handle: &[u8],
        state: &Id,
        len: u64,
        status: u32,
    ) -> Result<()> {
        let before = self.object_change(handle)?;
        let mut req = self.sequence(label, 4, true)?;
        req.args.putfh(handle)?;
        setattr(&mut req.args, state, len, 0o755);
        req.args.words(&[10]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, status, 3)?);
        res.op(22)?;
        res.expect("SETATTR", 34)?;
        res.expect("resize failure", status)?;
        ensure(
            optional::bitmap(&mut res)? == 0,
            "unexpected partial resize",
        )?;
        res.end()?;
        ensure(
            self.object_change(handle)? == before,
            "failed resize changed object",
        )
    }

    pub(in crate::wire) fn size_attrs(&mut self, fh: &[u8]) -> Result<Snapshot> {
        let mut req = self.sequence("GETATTR file size", 4, false)?;
        req.args.putfh(fh)?;
        req.args.words(&[9, 2, LOW, HIGH, 10]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        let attrs = Snapshot::read(&mut res)?;
        self.handle(res, Some(fh))?;
        Ok(attrs)
    }

    fn guarded_resize(
        &mut self,
        file: &Open,
        guard: u64,
        len: usize,
        mode: u32,
    ) -> Result<Snapshot> {
        let mut req = self.sequence("VERIFY change then SETATTR size+mode+mtime", 6, true)?;
        req.replay = true;
        req.args.putfh(&file.handle)?;
        req.args.words(&[37, 1, 8, 8]);
        req.args.quad(guard);
        // Preserve explicit mtime even when truncation would set it to now.
        req.args.words(&[34]);
        req.args.0.extend_from_slice(&file.state);
        req.args.words(&[
            2,
            16,
            2 | (1 << 22),
            28,
            0,
            size(len)?,
            mode,
            1,
            0,
            1234,
            size(len)?,
        ]);
        req.args.words(&[9, 2, LOW, HIGH, 10]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(37)?;
        res.op(34)?;
        ensure(
            optional::bitmap(&mut res)? == 16 | (1 << 33) | (1 << 54),
            "incorrect applied resize bitmap",
        )?;
        let after = Snapshot::read(&mut res)?;
        ensure(
            after.mtime == (1234, size(len)?),
            "resize lost explicit mtime",
        )?;
        self.handle(res, Some(&file.handle))?;
        let mut stale = self.sequence("stale VERIFY must stop before resize", 5, true)?;
        stale.args.putfh(&file.handle)?;
        stale.args.words(&[37, 1, 8, 8]);
        stale.args.quad(guard);
        setattr(&mut stale.args, &file.state, 1, 0o400);
        stale.args.words(&[10]);
        let reply = self.exchange(&mut stale, false)?;
        let mut res = Xdr(self.response(&reply, &stale, 10027, 3)?);
        res.op(22)?;
        res.expect("VERIFY", 37)?;
        res.expect("NOT_SAME", 10027)?;
        res.end()?;
        ensure(
            self.size_attrs(&file.handle)? == after,
            "stale guard or replay changed file",
        )?;
        Ok(after)
    }

    pub(super) fn resize_cases(
        &mut self,
        peer: Peer,
        dir: &[u8],
        client: u64,
        owner: &str,
        backing: Option<&Path>,
        log: &mut impl Write,
    ) -> Result<()> {
        let file = self.open(dir, client, owner, NAME, true, None)?;
        let mut bytes = vec![0xa5; BLOCK];
        self.write_payload(&file, 0, 2, &bytes)?;
        let mut prior = self.size_attrs(&file.handle)?;
        prior.check(&bytes, 0o600, backing)?;
        self.read(&file, 0, bytes.len(), Some(&bytes))?;
        let mut changes = HashSet::from([prior.change]);
        for (len, mode) in [(37, 0o640), (BLOCK + 9, 0o600), (0, 0o640), (BLOCK, 0o600)] {
            let after = self.guarded_resize(&file, prior.change, len, mode)?;
            ensure(
                after.ino == prior.ino && after.max == prior.max && changes.insert(after.change),
                "resize lost identity or reused change",
            )?;
            bytes.resize(len, 0);
            after.check(&bytes, mode, backing)?;
            self.check_listed_change(dir, NAME.as_bytes(), after.change)?;
            self.read(&file, 0, len + 7, Some(&bytes))?;
            self.read(&file, len + 1, 1, Some(&bytes))?;
            writeln!(
                log,
                "{peer:?} size={} mode={mode:o} change={} maximum={}",
                after.len, after.change, after.max
            )
            .map_err(|e| e.to_string())?;
            prior = after;
        }
        self.symlink_updates(peer, dir, log)?;
        ensure(
            self.size_attrs(&file.handle)? == prior,
            "symlink operation affected target",
        )?;
        self.reject_size(
            "SETATTR size on directory",
            dir,
            &[0; 16],
            1,
            if peer == Peer::Linux { 21 } else { 10083 },
        )?;
        for len in [prior.max.checked_add(1).ok_or("invalid maximum")?, u64::MAX] {
            self.reject_size(
                "size exceeds maxfilesize",
                &file.handle,
                &file.state,
                len,
                27,
            )?;
        }
        ensure(
            self.size_attrs(&file.handle)? == prior,
            "oversize update changed metadata",
        )?;
        prior.check(&bytes, 0o600, backing)?;
        self.read(&file, 0, bytes.len(), Some(&bytes))?;
        self.close(&file, true)?;
        self.remove(dir, NAME)?;
        self.oversized_create(peer, dir, client, owner, log)
    }

    fn oversized_create(
        &mut self,
        peer: Peer,
        dir: &[u8],
        client: u64,
        owner: &str,
        log: &mut impl Write,
    ) -> Result<()> {
        let before = self.object_change(dir)?;
        let mut req = self.sequence("OPEN GUARDED oversized file", 4, true)?;
        req.args.putfh(dir)?;
        req.args.words(&[18, 0, 3, 0]);
        req.args.quad(client);
        req.args.opaque(owner.as_bytes())?;
        req.args.words(&[1, 1, 1, 16, 8]);
        req.args.quad(u64::MAX);
        req.args.words(&[0]);
        req.args.opaque(b"oversized")?;
        req.args.words(&[10]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, 27, 3)?);
        res.op(22)?;
        res.expect("OPEN", 18)?;
        res.expect("FBIG", 27)?;
        res.end()?;
        if peer == Peer::Linux {
            let handle = self.resolve(Some(dir), "oversized")?;
            let residue = self.size_attrs(&handle)?;
            ensure(residue.len == 0, "oversized OPEN created non-empty file")?;
            writeln!(
                log,
                "Linux OPEN returned FBIG but created an empty file, mode={:o}",
                residue.mode
            )
            .map_err(|e| e.to_string())?;
            let after = self.object_change(dir)?;
            ensure(
                after != before,
                "Linux OPEN residue without directory change",
            )?;
            self.last_change = Some(after);
            self.remove(dir, "oversized")?;
        } else {
            ensure(
                self.object_change(dir)? == before,
                "failed OPEN changed directory",
            )?;
        }
        self.entry(dir, "oversized", None)
    }

    fn symlink_updates(&mut self, peer: Peer, dir: &[u8], log: &mut impl Write) -> Result<()> {
        let mut create = self.sequence("CREATE symlink to resize file", 4, true)?;
        create.args.putfh(dir)?;
        create.args.words(&[6, 5]);
        create.args.opaque(NAME.as_bytes())?;
        create.args.opaque(b"size-link")?;
        create.args.words(&[0, 0, 10]);
        let reply = self.rpc(create)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(6)?;
        self.change(&mut res, true)?;
        ensure(optional::bitmap(&mut res)? == 0, "unexpected symlink attrs")?;
        let link = self.handle(res, None)?;
        self.reject_size(
            "SETATTR size on symlink",
            &link,
            &[0; 16],
            1,
            if peer == Peer::Linux { 10029 } else { 10083 },
        )?;
        let mut mode = self.sequence("SETATTR mode on symlink", 4, true)?;
        mode.args.putfh(&link)?;
        mode.args.words(&[34, 0, 0, 0, 0, 2, 0, 2, 4, 0o640, 10]);
        let reply = self.exchange(&mut mode, false)?;
        let (status, count) = if peer == Peer::Linux {
            (0, 4)
        } else {
            (10032, 3)
        };
        let mut res = Xdr(self.response(&reply, &mode, status, count)?);
        res.op(22)?;
        res.expect("SETATTR", 34)?;
        res.expect("symlink mode", status)?;
        let applied = optional::bitmap(&mut res)?;
        if status == 0 {
            ensure(applied == 1 << 33, "Linux symlink mode bitmap")?;
            self.handle(res, Some(&link))?;
        } else {
            ensure(applied == 0, "changed symlink mode")?;
            res.end()?;
        }
        let mut read = self.sequence("GETATTR symlink mode and READLINK", 4, false)?;
        read.args.putfh(&link)?;
        read.args.words(&[9, 2, 2, 2, 27]);
        let reply = self.rpc(read)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(9)?;
        ensure(
            optional::bitmap(&mut res)? == 2 | 1 << 33,
            "symlink attributes",
        )?;
        res.expect("attribute bytes", 8)?;
        res.expect("symlink", 5)?;
        res.expect("symlink unchanged", 0o777)?;
        res.op(27)?;
        ensure(
            res.opaque(255)? == NAME.as_bytes(),
            "symlink destination changed",
        )?;
        res.end()?;
        writeln!(
            log,
            "{peer:?} symlink mode=0640 status={status} applied={applied:#x} observed=0777"
        )
        .map_err(|e| e.to_string())?;
        self.remove(dir, "size-link")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_bad_resize_attributes() -> Result<()> {
        let decode = |low, len, ns| {
            let mut call = Call::default();
            call.words(&[9, 0, 2, low, HIGH, 48]);
            for value in [11, len, 13, 1024] {
                call.quad(value);
            }
            call.words(&[0o600, 0, 1, ns]);
            Snapshot::read(&mut Xdr(&call.0))
        };
        let attrs = decode(LOW, 3, 0)?;
        attrs.check(b"abc", 0o600, None)?;
        assert!(attrs.check(b"abcd", 0o600, None).is_err());
        assert!(attrs.check(b"abc", 0o640, None).is_err());
        assert!(decode(LOW, 3, 1_000_000_000).is_err());
        assert!(decode(LOW ^ 16, 3, 0).is_err());
        assert!(
            decode(LOW, 1025, 0)?
                .check(&[0; 1025], 0o600, None)
                .is_err()
        );
        Ok(())
    }
}
