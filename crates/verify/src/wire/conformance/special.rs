//! RFC 8881 §§18.4 and 18.30. A mode update must follow the filehandle.
use super::*;
use std::{os::unix::fs::MetadataExt, path::Path};

mod compounds;
mod modes;

const MODE: u128 = 1 << 33;
const FIELDS: u32 = (1 << 1) | (1 << 3) | (1 << 20); // type, change, fileid

#[derive(Debug, Eq, PartialEq)]
struct Metadata {
    kind: u32,
    change: u64,
    id: u64,
    mode: u32,
}

impl Metadata {
    fn read(res: &mut Xdr<'_>) -> Result<Self> {
        res.op(9)?;
        Self::attrs(res)
    }

    fn attrs(res: &mut Xdr<'_>) -> Result<Self> {
        ensure(
            optional::bitmap(res)? == MODE | u128::from(FIELDS),
            "wrong GETATTR mask",
        )?;
        let mut attrs = Xdr(res.opaque(24)?);
        let observed = Self {
            kind: attrs.word()?,
            change: attrs.quad()?,
            id: attrs.quad()?,
            mode: attrs.word()?,
        };
        attrs.end()?;
        Ok(observed)
    }

    fn check(&self, kind: u32, mode: u32, backing: Option<&Path>, name: &str) -> Result<()> {
        ensure(self.kind == kind, "wrong type")?;
        if self.mode != mode {
            return Err(format!(
                "{name} mode expected {mode:o}, got {:o}",
                self.mode
            ));
        }
        if let Some(root) = backing {
            let file = root
                .join(name)
                .symlink_metadata()
                .map_err(|e| e.to_string())?;
            let want = match kind {
                1 => 0o100000,
                2 => 0o040000,
                6 => 0o140000,
                7 => 0o010000,
                _ => return Err("unexpected special type".into()),
            };
            ensure(
                file.ino() == self.id && file.mode() == want | mode,
                "different backing inode, type or mode",
            )?;
        }
        Ok(())
    }
}

impl Trace<'_> {
    pub(super) fn special_modes(
        &mut self,
        peer: Peer,
        dir: &[u8],
        backing: Option<&Path>,
        log: &mut impl Write,
    ) -> Result<()> {
        let (pipe, created) = self.make_special(dir, "pipe", 7, 0o600)?;
        created.check(7, 0o600, backing, "pipe")?;
        self.reject_commit(commit::Target::Fifo(&pipe))?;
        let rename = self.rename_request(dir, "pipe", "moved")?;
        let reply = self.rpc(rename)?;
        self.rename_result(&reply, None)?;
        let (socket, original) = self.make_special(dir, "pipe", 6, 0o600)?;
        self.reject_commit(commit::Target::Socket(&socket))?;
        self.entry(dir, "moved", Some(&pipe))?;
        self.entry(dir, "pipe", Some(&socket))?;
        for (fh, name, kind) in [(&pipe, "moved", 7), (&socket, "pipe", 6)] {
            let mut prior = self.mode_metadata(fh, None)?;
            prior.check(kind, 0o600, backing, name)?;
            if kind == 7 {
                ensure(prior.id == created.id, "renamed FIFO changed identity")?;
            } else {
                ensure(prior == original, "chmod affected replacement")?;
            }
            for mode in [0, 0o640] {
                let updated = self.mode_metadata(fh, Some(mode))?;
                updated.check(kind, mode, backing, name)?;
                ensure(updated.id == prior.id, "changed fileid")?;
                ensure(
                    updated.change != prior.change,
                    "unchanged change after chmod",
                )?;
                ensure(
                    updated == self.mode_metadata(fh, None)?,
                    "SETATTR readback mismatch",
                )?;
                prior = updated;
            }
            self.reject_size(
                "SETATTR size and mode on special file",
                fh,
                &[0; 16],
                1,
                10083,
            )?;
            ensure(
                prior == self.mode_metadata(fh, None)?,
                "failed SETATTR changed metadata",
            )?;
            prior.check(kind, 0o640, backing, name)?;
            self.explicit_times(fh)?;
            writeln!(
                log,
                "{peer:?} type={kind} fileid={} mode=0600/0000/0640 size+mode rejected",
                prior.id
            )
            .map_err(|e| e.to_string())?;
        }
        self.remove(dir, "pipe")?;
        self.remove(dir, "moved")
    }

    fn create_mode_request(
        &mut self,
        dir: &[u8],
        name: &str,
        kind: u32,
        mode: u32,
    ) -> Result<Request> {
        let mut req = self.sequence("CREATE with mode", 5, true)?;
        req.replay = true;
        req.args.putfh(dir)?;
        req.args.words(&[6, kind]);
        req.args.opaque(name.as_bytes())?;
        req.args.words(&[2, 0, 2, 4, mode, 9, 2, FIELDS, 2, 10]);
        Ok(req)
    }

    fn make_special(
        &mut self,
        dir: &[u8],
        name: &str,
        kind: u32,
        mode: u32,
    ) -> Result<(Vec<u8>, Metadata)> {
        let req = self.create_mode_request(dir, name, kind, mode)?;
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(6)?;
        self.change(&mut res, true)?;
        ensure(optional::bitmap(&mut res)? == MODE, "wrong CREATE attrset")?;
        let attrs = Metadata::read(&mut res)?;
        Ok((self.handle(res, None)?, attrs))
    }

    fn mode_request(&mut self, fh: &[u8], mode: Option<u32>) -> Result<Request> {
        let mut req = self.sequence(
            if mode.is_some() {
                "SETATTR mode"
            } else {
                "GETATTR mode"
            },
            if mode.is_some() { 5 } else { 4 },
            true,
        )?;
        req.args.putfh(fh)?;
        if let Some(mode) = mode {
            req.replay = true;
            req.args.words(&[34, 0, 0, 0, 0, 2, 0, 2, 4, mode]);
        }
        req.args.words(&[9, 2, FIELDS, 2, 10]);
        Ok(req)
    }

    pub(super) fn set_regular_mode(&mut self, fh: &[u8], mode: u32) -> Result<()> {
        self.mode_metadata(fh, Some(mode))?
            .check(1, mode, None, "exclusive file")
    }

    #[cfg(test)]
    pub(super) fn set_directory_mode(&mut self, fh: &[u8], mode: u32) -> Result<()> {
        self.mode_metadata(fh, Some(mode))?
            .check(2, mode, None, "exclusive directory")
    }

    fn mode_metadata(&mut self, fh: &[u8], mode: Option<u32>) -> Result<Metadata> {
        let req = self.mode_request(fh, mode)?;
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        if mode.is_some() {
            res.op(34)?;
            ensure(
                optional::bitmap(&mut res)? == MODE,
                "wrong SETATTR attrsset",
            )?;
        }
        let attrs = Metadata::read(&mut res)?;
        self.handle(res, Some(fh))?;
        Ok(attrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_wrong_type_mode_and_fattr_encoding() -> Result<()> {
        let decode = |fields, bytes| {
            let mut call = Call::default();
            call.words(&[9, 0, 2, fields, 2, bytes, 7, 0, 8, 0, 23, 0o640]);
            Metadata::read(&mut Xdr(&call.0))
        };
        let attrs = decode(FIELDS, 24)?;
        attrs.check(7, 0o640, None, "pipe")?;
        assert!(attrs.check(6, 0o640, None, "pipe").is_err());
        assert!(attrs.check(7, 0o600, None, "pipe").is_err());
        assert!(decode(FIELDS ^ 2, 24).is_err());
        assert!(decode(FIELDS, 20).is_err());
        Ok(())
    }
}
