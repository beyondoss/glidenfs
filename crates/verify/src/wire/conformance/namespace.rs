//! RFC 8881 §§18.13–14, 18.29, 18.45. Cross the pseudoroot boundary
//! and exercise security discovery on a single AUTH_SYS export.
use super::*;

const NO_FH: u32 = 10020;
const NOTDIR: u32 = 20;
const FSID: u32 = 1 << 8;
const MAXNAME: u32 = 1 << 29;

#[cfg(test)]
pub(crate) mod devices;
#[cfg(test)]
pub(crate) mod moves;
#[cfg(test)]
pub(crate) mod owners;

fn object<'a>(res: &mut Xdr<'a>, attrs: u32) -> Result<(&'a [u8], [u8; 16])> {
    res.op(10)?;
    let handle = res.opaque(128)?;
    ensure(!handle.is_empty(), "empty boundary filehandle")?;
    res.op(9)?;
    res.expect("bitmap length", 1)?;
    res.expect("bitmap", attrs)?;
    let mut data = Xdr(res.opaque(20)?);
    let fsid = data.fixed()?;
    if attrs & MAXNAME != 0 {
        data.expect("maxname", 255)?;
    }
    data.end()?;
    Ok((handle, fsid))
}

fn crossing(reply: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut res = Xdr(reply);
    res.op(24)?;
    let (root, root_id) = object(&mut res, FSID)?;
    res.op(15)?;
    let (volume, volume_id) = object(&mut res, FSID | MAXNAME)?;
    ensure(
        root_id != volume_id && root != volume,
        "no filesystem crossing",
    )?;
    res.op(16)?;
    res.op(10)?;
    ensure(res.opaque(128)? == root, "LOOKUPP missed pseudoroot")?;
    res.end()?;
    Ok((root, volume))
}

impl Trace<'_> {
    fn mkdir(&mut self, dir: &[u8], name: &str) -> Result<Vec<u8>> {
        self.last_change = Some(self.object_change(dir)?);
        let mut req = self.sequence("CREATE directory", 4, true)?;
        req.replay = true;
        req.args.putfh(dir)?;
        req.args.words(&[6, 2]);
        req.args.opaque(name.as_bytes())?;
        req.args.words(&[2, 0, 2, 4, 0o700, 10]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(6)?;
        self.change(&mut res, true)?;
        ensure(
            optional::bitmap(&mut res)? == 1 << 33,
            "wrong mkdir attrset",
        )?;
        self.handle(res, None)
    }

    fn move_request(&mut self, from: &[u8], old: &str, to: &[u8], new: &str) -> Result<Request> {
        let mut req = self.sequence(&format!("RENAME {old} over {new}"), 8, true)?;
        req.args.putfh(from)?;
        req.args.words(&[32]);
        req.args.putfh(to)?;
        req.args.words(&[29]);
        req.args.opaque(old.as_bytes())?;
        req.args.opaque(new.as_bytes())?;
        req.args.words(&[10, 31, 10]);
        Ok(req)
    }

    fn rejected_move(&mut self, mut req: Request) -> Result<u32> {
        let reply = self.exchange(&mut req, false)?;
        let mut rpc = Xdr(&reply);
        rpc.take(20)?; // RPC header, validated by response below
        let status = rpc.word()?;
        let payload = self.response(&reply, &req, status, 5)?;
        let mut res = Xdr(payload);
        for op in [22, 32, 22] {
            res.op(op)?;
        }
        res.expect("RENAME", 29)?;
        res.expect("RENAME error", status)?;
        res.end()?;
        let replay = self.exchange(&mut req, true)?;
        ensure(
            self.response(&replay, &req, status, 5)? == payload,
            "changed RENAME error on replay",
        )?;
        Ok(status)
    }

    // §18.26.3 specifies EXIST for all three conflicts. Check the names,
    // the nested entry and the change attributes before doing any cleanup.
    pub(super) fn rename_conflicts(
        &mut self,
        peer: Peer,
        dir: &[u8],
        item: &[u8],
        log: &mut impl Write,
    ) -> Result<Option<String>> {
        let empty = self.mkdir(dir, "empty")?;
        let full = self.mkdir(dir, "full")?;
        let child = self.mkdir(&full, "child")?;
        // Only replacement conflicts map to EXIST. A non-directory
        // parent and a REMOVE of a nonempty directory are different.
        for (source, dest) in [(item, dir), (dir, item)] {
            let req = self.move_request(source, "empty", dest, "new")?;
            ensure(
                self.rejected_move(req)? == 20,
                "expected NOTDIR for invalid RENAME parent",
            )?;
        }
        self.namespace_error(Some(dir), &[28], Some(b"full"), 66)?;
        let mut mismatches = Vec::new();
        for (old, new, linux) in [
            ("item", "empty", 21),
            ("empty", "item", 20),
            ("empty", "full", 66),
        ] {
            let nodes = [dir, item, &empty, &full, &child];
            let before = nodes
                .map(|h| self.object_change(h))
                .into_iter()
                .collect::<Result<Vec<_>>>()?;
            let req = self.move_request(dir, old, dir, new)?;
            let status = self.rejected_move(req)?;
            writeln!(log, "RENAME {old} over {new} status={status} expected=17")
                .map_err(|e| e.to_string())?;
            if status != 17 {
                ensure(status == linux, "unexpected RENAME error")?;
                mismatches.push((old, new, status));
            }
            for (name, fh) in [("item", item), ("empty", &empty), ("full", &full)] {
                self.entry(dir, name, Some(fh))?;
            }
            self.entry(&full, "child", Some(&child))?;
            for (node, prior) in nodes.into_iter().zip(before) {
                ensure(
                    self.object_change(node)? == prior,
                    "failed RENAME changed metadata",
                )?;
            }
        }
        self.remove(&full, "child")?;
        self.last_change = Some(self.object_change(dir)?);
        self.remove(dir, "empty")?;
        self.remove(dir, "full")?;
        if mismatches.is_empty() {
            return Ok(None);
        }
        let detail = format!("RENAME expected EXIST, got {mismatches:?}");
        ensure(peer == Peer::Linux, &detail)?;
        Ok(Some(format!("REFERENCE FAILURE: Linux {detail}")))
    }

    pub(super) fn namespace(
        &mut self,
        peer: Peer,
        dir: &[u8],
        item: &[u8],
        log: &mut impl Write,
    ) -> Result<()> {
        let mut req = self.sequence("LOOKUPP across fsid", 9, true)?;
        req.args.words(&[24, 10, 9, 1, FSID, 15]);
        req.args.opaque(b"v000")?;
        req.args.words(&[10, 9, 1, FSID | MAXNAME, 16, 10]);
        let reply = self.rpc(req)?;
        let (root, volume) = crossing(&reply)?;
        ensure(
            self.handles.contains(volume)
                && volume != item
                && volume != dir
                && !self.handles.contains(root),
            "volume handle changed",
        )?;
        writeln!(
            log,
            "LOOKUPP v000 crossed FSID, original root FH, maxname=255"
        )
        .map_err(|e| e.to_string())?;

        let mut public = self.sequence("public filehandle", 3, true)?;
        public.args.words(&[23, 10]);
        let reply = self.rpc(public)?;
        let mut res = Xdr(&reply);
        res.op(23)?;
        self.handle(res, Some(root))?;

        // §15.1.16.4 supersedes the old RESTOREFH-specific error.
        let missing_saved = match peer {
            Peer::Linux => 10030,
            Peer::GlideNfs => NO_FH,
        };
        for (handle, words, name, status) in [
            (Some(root), &[16][..], None, NOENT),
            (None, &[32], None, NO_FH),
            (Some(dir), &[31], None, missing_saved),
            (Some(root), &[52, 1], None, NOENT),
            (Some(item), &[52, 1], None, NOTDIR),
            (None, &[52, 0], None, NO_FH),
            (None, &[33], Some(&b"item"[..]), NO_FH),
            (Some(dir), &[33], Some(b""), 22),
            (Some(dir), &[33], Some(b"absent"), NOENT),
        ] {
            self.namespace_error(handle, words, name, status)?;
        }
        writeln!(log, "RESTOREFH with no saved handle={missing_saved}")
            .map_err(|e| e.to_string())?;
        for (handle, words, name) in [
            (root, &[33][..], Some(&b"v000"[..])),
            (dir, &[33], Some(b"item")),
            (volume, &[52, 1], None),
            (dir, &[52, 1], None),
            (item, &[52, 0], None),
        ] {
            self.discovery(handle, words, name, false)?;
            self.discovery(handle, words, name, true)?;
        }
        writeln!(
            log,
            "SECINFO and SECINFO_NO_NAME AUTH_SYS, consume current FH, preserve saved FH"
        )
        .map_err(|e| e.to_string())?;
        let mut create = self.sequence("CREATE symlink", 4, true)?;
        create.args.putfh(dir)?;
        create.args.words(&[6, 5]);
        create.args.opaque(b"item")?;
        create.args.opaque(b"link")?;
        create.args.words(&[0, 0, 10]);
        let reply = self.rpc(create)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(6)?;
        self.change(&mut res, true)?;
        for _ in 0..res.word()? {
            res.expect("empty symlink attrset", 0)?;
        }
        let link = self.handle(res, None)?;
        self.reject_commit(commit::Target::Symlink(&link))?;
        self.link_times(&link, item)?;
        self.namespace_error(Some(&link), &[16], None, 10029)?;
        let parent_error = match peer {
            Peer::Linux => 10029,
            Peer::GlideNfs => NOTDIR,
        };
        self.namespace_error(Some(&link), &[52, 1], None, parent_error)?;
        self.remove(dir, "link")?;
        writeln!(
            log,
            "symlink LOOKUPP=10029 SECINFO_NO_NAME(PARENT)={parent_error}"
        )
        .map_err(|e| e.to_string())?;
        for op in [15, 33] {
            self.namespace_error(Some(dir), &[op], Some(&[b'a'; 255]), NOENT)?;
            self.namespace_error(Some(dir), &[op], Some(&[b'a'; 256]), 63)?;
        }
        writeln!(
            log,
            "{peer:?} LOOKUP and SECINFO lengths 255 NOENT, 256 NAMETOOLONG"
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn namespace_error(
        &mut self,
        handle: Option<&[u8]>,
        words: &[u32],
        name: Option<&[u8]>,
        status: u32,
    ) -> Result<()> {
        let count = if handle.is_some() { 4 } else { 3 };
        let label = format!(
            "namespace {words:?} name length {:?}",
            name.map(<[u8]>::len)
        );
        let mut req = self.sequence(&label, count, true)?;
        if let Some(fh) = handle {
            req.args.putfh(fh)?;
        }
        req.args.words(words);
        if let Some(name) = name {
            req.args.opaque(name)?;
        }
        req.args.words(&[10]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, status, count - 1)?);
        if handle.is_some() {
            res.op(22)?;
        }
        res.expect("namespace opcode", *words.first().ok_or("missing op")?)?;
        res.expect("namespace status", status)?;
        res.end()
    }

    fn discovery(
        &mut self,
        handle: &[u8],
        words: &[u32],
        name: Option<&[u8]>,
        restore: bool,
    ) -> Result<()> {
        let mut req = self.sequence("security discovery", if restore { 6 } else { 4 }, true)?;
        req.args.putfh(handle)?;
        if restore {
            req.args.words(&[32]);
        }
        req.args.words(words);
        if let Some(name) = name {
            req.args.opaque(name)?;
        }
        if restore {
            req.args.words(&[31]);
        }
        req.args.words(&[10]);
        let reply = self.exchange(&mut req, false)?;
        let mut res =
            Xdr(self.response(&reply, &req, if restore { 0 } else { NO_FH }, req.count)?);
        res.op(22)?;
        if restore {
            res.op(32)?;
        }
        res.op(*words.first().ok_or("missing op")?)?;
        res.expect("one security flavor", 1)?;
        res.expect("AUTH_SYS", 1)?;
        if restore {
            res.op(31)?;
            self.handle(res, Some(handle))?;
            Ok(())
        } else {
            res.expect("GETFH", 10)?;
            res.expect("consumed current FH", NO_FH)?;
            res.end()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(volume: u32, fs: u32, limit: u32, parent: u32) -> Call {
        let mut reply = Call::default();
        reply.words(&[24, 0, 10, 0, 4, 1, 9, 0, 1, FSID, 16, 0, 0, 0, 0]);
        reply.words(&[
            15,
            0,
            10,
            0,
            4,
            volume,
            9,
            0,
            1,
            FSID | MAXNAME,
            20,
            0,
            fs,
            0,
            0,
            limit,
        ]);
        reply.words(&[16, 0, 10, 0, 4, parent]);
        reply
    }

    #[test]
    fn crossing_rejects_aliases_wrong_parent_and_wrong_maxname() -> Result<()> {
        crossing(&sample(2, 1, 255, 1).0)?;
        for invalid in [
            sample(1, 1, 255, 1),
            sample(2, 0, 255, 1),
            sample(2, 1, 256, 1),
            sample(2, 1, 255, 2),
        ] {
            assert!(crossing(&invalid.0).is_err());
        }
        Ok(())
    }
}
