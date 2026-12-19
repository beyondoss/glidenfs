//! RFC 8881 §6.2.4. A sticky directory still needs write and search
//! permission for namespace changes, including by the file owner.
use super::*;

impl Trace<'_> {
    fn listed_mode(&mut self, parent: &[u8], name: &str, expected: &Metadata) -> Result<()> {
        let mut req = self.sequence("READDIR mode", 3, false)?;
        req.args.putfh(parent)?;
        req.args.words(&[26, 0, 0, 0, 0, 2048, 4096, 2, FIELDS, 2]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(26)?;
        res.quad()?;
        let mut found = false;
        while res.boolean()? {
            ensure(res.quad()? > 2, "reserved cookie")?;
            let entry = res.opaque(255)?;
            let attrs = Metadata::attrs(&mut res)?;
            if entry == name.as_bytes() {
                ensure(
                    !found && &attrs == expected,
                    "READDIR disagrees with GETATTR",
                )?;
                found = true;
            }
        }
        ensure(res.boolean()? && found, "missing mode entry or EOF")?;
        res.end()
    }

    fn test_mode(&mut self, fh: &[u8], mode: u32, verify: u32, nverify: u32) -> Result<()> {
        for (op, status) in [(37, verify), (17, nverify)] {
            self.predicate("VERIFY/NVERIFY mode", fh, op, &[2, 0, 2, 4, mode], status)?;
        }
        Ok(())
    }

    pub(in crate::wire::conformance) fn sticky_modes(
        &mut self,
        peer: Peer,
        dir: &[u8],
        client: u64,
        owner: &str,
        backing: Option<&Path>,
        log: &mut impl Write,
    ) -> Result<Option<&'static str>> {
        let (tmp, created) = self.make_special(dir, "sticky", 2, 0o1700)?;
        created.check(2, 0o1700, backing, "sticky")?;
        self.listed_mode(dir, "sticky", &created)?;
        self.test_mode(&tmp, 0o1700, 0, 10009)?;
        self.test_mode(&tmp, 0o700, 10027, 0)?;
        self.explicit_times(&tmp)?;
        self.last_change = Some(self.object_change(&tmp)?);
        let req = self.open_request(&tmp, client, owner, "child", Some(0o1640))?;
        let reply = self.rpc(req)?;
        let file = self.open_result(&reply, true, None)?;
        self.close(&file, true)?;
        let mut prior = self.mode_metadata(&file.handle, None)?;
        let id = prior.id;
        for (i, mode) in [0o1640, 0o640, 0o1640].into_iter().enumerate() {
            if i > 0 {
                let updated = self.mode_metadata(&file.handle, Some(mode))?;
                ensure(
                    updated.change != prior.change,
                    "unchanged file change after chmod",
                )?;
                prior = updated;
            }
            prior.check(1, mode, backing, "sticky/child")?;
            ensure(prior.id == id, "file identity changed")?;
            self.listed_mode(&tmp, "child", &prior)?;
            self.test_mode(&file.handle, mode, 0, 10009)?;
            self.test_mode(&file.handle, mode ^ 0o1000, 10027, 0)?;
        }
        self.entry(&tmp, "child", Some(&file.handle))?;
        let mut parent = self.mode_metadata(&tmp, None)?;
        for (mode, rights) in [(0o1500, 3), (0o500, 3), (0o1700, 31)] {
            let updated = self.mode_metadata(&tmp, Some(mode))?;
            ensure(
                updated.id == created.id && updated.change != parent.change,
                "directory identity or change mismatch",
            )?;
            updated.check(2, mode, backing, "sticky")?;
            self.listed_mode(dir, "sticky", &updated)?;
            self.access_mask(&tmp, 63, 31, rights, log)?;
            if rights == 3 {
                let mut req = self.sequence("REMOVE in read-only directory", 4, true)?;
                req.args.putfh(&tmp)?;
                req.args.words(&[28]);
                req.args.opaque(b"child")?;
                req.args.words(&[10]);
                for repeated in [false, true] {
                    let reply = self.exchange(&mut req, repeated)?;
                    let mut res = Xdr(self.response(&reply, &req, 13, 3)?);
                    res.op(22)?;
                    res.expect("REMOVE", 28)?;
                    res.expect("ACCESS", 13)?;
                    res.end()?;
                }
                self.entry(&tmp, "child", Some(&file.handle))?;
                ensure(
                    self.mode_metadata(&tmp, None)? == updated,
                    "failed REMOVE changed directory",
                )?;
                ensure(
                    self.mode_metadata(&file.handle, None)? == prior,
                    "failed REMOVE changed file",
                )?;
            }
            parent = updated;
        }
        self.last_change = Some(parent.change);
        self.remove(&tmp, "child")?;
        self.entry(&tmp, "child", None)?;
        let finding = self.invalid_modes(peer, &tmp, client, owner, backing, log)?;
        self.last_change = Some(self.object_change(dir)?);
        self.remove(dir, "sticky")?;
        writeln!(
            log,
            "sticky dir={} mode=1700/1500/0500/1700 child={id} mode=1640/0640/1640 REMOVE=13/13/0",
            created.id
        )
        .map_err(|e| e.to_string())?;
        Ok(finding)
    }

    fn reject_mode(&mut self, mut req: Request, op: u32, status: u32) -> Result<()> {
        for replay in [false, true] {
            let reply = self.exchange(&mut req, replay)?;
            let mut res = Xdr(self.response(&reply, &req, status, 3)?);
            res.op(22)?;
            res.expect("operation", op)?;
            res.expect("mode error", status)?;
            if op == 34 {
                ensure(optional::bitmap(&mut res)? == 0, "SETATTR reported changes")?;
            }
            res.end()?;
        }
        Ok(())
    }

    fn invalid_modes(
        &mut self,
        peer: Peer,
        dir: &[u8],
        client: u64,
        owner: &str,
        backing: Option<&Path>,
        log: &mut impl Write,
    ) -> Result<Option<&'static str>> {
        for bit in [12, 31] {
            let mode = (1 << bit) | 0o700;
            let before = self.mode_metadata(dir, None)?;
            // Match all defined bits in the comparisons. For mutations request a
            // different valid part so that masking off the bad bit is observable.
            let compare = mode | 0o1000;
            if peer == Peer::Linux {
                self.test_mode(dir, compare, 10027, 0)?;
                let (_, made) = self.make_special(dir, "bad-dir", 2, mode)?;
                made.check(2, 0o700, None, "bad-dir")?;
                self.remove(dir, "bad-dir")?;
                let open = self.open_request(dir, client, owner, "bad-file", Some(mode))?;
                let reply = self.rpc(open)?;
                let file = self.open_result(&reply, true, None)?;
                self.close(&file, true)?;
                self.mode_metadata(&file.handle, None)?
                    .check(1, 0o700, None, "bad-file")?;
                self.remove(dir, "bad-file")?;
                self.mode_metadata(dir, Some(mode))?
                    .check(2, 0o700, None, "sticky")?;
                let restored = self.mode_metadata(dir, Some(0o1700))?;
                restored.check(2, 0o1700, None, "sticky")?;
                self.last_change = Some(restored.change);
            } else {
                self.test_mode(dir, compare, 22, 22)?;
                let create = self.create_mode_request(dir, "bad-dir", 2, mode)?;
                self.reject_mode(create, 6, 22)?;
                let open = self.open_request(dir, client, owner, "bad-file", Some(mode))?;
                self.reject_mode(open, 18, 22)?;
                let set = self.mode_request(dir, Some(mode))?;
                self.reject_mode(set, 34, 22)?;
                ensure(
                    self.mode_metadata(dir, None)? == before,
                    "invalid mode changed directory",
                )?;
                before.check(2, 0o1700, backing, "sticky")?;
            }
            self.entry(dir, "bad-dir", None)?;
            self.entry(dir, "bad-file", None)?;
            writeln!(log, "{peer:?} undefined mode bit {bit} checked")
                .map_err(|e| e.to_string())?;
        }
        self.masked_modes(peer, dir, client, log)?;
        Ok((peer == Peer::Linux).then_some(
            "REFERENCE FAILURE: Linux accepted undefined mode bits on CREATE, OPEN and SETATTR and compared them on VERIFY and NVERIFY. Linux returned ATTRNOTSUPP for invalid uses of mode_set_masked",
        ))
    }

    // RFC 8881 §6.2.5. Attribute 74 is not advertised by either fixture.
    fn masked_modes(
        &mut self,
        peer: Peer,
        dir: &[u8],
        client: u64,
        log: &mut impl Write,
    ) -> Result<()> {
        const MASKED: u32 = 1 << (74 - 64);
        let attrs = [3, 0, 0, MASKED, 8, 0, 0o1000];
        let invalid = if peer == Peer::Linux { 10032 } else { 22 };
        let before = self.mode_metadata(dir, None)?;
        let mut create = self.sequence("CREATE masked mode", 4, true)?;
        create.args.putfh(dir)?;
        create.args.words(&[6, 2]);
        create.args.opaque(b"masked-dir")?;
        create.args.words(&attrs);
        create.args.words(&[10]);
        self.reject_mode(create, 6, invalid)?;
        self.entry(dir, "masked-dir", None)?;
        for how in [0, 1, 3] {
            let mut open = self.sequence(&format!("OPEN how={how} masked mode"), 4, true)?;
            open.args.putfh(dir)?;
            open.args.words(&[18, 0, 3, 0]);
            open.args.quad(client);
            open.args.opaque(b"masked")?;
            open.args.words(&[1, how]);
            if how == 3 {
                open.args.quad(2345);
            }
            open.args.words(&attrs);
            open.args.words(&[0]);
            open.args.opaque(b"masked-file")?;
            open.args.words(&[10]);
            self.reject_mode(open, 18, invalid)?;
            self.entry(dir, "masked-file", None)?;
        }
        for op in [37, 17] {
            self.predicate("masked mode predicate", dir, op, &attrs, invalid)?;
        }
        for (label, value, status) in [
            ("unsupported", &attrs[..], 10032),
            ("mixed", &[3, 0, 2, MASKED, 12, 0o500, 0, 0o1000], invalid),
            (
                "undefined value outside mask",
                &[3, 0, 0, MASKED, 8, 1 << 12, 0],
                invalid,
            ),
            ("undefined mask", &[3, 0, 0, MASKED, 8, 0, 1 << 31], invalid),
        ] {
            let mut set = self.sequence(&format!("SETATTR masked mode {label}"), 4, true)?;
            set.args.putfh(dir)?;
            set.args.words(&[34, 0, 0, 0, 0]);
            set.args.words(value);
            set.args.words(&[10]);
            self.reject_mode(set, 34, status)?;
            ensure(
                self.mode_metadata(dir, None)? == before,
                "masked mode changed directory",
            )?;
        }
        writeln!(
            log,
            "{peer:?} mode_set_masked invalid={invalid} valid=10032"
        )
        .map_err(|e| e.to_string())
    }
}
