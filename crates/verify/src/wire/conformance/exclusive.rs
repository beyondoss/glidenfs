//! RFC 8881 §§18.16.3–4. Exclusive creation on nonpersistent sessions.
use super::*;

#[cfg(test)]
pub(crate) mod orders;

#[derive(Debug, Eq, PartialEq)]
struct Inode {
    ino: u64,
    change: u64,
    metadata: (i64, u32),
}

struct Exclusive<'a> {
    dir: &'a [u8],
    client: u64,
    owner: &'a str,
    name: &'a str,
    verifier: u64,
    access: u32,
}

impl Exclusive<'_> {
    fn request(&self, t: &mut Trace<'_>, label: &str, attrs: Option<&[u32]>) -> Result<Request> {
        let mut req = t.sequence(label, 4, true)?;
        req.args.putfh(self.dir)?;
        req.args.words(&[18, 0, self.access, 0]);
        req.args.quad(self.client);
        req.args.opaque(self.owner.as_bytes())?;
        req.args.words(&[1, if attrs.is_some() { 3 } else { 2 }]);
        req.args.quad(self.verifier);
        if let Some(attrs) = attrs {
            req.args.words(attrs);
        }
        req.args.words(&[0]);
        req.args.opaque(self.name.as_bytes())?;
        req.args.words(&[10]);
        req.replay = true;
        Ok(req)
    }
}

impl Trace<'_> {
    fn reject_exclusive(&mut self, mut req: Request, status: u32) -> Result<()> {
        for replay in [false, true] {
            let reply = self.exchange(&mut req, replay)?;
            let mut res = Xdr(self.response(&reply, &req, status, 3)?);
            res.op(22)?;
            res.expect("OPEN", 18)?;
            res.expect("exclusive create", status)?;
            res.end()?;
        }
        Ok(())
    }

    fn accept_exclusive(
        &mut self,
        req: Request,
        expected: u128,
        prior: Option<&[u8]>,
    ) -> Result<Open> {
        let reply = self.rpc(req)?;
        self.open_with_attrs(&reply, prior.is_none(), prior, expected)
    }

    fn exclusive_inode(
        &mut self,
        fh: &[u8],
        mode: u32,
        len: u64,
        name: &str,
        backing: &mut Backing<'_>,
    ) -> Result<Inode> {
        use std::os::unix::fs::MetadataExt;
        let mut req = self.sequence("exclusive inode", 3, true)?;
        req.args.putfh(fh)?;
        // type, change, size, fileid, mode, owner, owner_group, time_metadata.
        let low = 2 | 8 | 16 | (1 << 20);
        let high = 0x32 | (1 << 20);
        req.args.words(&[9, 2, low, high]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(9)?;
        ensure(
            optional::bitmap(&mut res)? == u128::from(low) | (u128::from(high) << 32),
            "incomplete exclusive GETATTR",
        )?;
        let mut a = Xdr(res.opaque(64)?);
        a.expect("exclusive regular file", 1)?;
        let change = a.quad()?;
        let size = a.quad()?;
        if size != len {
            return Err(format!("exclusive file size expected {len}, got {size}"));
        }
        let ino = a.quad()?;
        a.expect("exclusive mode", mode)?;
        ensure(
            a.opaque(10)? == b"1000" && a.opaque(10)? == b"1000",
            "exclusive ownership",
        )?;
        let metadata = links::stamp(&mut a)?;
        a.end()?;
        res.end()?;
        match backing {
            Backing::Guest(observe) => observe(&format!(
                "OBSERVED EXCLUSIVE {name} {ino} {len} {:x} 1000:1000 1",
                0o100000 | mode
            ))?,
            Backing::Local(root) => {
                let m = root
                    .join(name)
                    .symlink_metadata()
                    .map_err(|e| e.to_string())?;
                ensure(
                    m.ino() == ino
                        && m.len() == len
                        && m.mode() == 0o100000 | mode
                        && m.uid() == 1000
                        && (m.ctime(), m.ctime_nsec()) == (metadata.0, i64::from(metadata.1))
                        && m.gid() == 1000,
                    "exclusive inode mismatch",
                )?;
            }
        }
        Ok(Inode {
            ino,
            change,
            metadata,
        })
    }

    pub(super) fn exclusive_permissions(
        &mut self,
        peer: Peer,
        dir: &[u8],
        client: u64,
        observer: &mut Trace<'_>,
        backing: &mut Backing<'_>,
        log: &mut impl Write,
    ) -> Result<()> {
        let storage = if peer == Peer::Linux {
            (1 << 47) | (1 << 53)
        } else {
            0
        };
        let name = "exclusive-write";
        let case = Exclusive {
            dir,
            client,
            owner: "write-only",
            name,
            verifier: self.report.nonce ^ 32,
            access: 2,
        };
        let attrs = Some(&[2, 0, 2, 4, 0o200][..]);
        let mask = storage | (1 << 33);
        let mut req = case.request(self, "exclusive write-only creation", attrs)?;
        let reply = self.exchange(&mut req, false)?;
        let body = self.response(&reply, &req, 0, 4)?;
        let first = self.open_with_attrs(body, true, None, mask)?;
        let fh = &first.handle;
        observer.entry(dir, name, Some(fh))?;
        let original = observer.exclusive_inode(fh, 0o200, 0, name, backing)?;
        observer.set_regular_mode(fh, 0)?;
        let revoked = observer.exclusive_inode(fh, 0, 0, name, backing)?;
        ensure(
            original.ino == revoked.ino && original.change != revoked.change,
            "chmod during exclusive retry",
        )?;
        let replay = self.exchange(&mut req, true)?;
        ensure(
            self.response(&replay, &req, 0, 4)? == body,
            "cached OPEN changed after chmod",
        )?;
        ensure(
            observer.exclusive_inode(fh, 0, 0, name, backing)? == revoked,
            "replay reset permissions",
        )?;
        self.close(&first, false)?;
        observer.access_mask(fh, 63, 45, 0, log)?;
        let other = Exclusive {
            verifier: case.verifier ^ 1,
            ..case
        };
        let req = other.request(self, "mode zero changed verifier", attrs)?;
        self.reject_exclusive(req, 17)?;
        ensure(
            observer.exclusive_inode(fh, 0, 0, name, backing)? == revoked,
            "changed verifier reset mode zero",
        )?;
        let req = case.request(self, "mode zero fresh exclusive write", attrs)?;
        if backing.owner_retries(peer) {
            let reopened = self.accept_exclusive(req, mask, Some(fh))?;
            self.close(&reopened, false)?;
            observer.exclusive_inode(fh, 0, 0, name, backing)?;
        } else {
            self.reject_exclusive(req, 13)?;
            ensure(
                observer.exclusive_inode(fh, 0, 0, name, backing)? == revoked,
                "denied fresh OPEN modified file",
            )?;
        }
        observer.set_regular_mode(fh, 0o200)?;
        let restored = observer.exclusive_inode(fh, 0o200, 0, name, backing)?;
        observer.access_mask(fh, 63, 45, 12, log)?;
        let req = other.request(self, "write-only changed verifier", attrs)?;
        self.reject_exclusive(req, 17)?;
        ensure(
            observer.exclusive_inode(fh, 0o200, 0, name, backing)? == restored,
            "wrong verifier modified file",
        )?;
        let read = Exclusive { access: 1, ..case };
        let req = read.request(self, "write-only matching verifier read", attrs)?;
        if backing.owner_retries(peer) {
            let reopened = self.accept_exclusive(req, mask, Some(fh))?;
            self.close(&reopened, false)?;
        } else {
            self.reject_exclusive(req, 13)?;
        }
        let observed = observer.exclusive_inode(fh, 0o200, 0, name, backing)?;
        ensure(
            observed.ino == restored.ino && (peer == Peer::Linux || observed == restored),
            "read OPEN changed write-only inode",
        )?;
        let req = case.request(self, "write-only matching verifier", attrs)?;
        let retry = self.accept_exclusive(req, mask, Some(fh))?;
        let block = self.write(&retry, 4, 0, 2)?;
        self.close(&retry, false)?;
        observer.exclusive_inode(fh, 0o200, BLOCK as u64, name, backing)?;
        observer.set_regular_mode(fh, 0o600)?;
        let reader = self.open(dir, client, "readback", name, false, Some(fh))?;
        self.read(&reader, 0, BLOCK + 1, Some(&block))?;
        self.close(&reader, false)?;
        self.remove(dir, name)?;
        writeln!(
            log,
            "EXCLUSIVE4_1 cached replay preserved mode 000, changed verifier EXIST, fresh WRITE at 000 and READ at 200 returned {}, WRITE at 200 wrote {} bytes",
            if backing.owner_retries(peer) {"OK"} else {"ACCESS"}, block.len()
        )
        .map_err(|e| e.to_string())
    }

    pub(super) fn exclusive_creates(
        &mut self,
        peer: Peer,
        dir: &[u8],
        client: u64,
        owner: &str,
        mut backing: Backing<'_>,
        log: &mut impl Write,
    ) -> Result<Option<String>> {
        let create = Exclusive {
            dir,
            client,
            owner,
            name: "forbidden",
            verifier: self.report.nonce,
            access: 3,
        };
        let mut failures = Vec::new();
        let storage = if peer == Peer::Linux {
            (1 << 47) | (1 << 53)
        } else {
            0
        };
        // For unassigned bits, vary the opaque value length independently.
        // Linux either rejects the extra word or publishes a mode-only file.
        for (bit, attrs, linux) in [
            (48, &[2, 0, (1 << 16) | 2, 8, 0o600, 0][..], 22),
            (54, &[2, 0, (1 << 22) | 2, 8, 0o600, 0], 22),
            (127, &[4, 0, 2, 0, 1 << 31, 8, 0o600, 0], 10036),
            (128, &[5, 0, 2, 0, 0, 1, 8, 0o600, 0], 10036),
            (127, &[4, 0, 2, 0, 1 << 31, 4, 0o600], 0),
            (128, &[5, 0, 2, 0, 0, 1, 4, 0o600], 0),
        ] {
            let before = self.object_change(dir)?;
            let req = create.request(
                self,
                &format!("EXCLUSIVE4_1 forbidden bit {bit}"),
                Some(attrs),
            )?;
            let status = if peer == Peer::Linux { linux } else { 22 };
            if status == 0 {
                let file = self.accept_exclusive(req, storage | (1 << 33), None)?;
                self.entry(dir, create.name, Some(&file.handle))?;
                self.exclusive_inode(&file.handle, 0o600, 0, create.name, &mut backing)?;
                self.close(&file, false)?;
                self.remove(dir, create.name)?;
            } else {
                self.reject_exclusive(req, status)?;
                ensure(
                    self.object_change(dir)? == before,
                    "invalid EXCLUSIVE4_1 changed directory",
                )?;
            }
            self.entry(dir, create.name, None)?;
            if status != 22 {
                failures.push((bit, status));
            }
            writeln!(
                log,
                "EXCLUSIVE4_1 forbidden bit {bit} status={status} created={}",
                status == 0
            )
            .map_err(|e| e.to_string())?;
        }
        // Padded attrmask with all four attributes advertised by GlideNFS.
        let id = u32::from_be_bytes(*b"1000");
        let attrs = |len| [5, 16, 0x32, 0, 0, 0, 28, 0, len, 0o640, 4, id, 4, id];
        let empty = attrs(0);
        let sized = attrs(37);
        for (name, values, applied, mode, tag, len) in [
            (
                "exclusive2",
                None,
                0,
                if peer == Peer::Linux { 0 } else { 0o600 },
                2,
                0,
            ),
            (
                "exclusive3",
                Some(&[2, 0, 2, 4, 0o600][..]),
                1 << 33,
                0o600,
                4,
                0,
            ),
            (
                "exclusive-all",
                Some(&empty[..]),
                16 | (0x32 << 32),
                0o640,
                6,
                0,
            ),
            (
                "exclusive-sized",
                Some(&sized[..]),
                16 | (0x32 << 32),
                0o640,
                8,
                37,
            ),
        ] {
            let case = Exclusive {
                name,
                verifier: create.verifier ^ tag,
                ..create
            };
            let req = case.request(self, name, values)?;
            let first = self.accept_exclusive(req, applied | storage, None)?;
            let fh = &first.handle;
            self.entry(dir, name, Some(fh))?;
            // The Linux fixture acknowledges size on first creation but
            // applies it only on the subsequent fresh OPEN.
            let initial = if peer == Peer::Linux { 0 } else { len };
            let inode = self.exclusive_inode(fh, mode, initial, name, &mut backing)?;
            self.close(&first, false)?;
            // Separate ctime samples on the 250 Hz guest clock.
            std::thread::sleep(std::time::Duration::from_millis(12));
            let req = case.request(self, name, values)?;
            let retry = self.accept_exclusive(req, applied | storage, Some(fh))?;
            let again = self.exclusive_inode(fh, mode, len, name, &mut backing)?;
            if again != inode {
                ensure(
                    peer == Peer::Linux
                        && applied & 16 != 0
                        && again.ino == inode.ino
                        && again.change > inode.change
                        && again.metadata > inode.metadata,
                    &format!("exclusive retry changed inode {inode:?} -> {again:?}"),
                )?;
                writeln!(
                    log,
                    "Linux EXCLUSIVE4_1 retry advanced ctime {inode:?} -> {again:?}"
                )
                .map_err(|e| e.to_string())?;
            }
            let other = Exclusive {
                verifier: case.verifier ^ 1,
                ..case
            };
            let req = other.request(self, "changed exclusive verifier", values)?;
            self.reject_exclusive(req, 17)?;
            self.entry(dir, name, Some(fh))?;
            ensure(
                self.exclusive_inode(fh, mode, len, name, &mut backing)? == again,
                "changed verifier affected file",
            )?;
            self.explicit_times(fh)?;
            if len != 0 {
                self.read(&retry, 0, 38, Some(&[0; 37]))?;
            }
            let block = self.write(&retry, 3, 0, 2)?;
            self.read(&retry, 0, BLOCK + 1, Some(&block))?;
            self.close(&retry, false)?;
            // After restoring the timestamps and writing, only the dedicated
            // verifier is still available. A retry must not reapply the original size.
            let before = self.exclusive_inode(fh, mode, BLOCK as u64, name, &mut backing)?;
            self.check_listed_change(dir, name.as_bytes(), before.change)?;
            let req = case.request(self, "exclusive after timestamp repair and write", values)?;
            if peer == Peer::GlideNfs {
                let reopened = self.accept_exclusive(req, applied, Some(fh))?;
                self.read(&reopened, 0, BLOCK + 1, Some(&block))?;
                self.close(&reopened, false)?;
            } else {
                self.reject_exclusive(req, 17)?;
            }
            ensure(
                self.exclusive_inode(fh, mode, BLOCK as u64, name, &mut backing)? == before,
                "exclusive retry modified existing data",
            )?;
            if let Backing::Local(root) = backing {
                ensure(
                    std::fs::read(root.join(name)).map_err(|e| e.to_string())? == block,
                    "exclusive backing bytes changed",
                )?;
            }
            self.remove(dir, name)?;
            writeln!(
                log,
                "{name} attrset={:#x} size={initial} retry size={len}, changed verifier rejected, after write status={}",
                storage | applied,
                if peer == Peer::Linux { 17 } else { 0 }
            )
            .map_err(|e| e.to_string())?;
        }
        Ok((!failures.is_empty()).then(|| {
            format!("REFERENCE FAILURE: Linux EXCLUSIVE4_1 expected INVAL, got {failures:?}. Linux acknowledged size 37 but applied it only on retry")
        }))
    }
}
