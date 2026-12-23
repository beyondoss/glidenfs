//! LINK and RENAME preserve file identity across names. RFC 8881 §§18.9 and 18.26.
use super::*;
use std::{os::unix::fs::MetadataExt, path::Path};

impl Trace<'_> {
    pub(super) fn hard_links(
        &mut self,
        peer: Peer,
        dir: &[u8],
        item: &[u8],
        backing: Option<&Path>,
        log: &mut impl Write,
    ) -> Result<Option<&'static str>> {
        // v000 and the pseudoroot have distinct fsids (checked by namespace).
        // A failed LINK or RENAME must stop before GETFH.
        for (op, name, source, target, expected) in [
            (11, "directory as link source", Some(dir), Some(dir), 21),
            (
                11,
                "file as link target directory",
                Some(item),
                Some(item),
                20,
            ),
            (11, "link into pseudoroot", Some(item), None, 18),
            (29, "rename into pseudoroot", Some(dir), None, 18),
            (29, "rename from pseudoroot", None, Some(dir), 18),
        ] {
            let expected = if peer == Peer::Linux && (source.is_none() || target.is_none()) {
                30
            } else {
                expected
            };
            let mut req = self.sequence(name, 6, true)?;
            for (fh, save) in [(source, true), (target, false)] {
                if let Some(h) = fh {
                    req.args.putfh(h)?;
                } else {
                    req.args.words(&[24]);
                }
                if save {
                    req.args.words(&[32]);
                }
            }
            req.args.words(&[op]);
            if op == 29 {
                req.args
                    .opaque(if source.is_some() { b"item" } else { b"v000" })?;
            }
            req.args.opaque(b"alias")?;
            req.args.words(&[10]);
            let reply = self.exchange(&mut req, false)?;
            let mut res = Xdr(self.response(&reply, &req, expected, 5)?);
            res.op(if source.is_some() { 22 } else { 24 })?;
            res.op(32)?;
            res.op(if target.is_some() { 22 } else { 24 })?;
            res.expect("failed operation", op)?;
            res.expect("namespace status", expected)?;
            res.end()?;
            writeln!(log, "{peer:?} {name} status={expected}").map_err(|e| e.to_string())?;
        }
        // RFC 8881 section 4.2.3: the server as it ships keeps recovery state and
        // hands out persistent filehandles, as nfsd does. The unconfined
        // fixture, on a local tree, keeps none and says FH4_VOLATILE_ANY.
        let expire = if peer == Peer::GlideNfs && backing.is_some() {
            2
        } else {
            0
        };
        let before = self.describe(peer, expire, item)?;
        before.witness(backing, 1)?;
        self.list_links(peer, expire, dir, item, &before)?;
        self.entry(dir, "alias", None)?;
        self.link_item(dir, item, 0)?;
        self.entry(dir, "alias", Some(item))?;
        let linked = self.describe(peer, expire, item)?;
        linked.witness(backing, 2)?;
        self.list_links(peer, expire, dir, item, &linked)?;
        let link = before.transition(&linked, peer)?;
        self.link_item(dir, item, 17)?;
        ensure(
            self.describe(peer, expire, item)? == linked,
            "duplicate LINK changed metadata",
        )?;
        self.remove(dir, "alias")?;
        self.entry(dir, "alias", None)?;
        self.entry(dir, "item", Some(item))?;
        let after = self.describe(peer, expire, item)?;
        after.witness(backing, 1)?;
        self.list_links(peer, expire, dir, item, &after)?;
        writeln!(
            log,
            "{peer:?} LINK and REMOVE fileid={} numlinks 1/2/1 change={}/{}/{} backing={}",
            after.ino,
            before.change,
            linked.change,
            after.change,
            backing.is_some()
        )
        .map_err(|e| e.to_string())?;
        let removal = linked.transition(&after, peer)?;
        let finding = link.or(removal);
        if let Some(message) = finding {
            writeln!(log, "{message}").map_err(|e| e.to_string())?;
        }
        ensure(
            after.change != before.change || (link.is_some() && removal.is_some()),
            "reused change after REMOVE",
        )?;
        Ok(finding)
    }

    fn list_links(
        &mut self,
        peer: Peer,
        expire: u32,
        dir: &[u8],
        item: &[u8],
        expected: &Object,
    ) -> Result<()> {
        let mut req = self.sequence("READDIR linked attributes", 3, false)?;
        req.args.putfh(dir)?;
        req.args.words(&[26, 0, 0, 0, 0, 2048, 4096, 3]);
        req.args.words(&mask(peer));
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(26)?;
        res.quad()?;
        let mut names = std::collections::BTreeSet::from([&b"item"[..], &b"data"[..]]);
        if expected.links == 2 {
            names.insert(b"alias");
        }
        let mut cookies = std::collections::BTreeSet::new();
        while res.boolean()? {
            let cookie = res.quad()?;
            ensure(
                cookie > 2 && cookies.insert(cookie),
                "invalid directory cookie",
            )?;
            let name = res.opaque(255)?;
            ensure(names.remove(name), "unexpected entry in link fixture")?;
            if name == b"data" {
                optional::bitmap(&mut res)?;
                res.opaque(2048)?;
            } else {
                ensure(
                    Object::read(peer, expire, &mut res, item)? == *expected,
                    "READDIR metadata disagrees with GETATTR",
                )?;
            }
        }
        ensure(
            names.is_empty() && res.boolean()?,
            "incomplete link listing",
        )?;
        res.end()
    }

    pub(in crate::wire) fn link_item(
        &mut self,
        dir: &[u8],
        item: &[u8],
        status: u32,
    ) -> Result<()> {
        let mut req = self.sequence("LINK and both handles", 8, true)?;
        req.args.putfh(item)?;
        req.args.words(&[32]);
        req.args.putfh(dir)?;
        req.args.words(&[11]);
        req.args.opaque(b"alias")?;
        req.args.words(&[10, 31, 10]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, status, if status == 0 { 8 } else { 5 })?);
        res.op(22)?;
        res.op(32)?;
        res.op(22)?;
        res.expect("LINK", 11)?;
        res.expect("LINK status", status)?;
        if status == 0 {
            self.change(&mut res, true)?;
            res.op(10)?;
            ensure(
                res.opaque(128)? == dir,
                "LINK changed target directory handle",
            )?;
            res.op(31)?;
            self.handle(res, Some(item))?;
            Ok(())
        } else {
            res.end()
        }
    }

    fn describe(&mut self, peer: Peer, expire: u32, item: &[u8]) -> Result<Object> {
        let mut req = self.sequence("GETATTR linked file", 4, false)?;
        req.args.putfh(item)?;
        req.args.words(&[9, 3]);
        req.args.words(&mask(peer));
        req.args.words(&[10]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(9)?;
        let object = Object::read(peer, expire, &mut res, item)?;
        self.handle(res, Some(item))?;
        Ok(object)
    }
}

// The 40 readable attributes both peers return, independently enumerated (GlideNFS adds fs_charset_cap).
// Linux supports additional attributes outside this request.
const MASK: [u32; 3] = [0xfcf8_8fff, 0x00b8_be3e, 0x800];
// fs_charset_cap (attribute 76) is advertised by GlideNFS and requested from it only; the Linux
// reference does not support it.
const FS_CHARSET_CAP: u32 = 1 << 12;
fn mask(peer: Peer) -> [u32; 3] {
    [
        MASK[0],
        MASK[1],
        MASK[2]
            | if peer == Peer::GlideNfs {
                FS_CHARSET_CAP
            } else {
                0
            },
    ]
}
type Stamp = (i64, u32);
pub(super) fn stamp(x: &mut Xdr<'_>) -> Result<Stamp> {
    let seconds = i64::from_be_bytes(x.fixed()?);
    let nanos = x.word()?;
    ensure(nanos < 1_000_000_000, "invalid nfstime4")?;
    Ok((seconds, nanos))
}

impl Xdr<'_> {
    pub(in crate::wire) fn metadata_and_modify(&mut self) -> Result<(Stamp, Stamp)> {
        Ok((stamp(self)?, stamp(self)?))
    }
}

fn capacity(x: &mut Xdr<'_>) -> Result<()> {
    let (available, free, total) = (x.quad()?, x.quad()?, x.quad()?);
    ensure(
        available <= free && free <= total && total > 0,
        "invalid capacity counters",
    )
}

#[derive(Debug, PartialEq, Eq)]
struct Object {
    fsid: [u8; 16],
    ino: u64,
    change: u64,
    links: u32,
    allocated: u64,
    accessed: Stamp,
    metadata: Stamp,
    modified: Stamp,
}

impl Object {
    fn read(peer: Peer, expire: u32, res: &mut Xdr<'_>, handle: &[u8]) -> Result<Self> {
        let requested = optional::bitmap(res)?;
        let m = mask(peer);
        let expected = u128::from(m[0]) | (u128::from(m[1]) << 32) | (u128::from(m[2]) << 64);
        ensure(requested == expected, "incomplete GETATTR reply")?;
        let mut x = Xdr(res.opaque(2048)?);
        let supported = optional::bitmap(&mut x)?;
        let expected = expected | (1 << 48) | (1 << 54);
        ensure(
            supported & expected == expected,
            "returned unadvertised attributes",
        )?;
        let local = peer == Peer::GlideNfs;
        if local {
            ensure(supported == expected, "new attribute requires coverage")?;
        }
        x.expect("regular file", 1)?;
        x.expect("fh_expire_type", expire)?;
        let change = x.quad()?;
        ensure(x.quad()? == 31, "size mismatch")?;
        ensure(
            x.boolean()? && x.boolean()? && !x.boolean()?,
            "link or named attribute capabilities",
        )?;
        let fsid = x.fixed()?;
        ensure(x.boolean()?, "expected unique_handles")?;
        x.expect("lease_time", if local { 90 } else { 12 })?;
        x.expect("rdattr_error", 0)?;
        ensure(x.boolean()?, "expected cansettime")?;
        ensure(x.opaque(128)? == handle, "filehandle differs from GETFH")?;
        let ino = x.quad()?;
        capacity(&mut x)?;
        ensure(x.boolean()?, "non-homogeneous fixture")?;
        ensure(x.quad()? >= FILE as u64, "maxfilesize below seeded file")?;
        ensure(x.word()? >= 2, "maxlink below two")?;
        x.expect("maxname", 255)?;
        for _ in 0..2 {
            let max = x.quad()?;
            ensure(
                max >= 4096 && (!local || max == 1 << 20),
                "maxread or maxwrite",
            )?;
        }
        x.expect("owner read/write mode", 0o600)?;
        ensure(x.boolean()?, "silent truncation")?;
        let links = x.word()?;
        for _ in 0..2 {
            ensure(
                x.opaque(128)? == b"1000",
                "unexpected mapped owner or group",
            )?;
        }
        ensure(x.quad()? == 0, "regular file rawdev")?;
        capacity(&mut x)?;
        let allocated = x.quad()?;
        let accessed = stamp(&mut x)?;
        ensure(stamp(&mut x)? > (0, 0), "invalid time delta")?;
        let (metadata, modified) = x.metadata_and_modify()?;
        ensure(x.quad()? == ino, "non-mountpoint mounted_on_fileid")?;
        let exclusive = optional::bitmap(&mut x)?;
        let required = 1 << 4 | 1 << 33 | 1 << 36 | 1 << 37;
        ensure(
            exclusive & required == required && exclusive & (1 << 48 | 1 << 54) == 0,
            "exclusive fixture attribute assumptions",
        )?;
        ensure(
            exclusive & !supported == 0,
            "exclusive mask exceeds supported attributes",
        )?;
        if local {
            ensure(exclusive == required, "exclusive-create attributes")?;
        }
        if local {
            // RFC 8881 §14.4 (fs_charset_cap): FSCHARSET_CAP4_CONTAINS_NON_UTF8 = 0x1; GlideNFS
            // stores names as bytes, so it must say names may be non-UTF-8 and not claim
            // ALLOWS_ONLY_UTF8 (0x2).
            ensure(x.word()? == 1, "fs_charset_cap is CONTAINS_NON_UTF8")?;
        }
        x.end()?;
        Ok(Self {
            fsid,
            ino,
            change,
            links,
            allocated,
            accessed,
            metadata,
            modified,
        })
    }

    fn transition(&self, next: &Self, peer: Peer) -> Result<Option<&'static str>> {
        ensure(
            self.ino == next.ino && self.fsid == next.fsid,
            "file identity changed",
        )?;
        ensure(
            self.modified == next.modified && self.allocated == next.allocated,
            "link changed file data metadata",
        )?;
        if self.change != next.change {
            return Ok(None);
        }
        // Preserve the reference failure without relaxing the server check.
        if peer == Peer::Linux && self.metadata == next.metadata {
            return Ok(Some(
                "REFERENCE FAILURE: Linux reused change across different link counts at identical ctime",
            ));
        }
        Err("link count changed without change attribute".into())
    }

    fn witness(&self, backing: Option<&Path>, links: u32) -> Result<()> {
        ensure(self.links == links, "incorrect numlinks")?;
        let Some(root) = backing else { return Ok(()) };
        let file = root
            .join("item")
            .symlink_metadata()
            .map_err(|e| e.to_string())?;
        ensure(
            file.is_file()
                && file.ino() == self.ino
                && file.nlink() == u64::from(links)
                && file.mode() & 0o7777 == 0o600
                && file.len() == 31
                && file.blocks() * 512 == self.allocated,
            "wire metadata differs from backing inode",
        )?;
        for ((sec, nano), observed) in [
            (self.modified, (file.mtime(), file.mtime_nsec())),
            (self.accessed, (file.atime(), file.atime_nsec())),
            (self.metadata, (file.ctime(), file.ctime_nsec())),
        ] {
            ensure(
                (sec, i64::from(nano)) == observed,
                "wire timestamp differs from backing inode",
            )?;
        }
        match root.join("alias").symlink_metadata() {
            Ok(alias) if links == 2 => ensure(
                alias.dev() == file.dev() && alias.ino() == file.ino(),
                "alias has a different backing inode",
            ),
            Err(e) if links == 1 && e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err("unexpected backing alias".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object() -> Object {
        Object {
            fsid: [0; 16],
            ino: 3,
            change: 1,
            links: 1,
            allocated: 4096,
            accessed: (10, 0),
            metadata: (10, 0),
            modified: (10, 0),
        }
    }

    #[test]
    fn a_reference_collision_never_excuses_the_candidate() -> Result<()> {
        let before = object();
        let mut linked = Object {
            links: 2,
            ..object()
        };
        assert!(before.transition(&linked, Peer::Linux)?.is_some());
        assert!(before.transition(&linked, Peer::GlideNfs).is_err());
        linked.metadata = (10, 1);
        assert!(before.transition(&linked, Peer::Linux).is_err());
        linked.change += 1;
        assert_eq!(before.transition(&linked, Peer::GlideNfs)?, None);
        Ok(())
    }

    #[test]
    fn reject_different_inodes_or_modified_data() {
        let before = object();
        assert!(before.witness(None, 2).is_err());
        for linked in [
            Object { ino: 4, ..object() },
            Object {
                fsid: [1; 16],
                ..object()
            },
            Object {
                allocated: 0,
                ..object()
            },
            Object {
                modified: (11, 0),
                ..object()
            },
        ] {
            let changed = Object {
                links: 2,
                change: 2,
                ..linked
            };
            assert!(before.transition(&changed, Peer::GlideNfs).is_err());
            assert!(
                before
                    .transition(
                        &Object {
                            change: 1,
                            ..changed
                        },
                        Peer::Linux
                    )
                    .is_err()
            );
        }
    }
}
