//! RFC 8881 §§3.3, 5.8 and 18.30. Independently encode both settime4 arms.
use super::*;
use std::{os::unix::fs::MetadataExt, path::Path};

const ACCESS: u32 = 1 << 16;
const MODIFY: u32 = 1 << 22;
const READ: u32 = (1 << 15) | (1 << 20) | (1 << 21);

#[derive(Debug, PartialEq)]
struct Times {
    change: u64,
    access: (i64, u32),
    metadata: (i64, u32),
    modified: (i64, u32),
}

impl Times {
    fn check(&self, root: Option<&Path>) -> Result<()> {
        let Some(root) = root else { return Ok(()) };
        let inode = root
            .join("item")
            .symlink_metadata()
            .map_err(|e| e.to_string())?;
        for ((sec, ns), actual) in [
            (self.access, (inode.atime(), inode.atime_nsec())),
            (self.metadata, (inode.ctime(), inode.ctime_nsec())),
            (self.modified, (inode.mtime(), inode.mtime_nsec())),
        ] {
            ensure((sec, i64::from(ns)) == actual, "SETATTR differs from inode")?;
        }
        Ok(())
    }
}

impl Trace<'_> {
    fn time_request(&mut self, fh: &[u8], mask: u32, values: &[u32]) -> Result<Request> {
        let mut req = self.sequence("file timestamps", if mask == 0 { 3 } else { 4 }, true)?;
        req.args.putfh(fh)?;
        if mask != 0 {
            req.replay = true;
            req.args
                .words(&[34, 0, 0, 0, 0, 2, 0, mask, size(values.len() * 4)?]);
            req.args.words(values);
        }
        req.args.words(&[9, 2, 8, READ]);
        Ok(req)
    }

    fn times(&mut self, fh: &[u8], mask: u32, values: &[u32]) -> Result<Times> {
        let req = self.time_request(fh, mask, values)?;
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        if mask != 0 {
            res.op(34)?;
            ensure(
                optional::bitmap(&mut res)? == u128::from(mask) << 32,
                "wrong time attrsset",
            )?;
        }
        res.op(9)?;
        ensure(
            optional::bitmap(&mut res)? == (u128::from(READ) << 32) | 8,
            "missing timestamps",
        )?;
        let mut x = Xdr(res.opaque(44)?);
        let times = Times {
            change: x.quad()?,
            access: links::stamp(&mut x)?,
            metadata: links::stamp(&mut x)?,
            modified: links::stamp(&mut x)?,
        };
        x.end()?;
        res.end()?;
        Ok(times)
    }

    pub(super) fn explicit_times(&mut self, fh: &[u8]) -> Result<()> {
        let old = self.times(fh, 0, &[])?;
        let set = self.times(
            fh,
            ACCESS | MODIFY,
            &[
                1,
                u32::MAX,
                u32::MAX,
                500_000_000,
                1,
                0,
                1_345_678_901,
                987_654_321,
            ],
        )?;
        ensure(
            set.access == (-1, 500_000_000) && set.modified == (1_345_678_901, 987_654_321),
            &format!("wrong explicit timestamps {set:?}"),
        )?;
        ensure(
            set.change != old.change && self.times(fh, 0, &[])? == set,
            "change or replay mismatch",
        )?;
        let attrs = [
            2,
            0,
            (1 << 15) | (1 << 21),
            24,
            u32::MAX,
            u32::MAX,
            500_000_000,
            0,
            1_345_678_901,
            987_654_321,
        ];
        self.predicate("VERIFY timestamps", fh, 37, &attrs, 0)?;
        self.predicate("NVERIFY timestamps", fh, 17, &attrs, 10009)
    }

    pub(super) fn link_times(&mut self, link: &[u8], target: &[u8]) -> Result<()> {
        let before = self.times(target, 0, &[])?;
        self.explicit_times(link)?;
        ensure(
            self.times(target, 0, &[])? == before,
            "SETATTR followed symlink",
        )
    }

    pub(super) fn time_updates(
        &mut self,
        fh: &[u8],
        root: Option<&Path>,
        log: &mut impl Write,
    ) -> Result<()> {
        self.explicit_times(fh)?;
        let start = self.times(fh, 0, &[])?;
        start.check(root)?;
        let m = self.times(fh, MODIFY, &[1, 0, 3, 999_999_999])?;
        ensure(
            m.modified == (3, 999_999_999) && m.access == start.access && m.change != start.change,
            "mtime update",
        )?;
        m.check(root)?;
        let a = self.times(fh, ACCESS, &[0])?;
        ensure(
            a.access == a.metadata && a.modified == m.modified && a.change != m.change,
            "server atime update",
        )?;
        a.check(root)?;
        let now = self.times(fh, ACCESS | MODIFY, &[0, 0])?;
        ensure(
            now.modified == now.access && now.access == now.metadata && now.change != a.change,
            "server time pair",
        )?;
        now.check(root)?;
        ensure(
            self.times(fh, 0, &[])? == now,
            "server time replay reapplied",
        )?;
        for (invalid, status) in [
            (&[1, 0, 2, 1_000_000_000][..], 22),
            (&[2], 10036),
            (&[1, 0, 2], 10036),
        ] {
            let mut mixed = vec![1, 0, 5, 1];
            mixed.extend_from_slice(invalid);
            let mut req = self.time_request(fh, ACCESS | MODIFY, &mixed)?;
            for replay in [false, true] {
                let reply = self.exchange(&mut req, replay)?;
                let mut res = Xdr(self.response(&reply, &req, status, 3)?);
                res.op(22)?;
                res.expect("SETATTR", 34)?;
                res.expect("invalid time", status)?;
                ensure(optional::bitmap(&mut res)? == 0, "partial timestamp update")?;
                res.end()?;
            }
            ensure(
                self.times(fh, 0, &[])? == now,
                "failed time SETATTR mutated file",
            )?;
            now.check(root)?;
        }
        writeln!(
            log,
            "SETATTR timestamps explicit={start:?} server={now:?} invalid and replay checked"
        )
        .map_err(|e| e.to_string())
    }
}
