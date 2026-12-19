//! RFC 8881 §18.23.3. Two independent clients, one mutable directory.
use super::*;

const FILEID: u32 = 1 << 20;
const FIRST: &str = "newcaseA";
const SECOND: &str = "newcaseB";
const ONE: u32 = 72;
const ALL: u32 = 512;

#[derive(Debug)]
struct Page {
    verifier: u64,
    entries: Vec<(String, u64, u64)>,
    eof: bool,
}

impl Page {
    fn decode(reply: &[u8], max: u32) -> Result<Self> {
        let mut res = Xdr(reply);
        res.op(22)?;
        res.op(26)?;
        ensure(size(res.0.len())? <= max, "maxcount exceeded")?;
        let verifier = res.quad()?;
        let mut entries = Vec::new();
        let mut names = HashSet::new();
        let mut cookies = HashSet::new();
        while res.boolean()? {
            let cookie = res.quad()?;
            ensure(
                cookie > 2 && cookies.insert(cookie),
                "reserved or repeated cookie",
            )?;
            let name = std::str::from_utf8(res.opaque(255)?).map_err(|_| "invalid name")?;
            ensure(names.insert(name), "duplicate name")?;
            res.expect("bitmap length", 1)?;
            res.expect("fileid bit", FILEID)?;
            res.expect("fileid length", 8)?;
            entries.push((name.to_owned(), res.quad()?, cookie));
        }
        let eof = res.boolean()?;
        res.end()?;
        ensure(eof || !entries.is_empty(), "stalled listing")?;
        Ok(Self {
            verifier,
            entries,
            eof,
        })
    }

    fn cursor(&self) -> Result<Cursor> {
        let (_, _, cookie) = self.entries.last().ok_or("missing continuation cookie")?;
        Ok(Cursor {
            cookie: *cookie,
            verifier: self.verifier,
        })
    }

    fn validate(&self, expected: &HashMap<String, u64>, complete: bool) -> Result<()> {
        ensure(self.eof, "missing EOF")?;
        if complete {
            ensure(self.entries.len() == expected.len(), "incomplete directory")?;
        }
        for (name, id, _) in &self.entries {
            ensure(expected.get(name) == Some(id), "unexpected name or fileid")?;
        }
        Ok(())
    }
}

impl Trace<'_> {
    fn page(&mut self, dir: &[u8], pos: Cursor, max: u32) -> Result<Page> {
        let req = self.list_request(dir, pos, max, FILEID)?;
        Page::decode(&self.rpc(req)?, max)
    }

    fn file_id(&mut self, fh: &[u8]) -> Result<u64> {
        let mut req = self.sequence("GETATTR fileid", 3, false)?;
        req.args.putfh(fh)?;
        req.args.words(&[9, 1, FILEID]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(9)?;
        res.expect("bitmap length", 1)?;
        res.expect("fileid bit", FILEID)?;
        res.expect("fileid length", 8)?;
        let id = res.quad()?;
        res.end()?;
        Ok(id)
    }

    fn bounds(
        &mut self,
        dir: &[u8],
        peer: Peer,
        names: &HashMap<String, u64>,
        log: &mut impl Write,
    ) -> Result<()> {
        let scan = self.page(dir, Cursor::default(), ALL)?;
        scan.validate(names, true)?;
        let first = self.page(dir, Cursor::default(), ONE)?;
        ensure(
            first.entries.len() == 1 && !first.eof && scan.entries.first() == first.entries.first(),
            "expected first entry only",
        )?;
        let saved = first.cursor()?;
        let rest = self.page(dir, saved, ALL)?;
        ensure(
            rest.eof && scan.entries.get(1..) == Some(rest.entries.as_slice()),
            "skipped or repeated name on resume",
        )?;
        ensure(
            scan.verifier == saved.verifier && rest.verifier == saved.verifier,
            "changed verifier on stable directory",
        )?;
        let end = self.page(dir, rest.cursor()?, 16)?;
        ensure(
            end.eof && end.entries.is_empty(),
            "EOF cookie restarted directory",
        )?;
        writeln!(
            log,
            "{peer:?} first cookie={} verifier={} stable scan and EOF",
            saved.cookie, saved.verifier
        )
        .map_err(|e| e.to_string())?;
        for cookie in [1, 2, u64::MAX] {
            let req = self.list_request(dir, Cursor { cookie, ..saved }, ALL, FILEID)?;
            let status = if peer == Peer::Linux && cookie == u64::MAX {
                22
            } else {
                BAD_COOKIE
            };
            self.rejected_page(req, status)
                .map_err(|e| format!("cookie {cookie}: {e}"))?;
            writeln!(log, "cookie={cookie} status={status}").map_err(|e| e.to_string())?;
        }
        let req = self.list_request(
            dir,
            Cursor {
                cookie: 0,
                verifier: 1,
            },
            ALL,
            FILEID,
        )?;
        self.rejected_page(req, BAD_COOKIE)
            .map_err(|e| format!("nonzero initial verifier: {e}"))?;
        let altered = Cursor {
            verifier: !saved.verifier,
            ..saved
        };
        if peer == Peer::Linux {
            let page = self.page(dir, altered, ALL)?;
            ensure(
                page.verifier == altered.verifier && page.entries == rest.entries && page.eof,
                "unexpected Linux altered-verifier result",
            )?;
        } else {
            let req = self.list_request(dir, altered, ALL, FILEID)?;
            self.rejected_page(req, NOT_SAME)?;
        }
        self.page_sizes(dir, peer, &first, log)
    }

    fn page_sizes(
        &mut self,
        dir: &[u8],
        peer: Peer,
        first: &Page,
        log: &mut impl Write,
    ) -> Result<()> {
        // 16 bytes of verifier and list trailer, 36 per entry excluding padded name.
        let (name, _, _) = first.entries.first().ok_or("no first entry")?;
        let fit = 52 + size(name.len())?.next_multiple_of(4);
        for cache in [true, false] {
            for max in 0..fit {
                let req = self.page_request(dir, Cursor::default(), max, FILEID, cache)?;
                let status = if peer == Peer::Linux && (16..32).contains(&max) {
                    if cache { 10067 } else { 10066 }
                } else {
                    TOO_SMALL
                };
                self.rejected_page(req, status)
                    .map_err(|e| format!("maxcount {max} cache={cache}: {e}"))?;
            }
            let req = self.page_request(dir, Cursor::default(), fit, FILEID, cache)?;
            let exact = Page::decode(&self.rpc(req)?, fit)?;
            ensure(
                exact.entries == first.entries && !exact.eof && exact.verifier == first.verifier,
                "wrong exact-fit page",
            )?;
            writeln!(log, "maxcount 0..={fit} cache={cache} exact fit verified")
                .map_err(|e| e.to_string())?;
        }
        if peer == Peer::Linux {
            let issue = "REFERENCE FAILURE: Linux READDIR maxcount 16..=31 returned REP_TOO_BIG_TO_CACHE or REP_TOO_BIG instead of TOOSMALL";
            eprintln!("{issue}");
            writeln!(log, "{issue}").map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn after_mutation(
        &mut self,
        peer: Peer,
        dir: &[u8],
        prefix: &Page,
        names: &HashMap<String, u64>,
    ) -> Result<()> {
        let cursor = prefix.cursor()?;
        if peer == Peer::GlideNfs {
            let req = self.list_request(dir, cursor, ALL, FILEID)?;
            return self.rejected_page(req, NOT_SAME);
        }
        // Linux ext4 can continue by position. The moved entry may have
        // crossed the cursor, but both untouched names should survive once.
        let continued = self.page(dir, cursor, ALL)?;
        continued.validate(names, false)?;
        for stable in ["data", "item"] {
            let count = prefix
                .entries
                .iter()
                .chain(&continued.entries)
                .filter(|(name, _, _)| name == stable)
                .count();
            ensure(
                count == 1,
                "Linux continuation lost or repeated an unchanged entry",
            )?;
        }
        Ok(())
    }

    // Send one RPC on this connection before issuing a second client's
    // call. Leave the first reply unread until the other client returns.
    fn overlap<T>(
        &mut self,
        mut req: Request,
        during: impl FnOnce() -> Result<T>,
    ) -> Result<(Vec<u8>, T)> {
        let xid = self.number(&mut req, false)?;
        let Channel::Live { stream, capture } = &mut self.channel else {
            return Err("expected live directory client".into());
        };
        transport::write_frame(*capture, &req.args.0, 0)?;
        transport::send_call(stream, &req.args.0)?;
        let observed = during()?;
        let reply = transport::record(*stream)?;
        transport::write_frame(*capture, &reply, 0)?;
        let mut res = Xdr(&reply);
        res.expect("unread XID", xid)?;
        Ok((self.envelope(res.0, &req)?.to_vec(), observed))
    }
}

pub(crate) fn check(
    clients: [(TcpStream, std::fs::File); 2],
    nonce: u64,
    peer: Peer,
    log: &mut impl Write,
    mut witness: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    let [(mut a, mut ac), (mut b, mut bc)] = clients;
    let mut reader = Trace::new(
        Channel::Live {
            stream: &mut a,
            capture: &mut ac,
        },
        nonce,
        "reader".into(),
    );
    let mut writer = Trace::new(
        Channel::Live {
            stream: &mut b,
            capture: &mut bc,
        },
        !nonce,
        "writer".into(),
    );
    let (left, _, dir) = reader.setup()?;
    let (right, owner, other) = writer.setup()?;
    ensure(
        left != right && reader.session != writer.session && dir == other,
        "expected distinct clients on one directory",
    )?;
    let mut names = HashMap::new();
    for name in ["data", "item"] {
        let fh = reader.resolve(Some(&dir), name)?;
        names.insert(name.to_owned(), reader.file_id(&fh)?);
    }
    let start = reader.page(&dir, Cursor::default(), ONE)?;
    let file = writer.open(&other, right, &owner, FIRST, true, None)?;
    writer.write_payload(&file, 0, 2, &[0x5a; BLOCK])?;
    writer.close(&file, true)?;
    let id = reader.file_id(&file.handle)?;
    names.insert(FIRST.into(), id);
    reader.after_mutation(peer, &dir, &start, &names)?;
    witness(FIRST)?;
    reader.bounds(&dir, peer, &names, log)?;
    ensure(
        names.values().copied().collect::<HashSet<_>>().len() == 3,
        "fixture identities alias",
    )?;
    let mut old = FIRST;
    let mut new = SECOND;
    let mut before = reader.object_change(&dir)?;
    for round in 0..16 {
        let prefix = reader.page(&dir, Cursor::default(), ONE)?;
        ensure(prefix.entries.len() == 1 && !prefix.eof, "bad prefix")?;
        let saved = prefix.cursor()?;
        let (name, first_id, _) = prefix.entries.first().ok_or("empty prefix")?;
        ensure(
            names.get(name) == Some(first_id),
            "invalid pre-rename entry",
        )?;
        let rename = writer.rename_request(&other, old, new)?;
        let (reply, raced) = if round % 2 == 0 {
            writer.overlap(rename, || reader.page(&dir, Cursor::default(), ALL))?
        } else {
            let list = reader.list_request(&dir, Cursor::default(), ALL, FILEID)?;
            let (reply, change) = reader.overlap(list, || writer.rpc(rename))?;
            (change, Page::decode(&reply, ALL)?)
        };
        let after = reader.object_change(&dir)?;
        ensure(before != after, "RENAME did not change directory")?;
        writer.rename_result(&reply, Some(after))?;
        let was_old = raced.validate(&names, true).is_ok();
        names.remove(old);
        names.insert(new.into(), id);
        if !was_old {
            raced.validate(&names, true)?;
        }
        if peer == Peer::GlideNfs {
            ensure(
                raced.verifier == if was_old { before } else { after },
                "torn directory snapshot",
            )?;
        }
        reader.after_mutation(peer, &dir, &prefix, &names)?;
        reader.entry(&dir, old, None)?;
        reader.entry(&dir, new, Some(&file.handle))?;
        let fresh = reader.page(&dir, Cursor::default(), ALL)?;
        fresh.validate(&names, true)?;
        if peer == Peer::GlideNfs {
            ensure(
                saved.verifier == before && fresh.verifier == after,
                "stale verifier on new request",
            )?;
        }
        witness(new)?;
        writeln!(
            log,
            "round={round} before={before} after={after} observed={} fresh_verifier={}",
            if was_old { old } else { new },
            fresh.verifier
        )
        .map_err(|e| e.to_string())?;
        std::mem::swap(&mut old, &mut new);
        before = after;
    }
    let prefix = reader.page(&dir, Cursor::default(), ONE)?;
    writer.remove(&other, old)?;
    names.remove(old);
    reader.after_mutation(peer, &dir, &prefix, &names)?;
    reader
        .page(&dir, Cursor::default(), ALL)?
        .validate(&names, true)?;
    reader.entry(&dir, old, None)?;
    writeln!(
        log,
        "{peer:?} CREATE, 16 RENAMEs and REMOVE with open cursors verified"
    )
    .map_err(|e| e.to_string())?;
    reader.destroy(left)?;
    writer.destroy(right)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_and_incomplete_pages_are_rejected() -> Result<()> {
        let page = |second: &str, cookie: u64, id: u64, limit| {
            let mut reply = Call::default();
            reply.words(&[22, 0, 26, 0, 0, 9]);
            for (name, cookie, id) in [("item", 3, 7), (second, cookie, id)] {
                reply.words(&[1]);
                reply.quad(cookie);
                reply.opaque(name.as_bytes())?;
                reply.words(&[1, FILEID, 8]);
                reply.quad(id);
            }
            reply.words(&[0, 1]);
            Page::decode(&reply.0, limit)
        };
        let mut names = HashMap::from([("item".to_owned(), 7), ("data".to_owned(), 8)]);
        let good = page("data", 4, 8, 96)?;
        good.validate(&names, true)?;
        for cookie in 0..=3 {
            assert!(page("data", cookie, 8, 96).is_err());
        }
        assert!(page("item", 4, 7, 96).is_err());
        assert!(page("data", 4, 8, 95).is_err());
        assert!(page("data", 4, 7, 96)?.validate(&names, true).is_err());
        names.insert(FIRST.to_owned(), 9);
        assert!(good.validate(&names, true).is_err());
        Ok(())
    }
}
