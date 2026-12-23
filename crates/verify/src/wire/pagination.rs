//! Interleaved READDIR clients. Treat cookies as opaque and compare every
//! name with the independently seeded backing directory.
use super::*;
use std::collections::HashMap;

pub(crate) mod mutation;

const BAD_COOKIE: u32 = 10003;
const NOT_SAME: u32 = 10027;
const TOO_SMALL: u32 = 10005;
const FILEHANDLE: u32 = 1 << 19;

#[derive(Default, Clone, Copy)]
struct Cursor {
    cookie: u64,
    verifier: u64,
}

#[derive(Default)]
struct Scan {
    next: Cursor,
    first: Option<Cursor>,
    pages: usize,
    eof: bool,
    names: HashMap<String, u64>,
    cookies: HashSet<u64>,
}

impl Trace<'_> {
    fn list_request(
        &mut self,
        dir: &[u8],
        pos: Cursor,
        max: u32,
        attributes: u32,
    ) -> Result<Request> {
        self.page_request(dir, pos, max, attributes, true)
    }

    fn page_request(
        &mut self,
        dir: &[u8],
        pos: Cursor,
        max: u32,
        attributes: u32,
        cache: bool,
    ) -> Result<Request> {
        let mut req = self.sequence("READDIR", 3, cache)?;
        req.args.putfh(dir)?;
        req.args.words(&[26]);
        req.args.quad(pos.cookie);
        req.args.quad(pos.verifier);
        req.args.words(&[max, max, 1, attributes]);
        Ok(req)
    }

    fn rejected_page(&mut self, mut req: Request, status: u32) -> Result<()> {
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, status, 3)?);
        res.op(22)?;
        res.expect("READDIR", 26)?;
        res.expect("READDIR status", status)?;
        res.end()
    }

    fn handle_page(
        &mut self,
        dir: &[u8],
        descriptors: impl Fn() -> Result<(usize, Vec<String>)>,
        log: &mut impl Write,
    ) -> Result<()> {
        // Local fixture has 16-byte handles and two five-byte names.
        // Verifier, entry pointer, cookie, padded name, bitmap, opaque
        // attrlist containing the opaque handle, terminator and EOF.
        const FIT: u32 = 8 + 4 + 8 + 12 + 8 + 4 + 20 + 8;
        let (base, pinned) = descriptors()?;
        ensure(pinned.is_empty(), "fixture children already pinned")?;
        let req = self.list_request(dir, Cursor::default(), FIT - 1, FILEHANDLE)?;
        self.rejected_page(req, TOO_SMALL)?;
        let (small, pinned) = descriptors()?;
        writeln!(
            log,
            "FILEHANDLE maxcount={} TOOSMALL descriptors={base}->{small} pinned={pinned:?}",
            FIT - 1
        )
        .map_err(|e| e.to_string())?;
        ensure(
            small == base && pinned.is_empty(),
            "TOOSMALL retained a descriptor",
        )?;

        let req = self.list_request(dir, Cursor::default(), FIT, FILEHANDLE)?;
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(26)?;
        ensure(size(res.0.len())? == FIT, "entry did not exactly fill page")?;
        res.quad()?;
        res.expect("entry follows", 1)?;
        ensure(res.quad()? > 2, "reserved cookie")?;
        let name = std::str::from_utf8(res.opaque(255)?).map_err(|_| "bad name")?;
        ensure(matches!(name, "pin-a" | "pin-b"), "unexpected name")?;
        res.expect("bitmap length", 1)?;
        res.expect("FILEHANDLE", FILEHANDLE)?;
        res.expect("attribute length", 20)?;
        let handle = res.opaque(128)?;
        ensure(handle.len() == 16, "unexpected file handle length")?;
        res.expect("list terminator", 0)?;
        res.expect("EOF", 0)?;
        res.end()?;
        let (fit, pinned) = descriptors()?;
        writeln!(
            log,
            "FILEHANDLE maxcount={FIT} returned={name} descriptors={fit} pinned={pinned:?}"
        )
        .map_err(|e| e.to_string())?;
        ensure(
            fit == base + 1 && pinned == [name],
            "descriptor set differs from returned handles",
        )?;
        let again = self.list_request(dir, Cursor::default(), FIT, FILEHANDLE)?;
        ensure(
            self.rpc(again)? == reply,
            "FILEHANDLE page changed on repeat",
        )?;
        let change = self.object_change(handle)?;
        ensure(
            self.resolve(Some(dir), name)? == handle,
            "LOOKUP and READDIR handles differ",
        )?;
        ensure(
            descriptors()? == (fit, pinned),
            "repeat or lookup changed descriptors",
        )?;
        writeln!(
            log,
            "repeated FILEHANDLE and LOOKUP matched, PUTFH GETATTR change={change}"
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn next_page(
        &mut self,
        scan: &mut Scan,
        dir: &[u8],
        max: u32,
        expected: &HashSet<String>,
    ) -> Result<()> {
        if scan.eof {
            return Ok(());
        }
        let mut req = self.list_request(dir, scan.next, max, 1 << 3)?;
        // Retry the first continuation with a fresh XID, then ask the
        // directory itself for that page again on a fresh SEQUENCE.
        req.replay = scan.pages == 1;
        let reply = self.rpc(req)?;
        if scan.pages == 1 {
            let again = self.list_request(dir, scan.next, max, 1 << 3)?;
            ensure(self.rpc(again)? == reply, "continuation changed on retry")?;
        }
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(26)?;
        ensure(size(res.0.len())? <= max, "READDIR exceeded maxcount")?;
        let verifier = res.quad()?;
        if scan.pages > 0 {
            ensure(verifier == scan.next.verifier, "unstable cookie verifier")?;
        }
        let previous = scan.names.len();
        while res.boolean()? {
            let cookie = res.quad()?;
            ensure(
                cookie > 2 && scan.cookies.insert(cookie),
                "reserved or duplicate cookie",
            )?;
            let name = std::str::from_utf8(res.opaque(255)?).map_err(|_| "invalid name")?;
            ensure(expected.contains(name), "unexpected directory entry")?;
            res.expect("bitmap length", 1)?;
            res.expect("CHANGE", 1 << 3)?;
            res.expect("attribute length", 8)?;
            ensure(
                scan.names.insert(name.into(), res.quad()?).is_none(),
                "duplicate entry",
            )?;
            scan.next = Cursor { cookie, verifier };
        }
        scan.eof = res.boolean()?;
        res.end()?;
        ensure(scan.eof || scan.names.len() > previous, "READDIR stalled")?;
        scan.first.get_or_insert(scan.next);
        scan.pages += 1;
        if scan.eof {
            ensure(
                scan.names.len() == expected.len() && scan.pages > 2,
                "incomplete scan",
            )?;
        }
        Ok(())
    }
}

pub(crate) fn check(
    streams: [&mut TcpStream; 2],
    captures: [&mut dyn Write; 2],
    nonce: u64,
    expected: &mut HashSet<String>,
    log: &mut impl Write,
    descriptors: impl Fn() -> Result<(usize, Vec<String>)>,
) -> Result<()> {
    let [left, right] = streams;
    let [a, b] = captures;
    let mut small = Trace::new(
        Channel::Live {
            stream: left,
            capture: a,
        },
        nonce,
        "small".into(),
    );
    let mut large = Trace::new(
        Channel::Live {
            stream: right,
            capture: b,
        },
        !nonce,
        "large".into(),
    );
    let (first, _, dir) = small.setup()?;
    let (second, _, other) = large.setup()?;
    let before = small.object_change(&dir)?;
    let item = small.resolve(Some(&dir), "item")?;
    let item_change = small.object_change(&item)?;
    let mut one = Scan::default();
    let mut two = Scan::default();
    while !one.eof || !two.eof {
        small.next_page(&mut one, &dir, 184, expected)?;
        large.next_page(&mut two, &other, 320, expected)?;
    }
    ensure(
        one.names == two.names && one.names.get("item") == Some(&item_change),
        "inconsistent change attributes",
    )?;
    ensure(
        large.object_change(&other)? == before,
        "directory changed during scan",
    )?;
    writeln!(
        log,
        "entries={} maxcount=184,320 pages={},{} cached retries and fresh continuations matched",
        expected.len(),
        one.pages,
        two.pages
    )
    .map_err(|e| e.to_string())?;
    let saved = one.first.ok_or("no first page")?;
    for cookie in [1, 2] {
        let req = small.list_request(&dir, Cursor { cookie, ..saved }, 184, 1 << 3)?;
        small.rejected_page(req, BAD_COOKIE)?;
    }
    large.last_change = Some(before);
    let req = large.rename_request(&other, "item", "moved")?;
    let result = large.rpc(req)?;
    let after = small.object_change(&dir)?;
    ensure(after != before, "RENAME did not change directory")?;
    large.rename_result(&result, Some(after))?;
    writeln!(
        log,
        "BAD_COOKIE 1,2 RENAME change={before}->{after} stale_cookie={} verifier={}",
        saved.cookie, saved.verifier
    )
    .map_err(|e| e.to_string())?;
    ensure(
        expected.remove("item") && expected.insert("moved".into()),
        "unexpected rename fixture",
    )?;
    // RFC 8881 §18.23.3: a cookie "SHOULD NOT" change when the directory is
    // modified: the cursor saved before the RENAME continues.
    let req = small.list_request(&dir, saved, 184, 1 << 3)?;
    let reply = small.rpc(req)?;
    let mut res = Xdr(&reply);
    res.op(22)?;
    res.op(26)?;
    ensure(
        res.quad()? == saved.verifier,
        "a RENAME changed the cookie verifier",
    )?;
    let mut fresh = Scan::default();
    while !fresh.eof {
        small.next_page(&mut fresh, &dir, 184, expected)?;
    }
    ensure(
        fresh.next.verifier == saved.verifier,
        "a restarted listing changed the cookie verifier",
    )?;
    let pins = small.resolve(Some(&dir), "pin-check")?;
    small.handle_page(&pins, descriptors, log)?;
    small.destroy(first)?;
    large.destroy(second)?;
    writeln!(
        log,
        "stale cursor continued, restarted pages={} pairs={},{}",
        fresh.pages, small.report.pairs, large.report.pairs
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}
