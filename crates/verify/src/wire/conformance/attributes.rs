//! RFC 8881 §§3.3.7 and 5.5. Verify bitmap decoding and attribute direction.
use super::*;

fn regular(x: &mut Xdr<'_>) -> Result<()> {
    x.expect("one returned bitmap word", 1)?;
    x.expect("type only", 2)?;
    x.expect("attribute bytes", 4)?;
    x.expect("NF4REG", 1)
}

fn empty(x: &mut Xdr<'_>) -> Result<()> {
    let words = x.word()?;
    for _ in 0..words {
        x.expect("no attributes changed", 0)?;
    }
    Ok(())
}

fn entries(x: &mut Xdr<'_>, kind: bool) -> Result<()> {
    x.quad()?;
    let mut names = std::collections::BTreeSet::from([&b"item"[..], &b"data"[..]]);
    let mut previous = None;
    while x.boolean()? {
        let cookie = x.quad()?;
        ensure(
            cookie > 2 && previous != Some(cookie),
            "reserved or repeated cookie",
        )?;
        previous = Some(cookie);
        ensure(names.remove(x.opaque(255)?), "unexpected directory entry")?;
        if kind {
            regular(x)?;
        } else {
            empty(x)?;
            x.expect("empty attribute list", 0)?;
        }
    }
    ensure(names.is_empty() && x.boolean()?, "missing entry or EOF")
}

impl Trace<'_> {
    pub(super) fn attributes(
        &mut self,
        peer: Peer,
        dir: &[u8],
        item: &[u8],
        log: &mut impl Write,
    ) -> Result<()> {
        for bit in [48, 54, 63, 70, 72, 74] {
            for op in [9, 26] {
                let mut req =
                    self.sequence(&format!("op {op} set-only attribute {bit}"), 4, true)?;
                req.args.putfh(if op == 9 { item } else { dir })?;
                req.args.words(&[op]);
                if op == 26 {
                    req.args.words(&[0, 0, 0, 0, 1024, 2048]);
                }
                let words = bit / 32 + 1;
                req.args.words(&[words]);
                for _ in 1..words {
                    req.args.words(&[0]);
                }
                req.args.words(&[1 << (bit % 32), 10]);
                if peer == Peer::Linux && bit >= 63 {
                    let reply = self.rpc(req)?;
                    let mut res = Xdr(&reply);
                    res.op(22)?;
                    res.op(op)?;
                    if op == 9 {
                        empty(&mut res)?;
                        res.expect("empty attribute list", 0)?;
                    } else {
                        entries(&mut res, false)?;
                    }
                    self.handle(res, Some(if op == 9 { item } else { dir }))?;
                    writeln!(log, "Linux op {op} omitted set-only attribute {bit}")
                        .map_err(|e| e.to_string())?;
                    continue;
                }
                let reply = self.exchange(&mut req, false)?;
                let mut res = Xdr(self.response(&reply, &req, 22, 3)?);
                res.op(22)?;
                res.expect("opcode", op)?;
                res.expect("set-only", 22)?;
                res.end()?;
                writeln!(log, "op {op} rejected set-only attribute {bit}")
                    .map_err(|e| e.to_string())?;
            }
        }

        let mut req = self.sequence("SETATTR type", 4, true)?;
        req.args.putfh(item)?;
        req.args.words(&[34, 0, 0, 0, 0, 1, 2, 4, 1, 10]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, 22, 3)?);
        res.op(22)?;
        res.expect("SETATTR", 34)?;
        res.expect("get-only", 22)?;
        empty(&mut res)?;
        res.end()?;
        for tail in [0, 1] {
            for op in [9, 26] {
                let handle = if op == 9 { item } else { dir };
                let mut req =
                    self.sequence(&format!("op {op} five bitmap words, last={tail}"), 4, true)?;
                req.args.putfh(handle)?;
                req.args.words(&[op]);
                if op == 26 {
                    req.args.words(&[0, 0, 0, 0, 1024, 2048]);
                }
                req.args.words(&[5, 2, 0, 0, 0, tail, 10]);
                // Linux 6.12 uses a fixed-size array decoder for READDIR.
                if peer == Peer::Linux && op == 26 {
                    let reply = self.exchange(&mut req, false)?;
                    let mut res = Xdr(self.response(&reply, &req, 10036, 3)?);
                    res.op(22)?;
                    res.expect("READDIR", 26)?;
                    res.expect("bounded Linux decoder", 10036)?;
                    res.end()?;
                    writeln!(log, "Linux READDIR five words, last={tail}, BADXDR")
                        .map_err(|e| e.to_string())?;
                    continue;
                }
                let reply = self.rpc(req)?;
                let mut res = Xdr(&reply);
                res.op(22)?;
                res.op(op)?;
                if op == 9 {
                    regular(&mut res)?;
                } else {
                    entries(&mut res, true)?;
                }
                self.handle(res, Some(handle))?;
                writeln!(
                    log,
                    "op {op} five words, last={tail}, returned type and original handle"
                )
                .map_err(|e| e.to_string())?;
            }
        }
        writeln!(log, "{peer:?} SETATTR type rejected with empty attrsset")
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_type_witness_requires_both_entries_and_eof() -> Result<()> {
        let page = |name: &[u8], cookie: u64, ty: u32, eof: u32| -> Result<()> {
            let mut reply = Call::default();
            reply.quad(0);
            for (next, file) in [(3, &b"item"[..]), (cookie, name)] {
                reply.words(&[1]);
                reply.quad(next);
                reply.opaque(file)?;
                reply.words(&[1, 2, 4, ty]);
            }
            reply.words(&[0, eof]);
            let mut x = Xdr(&reply.0);
            entries(&mut x, true)?;
            x.end()
        };
        page(b"data", 4, 1, 1)?;
        assert!(page(b"item", 4, 1, 1).is_err());
        assert!(page(b"data", 3, 1, 1).is_err());
        assert!(page(b"data", 4, 2, 1).is_err());
        assert!(page(b"data", 4, 1, 0).is_err());
        Ok(())
    }
}
