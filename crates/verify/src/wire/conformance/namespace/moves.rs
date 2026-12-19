//! RFC 8881 §§18.14, 18.26 and 18.45. Follow the same handles while
//! another client moves a subtree between two parents.
use super::*;
use std::fs::File;

#[derive(PartialEq, Eq)]
pub(crate) enum Pins {
    Hot,
    Cold,
    ParentEvicted,
    LeafEvicted,
    Other,
}

type Witness<'a> = &'a mut dyn FnMut(&str) -> Result<Pins>;

pub(super) fn parent(reply: &[u8]) -> Result<&[u8]> {
    let mut res = Xdr(reply);
    for op in [22, 16, 10] {
        res.op(op)?;
    }
    let handle = res.opaque(128)?;
    res.end()?;
    Ok(handle)
}

pub(super) fn moved(reply: &[u8], from: &[u8], to: &[u8], changes: [(u64, u64); 2]) -> Result<()> {
    let mut res = Xdr(reply);
    for op in [22, 32, 22, 29] {
        res.op(op)?;
    }
    for (before, after) in changes {
        res.boolean()?;
        ensure(before != after, "unchanged parent after RENAME")?;
        ensure(
            res.quad()? == before && res.quad()? == after,
            "RENAME change_info disagrees with GETATTR",
        )?;
    }
    res.op(10)?;
    ensure(res.opaque(128)? == to, "RENAME changed current FH")?;
    res.op(31)?;
    res.op(10)?;
    ensure(res.opaque(128)? == from, "RENAME changed saved FH")?;
    res.end()
}

impl Trace<'_> {
    pub(super) fn up_request(&mut self, handle: &[u8]) -> Result<Request> {
        let mut req = self.sequence("LOOKUPP during RENAME", 4, false)?;
        req.args.putfh(handle)?;
        req.args.words(&[16, 10]);
        Ok(req)
    }

    fn ancestry(&mut self, leaf: &[u8], path: [&[u8]; 5]) -> Result<()> {
        let mut req = self.sequence("LOOKUPP to pseudoroot", 13, true)?;
        req.args.putfh(leaf)?;
        for _ in path {
            req.args.words(&[16, 10]);
        }
        req.args.words(&[16]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, NOENT, 13)?);
        res.op(22)?;
        for expected in path {
            res.op(16)?;
            res.op(10)?;
            ensure(
                res.opaque(128)? == expected,
                "LOOKUPP returned wrong ancestor",
            )?;
        }
        res.expect("LOOKUPP", 16)?;
        res.expect("above pseudoroot", NOENT)?;
        res.end()
    }

    fn gone_directory(&mut self, handle: &[u8]) -> Result<()> {
        let mut req = self.sequence("PUTFH replaced directory", 3, true)?;
        req.args.putfh(handle)?;
        req.args.words(&[16]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, 70, 2)?);
        res.expect("PUTFH", 22)?;
        res.expect("STALE", 70)?;
        res.end()
    }

    fn rmdir(&mut self, dir: &[u8], name: &str) -> Result<()> {
        self.last_change = Some(self.object_change(dir)?);
        self.remove(dir, name)
    }
}

pub(crate) fn check(
    clients: [(TcpStream, File); 3],
    nonce: u64,
    log: &mut impl Write,
    mut local: Option<Witness<'_>>,
) -> Result<()> {
    let [first, second, (mut stream, mut capture)] = clients;
    let mut clients = [first, second];
    let [mut reader, mut writer] = Trace::directory_clients(&mut clients, nonce);
    let mut churn = Trace::new(
        Channel::Live {
            stream: &mut stream,
            capture: &mut capture,
        },
        nonce ^ 1,
        "churn".into(),
    );
    let (a, _, base) = reader.setup()?;
    let (b, _, dir) = writer.setup()?;
    ensure(
        a != b && reader.session != writer.session && dir == base,
        "expected independent clients on one directory",
    )?;
    let (c, _, shared) = churn.setup()?;
    ensure(
        c != a
            && c != b
            && churn.session != reader.session
            && churn.session != writer.session
            && shared == base,
        "expected independent pressure client on the same directory",
    )?;
    let mut pressure = Vec::new();
    for i in 0..32 {
        let name = format!("pressure-{i}");
        let fh = churn.mkdir(&shared, &name)?;
        pressure.push((name, fh));
    }
    let mut req = reader.sequence("root and volume handles", 5, true)?;
    req.args.words(&[24, 10, 15]);
    req.args.opaque(b"v000")?;
    req.args.words(&[10]);
    let reply = reader.rpc(req)?;
    let mut res = Xdr(&reply);
    res.op(24)?;
    res.op(10)?;
    let root = res.opaque(128)?;
    res.op(15)?;
    res.op(10)?;
    let volume = res.opaque(128)?;
    res.end()?;
    ensure(
        reader.handles.contains(volume) && root != volume,
        "unexpected export root",
    )?;

    let left = writer.mkdir(&dir, "left")?;
    let right = writer.mkdir(&dir, "right")?;
    let kid = writer.mkdir(&left, "kid")?;
    let leaf = writer.mkdir(&kid, "leaf")?;
    let victim = writer.mkdir(&right, "kid")?;
    reader.entry(&left, "kid", Some(&kid))?;
    reader.entry(&right, "kid", Some(&victim))?;
    reader.ancestry(&leaf, [&kid, &left, &dir, volume, root])?;
    if let Some(check) = &mut local {
        ensure(check("left")? == Pins::Hot, "missing initial descriptors")?;
    }
    let mut source = (&left, "left");
    let mut target = (&right, "right");
    for round in 0..16 {
        let (from, old) = source;
        let (to, new) = target;
        let before = [reader.object_change(from)?, reader.object_change(to)?];
        let rename = writer.move_request(from, "kid", to, "kid")?;
        let lookup = reader.up_request(&kid)?;
        // Keep both replies unread. Reopen the original leaf between
        // two sweeps and check its parent through the same third client.
        let sweep = || -> Result<()> {
            for pass in 0..2 {
                for (name, fh) in &pressure {
                    churn.entry(&shared, name, Some(fh))?;
                }
                if pass == 0 {
                    let req = churn.up_request(&leaf)?;
                    ensure(
                        parent(&churn.rpc(req)?)? == kid,
                        "wrong parent on leaf reopen",
                    )?;
                }
            }
            Ok(())
        };
        let (reply, raced) = if round % 2 == 0 {
            let (rename, (lookup, ())) =
                writer.overlap(rename, || reader.overlap(lookup, sweep))?;
            (rename, lookup)
        } else {
            let (lookup, (rename, ())) =
                reader.overlap(lookup, || writer.overlap(rename, sweep))?;
            (rename, lookup)
        };
        if let Some(check) = &mut local {
            ensure(
                matches!(check(new)?, Pins::Cold | Pins::LeafEvicted),
                "pressure did not evict the original leaf",
            )?;
        }
        let seen = parent(&raced)?;
        ensure(seen == from || seen == to, "unrelated parent during RENAME")?;
        let [first, second] = before;
        moved(
            &reply,
            from,
            to,
            [
                (first, reader.object_change(from)?),
                (second, reader.object_change(to)?),
            ],
        )?;
        if round == 0 {
            reader.gone_directory(&victim)?;
        }
        if let Some(check) = &mut local {
            reader.object_change(&leaf)?;
            ensure(check(new)? == Pins::Hot, "missing descriptors after RENAME")?;
            for (name, fh) in &pressure {
                reader.entry(&base, name, Some(fh))?;
            }
            ensure(check(new)? == Pins::Cold, "failed to evict subtree")?;
            // Reload the entire path via the original leaf, then force
            // just the parent out while the child handles remain live.
            reader.object_change(&leaf)?;
            ensure(check(new)? == Pins::Hot, "leaf did not restore path")?;
            for (name, fh) in &pressure {
                reader.entry(&base, name, Some(fh))?;
                if check(new)? == Pins::ParentEvicted {
                    break;
                }
            }
            ensure(
                check(new)? == Pins::ParentEvicted,
                "failed to isolate parent eviction",
            )?;
            if round % 2 == 1 {
                reader.discovery(&kid, &[52, 1], None, false)?;
            }
        }
        reader.ancestry(&leaf, [&kid, to, &dir, volume, root])?;
        reader.entry(from, "kid", None)?;
        reader.entry(to, "kid", Some(&kid))?;
        reader.entry(&kid, "leaf", Some(&leaf))?;
        for handle in [&kid, to] {
            reader.discovery(handle, &[52, 1], None, false)?;
            reader.discovery(handle, &[52, 1], None, true)?;
        }
        reader.namespace_error(Some(root), &[52, 1], None, NOENT)?;
        writeln!(
            log,
            "round={round} move={old}->{new} observed={} verified={new} evicted={}",
            if seen == from { old } else { new },
            local.is_some()
        )
        .map_err(|e| e.to_string())?;
        std::mem::swap(&mut source, &mut target);
    }
    writer.rmdir(&kid, "leaf")?;
    writer.rmdir(source.0, "kid")?;
    reader.gone_directory(&kid)?;
    writer.rmdir(&dir, "left")?;
    writer.rmdir(&dir, "right")?;
    for (name, _) in &pressure {
        churn.rmdir(&shared, name)?;
    }
    churn.destroy(c)?;
    reader.destroy(a)?;
    writer.destroy(b)
}
