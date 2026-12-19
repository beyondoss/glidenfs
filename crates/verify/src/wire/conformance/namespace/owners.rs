//! RFC 8881 §§5.9, 6.2.4, 18.1. One effective caller, four ownership pairs.
use super::*;
use std::collections::BTreeMap;

const LOW: u32 = (1 << 1) | (1 << 3) | (1 << 20);
const HIGH: u32 = (1 << 1) | (1 << 4) | (1 << 5);
const SEED: [(&str, u32, &str, &str); 4] = [
    ("owner", 0o466, "1000", "37"),
    ("group", 0o646, "1111", "1000"),
    ("other", 0o660, "1111", "37"),
    ("public", 0o604, "123456", "234567"),
];

#[derive(Debug, Eq, PartialEq)]
struct Entry {
    change: u64,
    ino: u64,
    mode: u32,
    owner: Vec<u8>,
    group: Vec<u8>,
}

fn entry(x: &mut Xdr<'_>) -> Result<Entry> {
    ensure(
        optional::bitmap(x)? == u128::from(LOW) | (u128::from(HIGH) << 32),
        "wrong ownership bitmap",
    )?;
    let mut a = Xdr(x.opaque(64)?);
    a.expect("regular file", 1)?;
    let file = Entry {
        change: a.quad()?,
        ino: a.quad()?,
        mode: a.word()?,
        owner: a.opaque(10)?.to_vec(),
        group: a.opaque(10)?.to_vec(),
    };
    a.end()?;
    Ok(file)
}

impl Trace<'_> {
    fn ownership(&mut self, fh: &[u8]) -> Result<Entry> {
        let mut req = self.sequence("GETATTR ownership", 3, false)?;
        req.args.putfh(fh)?;
        req.args.words(&[9, 2, LOW, HIGH]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(9)?;
        let val = entry(&mut res)?;
        res.end()?;
        Ok(val)
    }

    pub(in crate::wire::conformance) fn commit_inode(
        &mut self,
        fh: &[u8],
        uid: &str,
        gid: &str,
        mode: u32,
    ) -> Result<u64> {
        let value = self.ownership(fh)?;
        ensure(
            value.owner == uid.as_bytes() && value.group == gid.as_bytes() && value.mode == mode,
            "unexpected COMMIT ownership or mode",
        )?;
        Ok(value.ino)
    }

    fn ownership_listing(&mut self, tree: &[u8]) -> Result<BTreeMap<Vec<u8>, Entry>> {
        let mut req = self.sequence("READDIR ownership", 3, false)?;
        req.args.putfh(tree)?;
        req.args.words(&[26, 0, 0, 0, 0, 2048, 4096, 2, LOW, HIGH]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(26)?;
        res.quad()?;
        let mut listed = BTreeMap::new();
        while res.boolean()? {
            ensure(res.quad()? > 2, "reserved cookie")?;
            let name = res.opaque(255)?.to_vec();
            ensure(
                listed.insert(name, entry(&mut res)?).is_none(),
                "duplicate name",
            )?;
        }
        ensure(
            res.boolean()? && listed.len() == SEED.len(),
            "incomplete ownership READDIR",
        )?;
        res.end()?;
        Ok(listed)
    }

    fn owner_read(&mut self, fh: &[u8], data: Option<&[u8]>) -> Result<()> {
        let mut req = self.sequence("READ by mapped identity", 3, false)?;
        req.args.putfh(fh)?;
        req.args.words(&[25, 0, 0, 0, 0, 0, 0, 32]);
        let reply = self.exchange(&mut req, false)?;
        let mut res = Xdr(self.response(&reply, &req, if data.is_some() { 0 } else { 13 }, 3)?);
        res.op(22)?;
        if let Some(bytes) = data {
            res.op(25)?;
            ensure(
                res.boolean()? && res.opaque(32)? == bytes,
                "wrong file bytes or EOF",
            )?;
        } else {
            res.expect("READ", 25)?;
            res.expect("ACCESS", 13)?;
        }
        res.end()
    }

    fn owner_predicates(&mut self, fh: &[u8], owner: &str, group: &str) -> Result<()> {
        for (uid, gid) in [(owner, group), ("9999", group), (owner, "9999")] {
            let mut values = Call::default();
            values.opaque(uid.as_bytes())?;
            values.opaque(gid.as_bytes())?;
            let mut attrs = vec![2, 0, 0x30, size(values.0.len())?];
            let mut words = Xdr(&values.0);
            while !words.0.is_empty() {
                attrs.push(words.word()?);
            }
            let same = uid == owner && gid == group;
            self.predicate(
                "VERIFY ownership",
                fh,
                37,
                &attrs,
                if same { 0 } else { 10027 },
            )?;
            self.predicate(
                "NVERIFY ownership",
                fh,
                17,
                &attrs,
                if same { 10009 } else { 0 },
            )?;
        }
        Ok(())
    }

    fn named_create(
        &mut self,
        dir: &[u8],
        client: u64,
        op: u32,
        bit: u32,
        id: &[u8],
    ) -> Result<Request> {
        let mut req = self.sequence("create with numeric identity", 4, true)?;
        req.args.putfh(dir)?;
        if op == 6 {
            req.args.words(&[6, 2]);
            req.args.opaque(b"named")?;
        } else {
            req.args.words(&[18, 0, 3, 0]);
            req.args.quad(client);
            req.args.opaque(b"named-create")?;
            req.args.words(&[1, 1]); // GUARDED4
        }
        let mut attrs = Call::default();
        attrs.words(&[0o700]);
        attrs.opaque(id)?;
        req.args.words(&[2, 0, 2 | 1 << (bit - 32)]);
        req.args.opaque(&attrs.0)?;
        if op == 18 {
            req.args.words(&[0]);
            req.args.opaque(b"named")?;
        }
        Ok(req)
    }

    fn created_as_caller(&mut self, mut req: Request, op: u32, bit: u32) -> Result<Vec<u8>> {
        req.args.words(&[10]);
        req.replay = true;
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(op)?;
        let state = if op == 18 { Some(res.fixed()?) } else { None };
        self.change(&mut res, true)?;
        if op == 18 {
            res.word()?;
        }
        let applied = optional::bitmap(&mut res)?;
        if applied != (1 << 33) | (1 << bit) {
            return Err(format!("op={op} bit={bit} applied bitmap {applied:#x}"));
        }
        if op == 18 {
            res.expect("no delegation", 0)?;
        }
        let handle = self.handle(res, None)?;
        if let Some(state) = state {
            self.close(
                &Open {
                    state,
                    handle: handle.clone(),
                },
                true,
            )?;
        }
        Ok(handle)
    }

    fn check_assigned(&mut self, fh: &[u8], group: &[u8], mode: u32) -> Result<()> {
        let mut req = self.sequence("GETATTR assigned identities", 3, false)?;
        req.args.putfh(fh)?;
        req.args.words(&[9, 2, 0, HIGH]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(9)?;
        ensure(
            optional::bitmap(&mut res)? == u128::from(HIGH) << 32,
            "missing assigned attributes",
        )?;
        let mut attrs = Xdr(res.opaque(40)?);
        attrs.expect("created mode", mode)?;
        ensure(
            attrs.opaque(10)? == b"1000" && attrs.opaque(10)? == group,
            "created identity differs",
        )?;
        attrs.end()?;
        res.end()
    }

    fn retain_ownership(&mut self, fh: &[u8]) -> Result<()> {
        let mut req = self.sequence("SETATTR retain owner and group", 4, true)?;
        req.replay = true;
        req.args.putfh(fh)?;
        req.args.words(&[34, 0, 0, 0, 0, 2, 0, 0x30, 16]);
        req.args.opaque(b"1000")?;
        req.args.opaque(b"1000")?;
        req.args.words(&[10]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(34)?;
        ensure(
            optional::bitmap(&mut res)? == (3 << 36),
            "missing ownership attrsset",
        )?;
        self.handle(res, Some(fh))?;

        // A rejected owner transfer must not apply the preceding mode.
        let mut denied = self.sequence("SETATTR mode and foreign owner", 4, true)?;
        denied.args.putfh(fh)?;
        denied.args.words(&[34, 0, 0, 0, 0, 2, 0, 0x12, 12, 0o500]);
        denied.args.opaque(b"1111")?;
        self.denied_owner_op(denied, 34, 1)
    }

    fn denied_owner_op(&mut self, mut req: Request, op: u32, status: u32) -> Result<()> {
        req.args.words(&[10]);
        for replay in [false, true] {
            let reply = self.exchange(&mut req, replay)?;
            let mut res = Xdr(self.response(&reply, &req, status, 3)?);
            res.op(22)?;
            res.expect("operation", op)?;
            res.expect("permission error", status)?;
            if op == 34 {
                ensure(
                    optional::bitmap(&mut res)? == 0,
                    "unexpected SETATTR effect",
                )?;
            }
            res.end()?;
        }
        Ok(())
    }
}

pub(crate) fn check(
    mut clients: [(TcpStream, std::fs::File); 2],
    nonce: u64,
    peer: Peer,
    suite: &str,
    log: &mut impl Write,
    mut observe: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    let [mut reader, mut writer] = Trace::directory_clients(&mut clients, nonce);
    let (a, _, dir) = reader.setup()?;
    let (b, owner_name, same) = writer.setup()?;
    ensure(
        a != b && reader.session != writer.session && dir == same,
        "owner client separation",
    )?;
    let up = reader.up_request(&dir)?;
    let volume = reader.rpc(up)?;
    let root = reader.resolve(Some(moves::parent(&volume)?), suite)?;
    let tree = reader.resolve(Some(&root), "tree")?;
    let listed = reader.ownership_listing(&tree)?;
    let mut expected = "OBSERVED OWNERS".to_string();
    let mut handles = BTreeMap::new();
    for (name, mode, owner, group) in SEED {
        let fh = reader.resolve(Some(&tree), name)?;
        let val = reader.ownership(&fh)?;
        ensure(
            listed.get(name.as_bytes()) == Some(&val),
            "READDIR ownership disagrees with GETATTR",
        )?;
        if val.mode != mode || val.owner != owner.as_bytes() || val.group != group.as_bytes() {
            return Err(format!(
                "{peer:?} {name} expected {mode:o} {owner}:{group}, got {val:?}"
            ));
        }
        expected.push_str(&format!(" {mode:o} {owner}:{group} {} 1", val.ino));
        let readable = name != "other";
        reader.owner_predicates(&fh, owner, group)?;
        reader.access_mask(&fh, 63, 45, u32::from(readable), log)?;
        reader.owner_read(&fh, readable.then_some(name.as_bytes()))?;
        let mut open = writer.sequence("write OPEN by mapped identity", 4, true)?;
        open.args.putfh(&tree)?;
        open.args.words(&[18, 0, 2, 0]);
        open.args.quad(b);
        open.args.opaque(b"owner-check")?;
        open.args.words(&[0, 0]);
        open.args.opaque(name.as_bytes())?;
        writer
            .denied_owner_op(open, 18, 13)
            .map_err(|e| format!("{name} OPEN: {e}"))?;
        handles.insert(name, fh);
    }
    observe(&expected)?;
    let other = handles.get("other").ok_or("missing foreign handle")?;
    let owned = handles.get("owner").ok_or("missing owned handle")?;
    let before = reader.object_change(&tree)?;
    for bit in [36, 37] {
        let mut set = writer.sequence("foreign SETATTR", 4, true)?;
        set.args.putfh(other)?;
        set.args.words(&[34, 0, 0, 0, 0, 2, 0, 1 << (bit - 32), 8]);
        set.args.opaque(b"1000")?;
        writer
            .denied_owner_op(set, 34, 1)
            .map_err(|e| format!("{peer:?} SETATTR {bit}: {e}"))?;
    }
    let mut remove = writer.sequence("sticky REMOVE", 4, true)?;
    remove.args.putfh(&tree)?;
    remove.args.words(&[28]);
    remove.args.opaque(b"other")?;
    writer
        .denied_owner_op(remove, 28, 1)
        .map_err(|e| format!("sticky REMOVE: {e}"))?;
    for (src, dst) in [("other", "moved"), ("owner", "other")] {
        let req = writer.move_request(&tree, src, &tree, dst)?;
        let status = writer.rejected_move(req)?;
        ensure(status == 1, "sticky RENAME must return PERM")?;
    }
    ensure(
        reader.object_change(&tree)? == before && reader.ownership_listing(&tree)? == listed,
        "denial changed namespace or file",
    )?;
    observe(&expected)?;
    writer.last_change = Some(before);
    for (src, dst) in [("owner", "moved"), ("moved", "owner")] {
        let mut rename = writer.rename_request(&tree, src, dst)?;
        rename.replay = true;
        let reply = writer.rpc(rename)?;
        writer.rename_result(&reply, None)?;
        reader.entry(&tree, dst, Some(owned))?;
        reader.entry(&tree, src, None)?;
    }
    observe(&expected)?;
    let scratch = writer.open(&tree, b, &owner_name, "owned", true, None)?;
    writer.close(&scratch, true)?;
    reader.entry(&tree, "owned", Some(&scratch.handle))?;
    writer.remove(&tree, "owned")?;
    reader.entry(&tree, "owned", None)?;
    observe(&expected)?;
    let inherit = reader.resolve(Some(&root), "inherit")?;
    writer.last_change = Some(reader.object_change(&inherit)?);
    for (op, kind) in [(6, "dir"), (18, "file")] {
        let create = writer.named_create(&inherit, b, op, 37, b"37")?;
        let handle = writer.created_as_caller(create, op, 37)?;
        reader.entry(&inherit, "named", Some(&handle))?;
        let mode = if op == 6 { 0o2700 } else { 0o700 };
        reader.check_assigned(&handle, b"37", mode)?;
        observe(&format!("OBSERVED NEW {kind} {mode:o} 1000:37"))?;
        if op == 6 {
            let parent_change = writer.last_change;
            writer.last_change = Some(reader.object_change(&handle)?);
            let nested = writer.named_create(&handle, b, 18, 37, b"37")?;
            let file = writer.created_as_caller(nested, 18, 37)?;
            reader.entry(&handle, "named", Some(&file))?;
            reader.check_assigned(&file, b"37", 0o700)?;
            observe("OBSERVED NESTED 700 1000:37")?;
            writer.remove(&handle, "named")?;
            writer.last_change = parent_change;
        }
        writer.remove(&inherit, "named")?;
        reader.entry(&inherit, "named", None)?;
        observe(&expected)?;
    }
    let tmp = reader.resolve(Some(&root), "tmp")?;
    for (bit, id) in [
        (36, &b"1000"[..]),
        (37, b"1000"),
        (36, b"1111"),
        (37, b"37"),
    ] {
        for op in [6, 18] {
            let change = reader.object_change(&tmp)?;
            let create = writer.named_create(&tmp, b, op, bit, id)?;
            if id == b"1000" || peer == Peer::Linux {
                writer.last_change = Some(change);
                let handle = writer
                    .created_as_caller(create, op, bit)
                    .map_err(|e| format!("{peer:?} op={op} bit={bit} id={id:?}: {e}"))?;
                reader.entry(&tmp, "named", Some(&handle))?;
                reader.check_assigned(&handle, b"1000", 0o700)?;
                writer.retain_ownership(&handle)?;
                reader.check_assigned(&handle, b"1000", 0o700)?;
                let kind = if op == 6 { "dir" } else { "file" };
                observe(&format!("OBSERVED NEW {kind} 700 1000:1000"))?;
                if id != b"1000" {
                    let issue = format!(
                        "REFERENCE FAILURE: Linux op={op} acknowledged attribute {bit} but assigned 1000 instead of {}",
                        String::from_utf8_lossy(id)
                    );
                    writeln!(log, "{issue}").map_err(|e| e.to_string())?;
                    eprintln!("{issue}");
                }
                writer.remove(&tmp, "named")?;
            } else {
                writer.denied_owner_op(create, op, 1)?;
                ensure(
                    reader.object_change(&tmp)? == change,
                    "denied create changed parent",
                )?;
            }
            reader.entry(&tmp, "named", None)?;
            observe(&expected)?;
        }
    }
    writeln!(
        log,
        "{peer:?} checked owner, group, other, sticky REMOVE and RENAME. {expected}"
    )
    .map_err(|e| e.to_string())?;
    writer.destroy(b)?;
    reader.destroy(a)
}
