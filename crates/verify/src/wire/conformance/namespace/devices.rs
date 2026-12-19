//! Exercise the operations RNM1b and RNM1c never reach. All observations
//! are metadata-only on disposable nodev mounts.
use super::*;

const LOW: u32 = (1 << 1) | (1 << 20); // type, fileid
const HIGH: u32 = (1 << 1) | (1 << 3) | (1 << 9); // mode, numlinks, rawdev

fn device(res: &mut Xdr<'_>, kind: u32) -> Result<u64> {
    ensure(
        optional::bitmap(res)? == u128::from(LOW) | (u128::from(HIGH) << 32),
        "missing device attributes",
    )?;
    let mut attrs = Xdr(res.opaque(28)?);
    attrs.expect("device type", kind)?;
    let ino = attrs.quad()?;
    attrs.expect("mode", 0o600)?;
    attrs.expect("link count", 1)?;
    attrs.expect("major", 1)?;
    attrs.expect("minor", 2)?;
    attrs.end()?;
    Ok(ino)
}

impl Trace<'_> {
    fn device_attrs(&mut self, fh: &[u8], kind: u32) -> Result<u64> {
        let mut req = self.sequence("GETATTR device", 4, true)?;
        req.args.putfh(fh)?;
        req.args.words(&[9, 2, LOW, HIGH, 10]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(9)?;
        let ino = device(&mut res, kind)?;
        self.handle(res, Some(fh))?;
        Ok(ino)
    }

    fn list_device(&mut self, dir: &[u8], name: &str, kind: u32, ino: u64) -> Result<()> {
        let mut req = self.sequence("READDIR one device", 3, false)?;
        req.args.putfh(dir)?;
        req.args.words(&[26, 0, 0, 0, 0, 2048, 4096, 2, LOW, HIGH]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(26)?;
        res.quad()?;
        res.expect("entry present", 1)?;
        ensure(
            res.quad()? > 2 && res.opaque(255)? == name.as_bytes(),
            "unexpected device entry",
        )?;
        ensure(device(&mut res, kind)? == ino, "wrong listed device inode")?;
        res.expect("only entry", 0)?;
        res.expect("EOF", 1)?;
        res.end()
    }

    // RFC 8881 §5.8.2.31. Change each word independently, so comparing
    // only one half of specdata4 would fail at least one predicate.
    fn device_predicates(&mut self, fh: &[u8]) -> Result<()> {
        for (major, minor) in [(1, 2), (0, 2), (1, 0)] {
            let same = (major, minor) == (1, 2);
            for (op, status) in [
                (37, if same { 0 } else { 10027 }),
                (17, if same { 10009 } else { 0 }),
            ] {
                let mut req = self.sequence("VERIFY/NVERIFY rawdev", 4, true)?;
                req.args.putfh(fh)?;
                req.args.words(&[op, 2, 0, 1 << 9, 8, major, minor, 10]);
                let reply = self.exchange(&mut req, false)?;
                let mut res =
                    Xdr(self.response(&reply, &req, status, if status == 0 { 4 } else { 3 })?);
                res.op(22)?;
                res.expect("predicate", op)?;
                res.expect("rawdev verdict", status)?;
                if status == 0 {
                    self.handle(res, Some(fh))?;
                } else {
                    res.end()?;
                }
            }
        }
        Ok(())
    }

    fn denied_device(&mut self, dir: &[u8], kind: u32, peer: Peer) -> Result<()> {
        let mut req = self.sequence("CREATE device", 4, true)?;
        req.args.putfh(dir)?;
        req.args.words(&[6, kind, 1, 2]);
        req.args.opaque(b"new")?;
        req.args.words(&[2, 0, 2, 4, 0o600, 10]);
        let status = match peer {
            Peer::Linux => 1,        // unprivileged AUTH_SYS
            Peer::GlideNfs => 10007, // unsupported object creation
        };
        for replay in [false, true] {
            let reply = self.exchange(&mut req, replay)?;
            let mut res = Xdr(self.response(&reply, &req, status, 3)?);
            res.op(22)?;
            res.expect("CREATE", 6)?;
            res.expect("device creation rejection", status)?;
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
    mut observe: impl FnMut(Option<(&str, u64)>) -> Result<()>,
) -> Result<()> {
    let [mut reader, mut writer] = Trace::directory_clients(&mut clients, nonce);
    let (a, _, base) = reader.setup()?;
    let (b, _, other) = writer.setup()?;
    ensure(
        a != b && reader.session != writer.session && base == other,
        "expected independent device clients",
    )?;
    let up = reader.up_request(&base)?;
    let volume = reader.rpc(up)?;
    let suite = reader.resolve(Some(moves::parent(&volume)?), suite)?;
    let tree = reader.resolve(Some(&suite), "tree")?;
    let tmp = reader.resolve(Some(&suite), "tmp")?;
    for (name, kind) in [("block", 3), ("char", 4)] {
        let fh = reader.resolve(Some(&tree), name)?;
        let ino = reader.device_attrs(&fh, kind)?;
        let before = reader.object_change(&tmp)?;
        writer.denied_device(&tmp, kind, peer)?;
        reader.entry(&tmp, "new", None)?;
        ensure(
            reader.object_change(&tmp)? == before,
            "rejected CREATE changed directory",
        )?;
        observe(None)?;
        for (src, dst) in [(&tree, &tmp), (&tmp, &tree)] {
            let changes = [reader.object_change(src)?, reader.object_change(dst)?];
            let mut req = writer.move_request(src, name, dst, name)?;
            req.replay = true;
            let reply = writer.rpc(req)?;
            let [first, second] = changes;
            moves::moved(
                &reply,
                src,
                dst,
                [
                    (first, reader.object_change(src)?),
                    (second, reader.object_change(dst)?),
                ],
            )?;
            reader.entry(src, name, None)?;
            reader.entry(dst, name, Some(&fh))?;
            ensure(
                reader.device_attrs(&fh, kind)? == ino,
                "changed inode after RENAME",
            )?;
            if dst == &tmp {
                reader.list_device(dst, name, kind, ino)?;
                reader.device_predicates(&fh)?;
                observe(Some((name, ino)))?;
            } else {
                observe(None)?;
            }
        }
        writeln!(
            log,
            "{name} fileid={ino} rawdev=1:2 CREATE rejected and two RENAMEs with replay verified"
        )
        .map_err(|e| e.to_string())?;
    }
    reader.destroy(a)?;
    writer.destroy(b)
}
