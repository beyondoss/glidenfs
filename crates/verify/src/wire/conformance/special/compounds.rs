//! RFC 8881 §§16.2.3, 18.15 and 18.31. Check effects on both sides of a
//! COMPOUND guard, including a cached retry after a different client's chmod.
use super::*;

fn set_mode(call: &mut Call, mode: u32) {
    call.words(&[34, 0, 0, 0, 0, 2, 0, 2, 4, mode]);
}

fn applied(res: &mut Xdr<'_>) -> Result<()> {
    res.op(34)?;
    ensure(optional::bitmap(res)? == MODE, "wrong applied mode mask")
}

impl Trace<'_> {
    pub(in crate::wire::conformance) fn guarded_updates(
        &mut self,
        observer: &mut Trace<'_>,
        client: u64,
        dir: &[u8],
        item: &[u8],
        backing: Option<&Path>,
        log: &mut impl Write,
    ) -> Result<()> {
        let (other, _, parent) = observer.setup()?;
        ensure(
            client != other && self.session != observer.session && parent == dir,
            "guard observer must be a second client of the same directory",
        )?;
        observer.entry(&parent, "item", Some(item))?;
        let mut before = observer.mode_metadata(item, None)?;
        before.check(1, 0o600, backing, "item")?;
        let equal = &[2, 2, 2, 8, 1, 0o400][..]; // type, mode
        let different = &[2, 2, 2, 8, 1, 0o600][..]; // matches only before prefix
        let rdattr_error = &[1, 1 << 11, 4, 0][..];
        let access_set = &[2, 0, 1 << 16, 4, 0][..]; // SET_TO_SERVER_TIME4
        let mime = &[2, 0, 1, 12, 8, 0x7465_7874, 0x2f78_6d6c][..]; // text/xml
        for (name, op, attrs, status) in [
            ("equal", 37, equal, 0),
            ("equal", 17, equal, 10009),
            ("different", 37, different, 10027),
            ("different", 17, different, 0),
            ("rdattr_error", 37, rdattr_error, 22),
            ("rdattr_error", 17, rdattr_error, 22),
            ("time_access_set", 37, access_set, 22),
            ("time_access_set", 17, access_set, 22),
            ("mimetype", 37, mime, 10032),
            ("mimetype", 17, mime, 10032),
            ("read-only type plus mode", 34, different, 22),
            ("write OPEN", 18, &[][..], 13),
        ] {
            let label = format!("guarded chmod op={op} {name}");
            // OPEN needs the parent FH and would put its target in current FH.
            let extra = u32::from(op == 18);
            ensure(
                self.limits.ops >= 7 + extra,
                "insufficient operations for guard",
            )?;
            let mut req = self.sequence(&label, 7 + extra, true)?;
            req.args.putfh(item)?;
            set_mode(&mut req.args, 0o400);
            req.args.words(&[9, 2, FIELDS, 2]);
            if op == 18 {
                req.args.putfh(dir)?;
                req.args.words(&[18, 0, 2, 0]);
                req.args.quad(client);
                req.args.opaque(b"guarded-write")?;
                req.args.words(&[0, 0]);
                req.args.opaque(b"item")?;
            } else {
                req.args.words(&[op]);
                if op == 34 {
                    req.args.words(&[0; 4]); // anonymous stateid
                }
                req.args.words(attrs);
            }
            set_mode(&mut req.args, 0o700);
            req.args.words(&[10]);
            let count = if status == 0 { req.count } else { 5 + extra };
            let reply = self.exchange(&mut req, false)?;
            let body = self.response(&reply, &req, status, count)?;
            let mut res = Xdr(body);
            res.op(22)?;
            applied(&mut res)?;
            let prefix = Metadata::read(&mut res)?;
            prefix.check(1, 0o400, None, "prefix")?;
            ensure(
                prefix.id == before.id && prefix.change != before.change,
                "prefix identity or change",
            )?;
            if op == 18 {
                res.op(22)?;
            }
            res.expect("guard op", op)?;
            res.expect("guard status", status)?;
            if op == 34 {
                ensure(
                    optional::bitmap(&mut res)? == 0,
                    "get-only SETATTR applied attributes",
                )?;
            }
            let after = observer.mode_metadata(item, None)?;
            if status == 0 {
                applied(&mut res)?;
                self.handle(res, Some(item))?;
                after.check(1, 0o700, backing, "item")?;
                ensure(
                    after.id == prefix.id && after.change != prefix.change,
                    "suffix identity or change",
                )?;
            } else {
                res.end()?;
                ensure(after == prefix, "failed guard lost prefix or ran suffix")?;
                after.check(1, 0o400, backing, "item")?;
            }

            // Give a replay a visible effect even if both SETATTR calls
            // are individually idempotent and the same reply is returned.
            let restored = observer.mode_metadata(item, Some(0o600))?;
            restored.check(1, 0o600, backing, "item")?;
            ensure(
                restored.id == before.id && restored.change != after.change,
                "observer update",
            )?;
            let replay = self.exchange(&mut req, true)?;
            ensure(
                self.response(&replay, &req, status, count)? == body,
                "changed cached guard reply",
            )?;
            ensure(
                observer.mode_metadata(item, None)? == restored,
                "retry overwrote observer update",
            )?;
            restored.check(1, 0o600, backing, "item")?;
            writeln!(
                log,
                "{label} status={status} mode={:o} observer=600 retry=600",
                after.mode
            )
            .map_err(|e| e.to_string())?;
            before = restored;
        }
        observer.destroy(other)
    }
}
