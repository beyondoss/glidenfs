//! Two simultaneous sessions with the same owner, UID, filenames and slot
//! numbers. Only the listener and file contents distinguish their scopes.
use super::*;
impl Trace<'_> {
    fn denied(
        &mut self,
        mut req: Request,
        status: u32,
        failed_op: u32,
        foreign_session: bool,
    ) -> Result<()> {
        let bytes = self.exchange(&mut req, false)?;
        let mut res = Xdr(&bytes);
        for expected in [1, 0, 0, 0, 0, status, 0, req.count] {
            res.expect("RPC or COMPOUND error envelope", expected)?;
        }
        if !foreign_session {
            res.op(53)?;
            ensure(
                res.fixed::<16>()? == self.session,
                "wrong session on rejection",
            )?;
            res.expect("sequence", self.sequence)?;
            res.expect("slot", 0)?;
            res.take(12)?;
            if failed_op != 22 {
                res.op(22)?;
            }
        }
        res.expect("failed operation", failed_op)?;
        res.expect("rejection", status)?;
        res.end()
    }
    fn reject_foreign(&mut self, own: &Open, other: &Open, foreign: Id, seq: u32) -> Result<()> {
        let mut req = Request::new("session from other export", 1)?;
        req.args.words(&[53]);
        req.args.0.extend_from_slice(&foreign);
        req.args.words(&[seq, 0, 0, 1]);
        self.denied(req, 10052, 53, true)?;
        let mut req = self.sequence("foreign file handle", 2, true)?;
        req.args.putfh(&other.handle)?;
        self.denied(req, 70, 22, false)?;
        let mut req = self.sequence("foreign open state", 3, false)?;
        req.args.putfh(&own.handle)?;
        req.args.words(&[25]);
        req.args.0.extend_from_slice(&other.state);
        req.args.quad(0);
        req.args.words(&[size(BLOCK)?]);
        self.denied(req, 10025, 25, false)?;
        self.read(own, 0, BLOCK, None)
    }
}
pub(crate) fn isolate(
    streams: [&mut TcpStream; 2],
    captures: [&mut dyn Write; 2],
    nonce: u64,
) -> Result<[Vec<u8>; 2]> {
    let [left, right] = streams;
    let [a, b] = captures;
    let mut a = Trace::new(
        Channel::Live {
            stream: left,
            capture: a,
        },
        nonce,
        "left".into(),
    );
    let mut b = Trace::new(
        Channel::Live {
            stream: right,
            capture: b,
        },
        nonce,
        "right".into(),
    );
    let (ca, oa, da) = a.setup()?;
    let (cb, ob, db) = b.setup()?;
    ensure(
        a.session != b.session && da != db,
        "export identities aliased",
    )?;
    let fa = a.open(&da, ca, &oa, "data", false, None)?;
    let fb = b.open(&db, cb, &ob, "data", false, None)?;
    let one = a.write(&fa, 111, 0, 2)?;
    a.update(0, &one)?;
    let two = b.write(&fb, 222, 0, 2)?;
    b.update(0, &two)?;
    ensure(one != two, "missing distinct payloads")?;
    let seq = a.sequence;
    a.reject_foreign(&fa, &fb, b.session, b.sequence)?;
    b.reject_foreign(&fb, &fa, a.session, seq)?;
    a.close(&fa, false)?;
    b.close(&fb, false)?;
    a.channel.finish()?;
    b.channel.finish()?;
    Ok([a.report.data, b.report.data])
}
