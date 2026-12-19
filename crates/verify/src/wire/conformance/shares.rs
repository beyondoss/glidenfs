//! RFC 8881 §§9.7 and 18.16. Share checks include the caller's own OPEN.
use super::*;

// (access, deny). Include zero access on the second request only.
type Modes = (u32, u32);
const OWNER: &[u8] = b"share-owner";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Requester {
    OtherClient,
    OtherOwner,
    SameOwner,
}

impl Requester {
    fn owner(self) -> &'static [u8] {
        // Vary one component of the open-owner at a time.
        match self {
            Self::OtherOwner => b"second-owner",
            Self::OtherClient | Self::SameOwner => OWNER,
        }
    }
}

fn masks(first: u32) -> impl Iterator<Item = Modes> {
    (first..=3).flat_map(|access| (0..=3).map(move |deny| (access, deny)))
}

struct Client<'a> {
    trace: Trace<'a>,
    id: u64,
    dir: Vec<u8>,
    data: Vec<u8>,
}

impl<'a> Client<'a> {
    fn setup((stream, capture): &'a mut (TcpStream, impl Write), nonce: u64) -> Result<Self> {
        let mut trace = Trace::new(Channel::Live { stream, capture }, nonce, "shares".into());
        let (id, _, dir) = trace.setup()?;
        let data = trace.resolve(Some(&dir), "data")?;
        Ok(Self {
            trace,
            id,
            dir,
            data,
        })
    }

    fn attempt(
        &mut self,
        owner: &[u8],
        (access, deny): Modes,
        expected: u32,
        prior: Option<&Open>,
    ) -> Result<Option<Open>> {
        let t = &mut self.trace;
        let mut req = t.sequence("OPEN shares", 4, true)?;
        req.args.putfh(&self.dir)?;
        req.args.words(&[18, 0, access, deny]);
        req.args.quad(self.id);
        req.args.opaque(owner)?;
        req.args.words(&[0, 0]);
        req.args.opaque(b"data")?;
        req.args.words(&[10]);
        let reply = t.exchange(&mut req, false)?;
        if expected != 0 {
            let mut res = Xdr(t.response(&reply, &req, expected, 3)?);
            res.op(22)?;
            res.expect("OPEN", 18)?;
            res.expect("share rejection", expected)?;
            res.end()?;
            return Ok(None);
        }
        //= rfc8881.txt#section-9.7
        //= type=test
        //# return (NFS4ERR_OK);
        let body = t.response(&reply, &req, 0, 4)?;
        let Some(first) = prior else {
            return t.open_result(body, false, Some(&self.data)).map(Some);
        };
        let mut res = Xdr(body);
        res.op(22)?;
        res.op(18)?;
        let state: Id = res.fixed()?;
        Xdr(&state).expect("upgraded OPEN sequence", 2)?;
        ensure(
            state.get(4..) == first.state.get(4..),
            "upgrade changed OPEN identity",
        )?;
        t.change(&mut res, false)?;
        ensure(res.word()? & 2 == 0, "unexpected OPEN_CONFIRM")?;
        ensure(optional::bitmap(&mut res)? == 0, "nonempty OPEN attrset")?;
        res.expect("no delegation", 0)?;
        let handle = t.handle(res, Some(&self.data))?;
        Ok(Some(Open { state, handle }))
    }

    fn probe(&mut self, owner: &[u8], modes: Modes, expected: u32) -> Result<()> {
        if let Some(file) = self.attempt(owner, modes, expected, None)? {
            self.trace.close(&file, false)?;
        }
        Ok(())
    }
}

fn reservation<'a>(
    a: &mut Client<'a>,
    b: &mut Client<'a>,
    held: Modes,
    request: Modes,
    requester: Requester,
    expected: u32,
) -> Result<()> {
    let first = a
        .attempt(OWNER, held, 0, None)?
        .ok_or("missing first OPEN")?;
    let owner = requester.owner();
    //= rfc8881.txt#section-9.7
    //= type=test
    //# file_state used in the algorithm includes bits that reflect all
    //# current opens, including those for the open-owner making the new OPEN request.
    if requester == Requester::SameOwner {
        let next = a.attempt(owner, request, expected, Some(&first))?;
        // Success merges both masks. A rejected upgrade must retain the
        // original reservation. Exercise the effective grant before CLOSE.
        let (access, deny) = if next.is_some() {
            (held.0 | request.0, held.1 | request.1)
        } else {
            held
        };
        for probe in masks(1) {
            let status = share_spec::status(access, deny, probe.0, probe.1);
            b.probe(OWNER, probe, status)
                .map_err(|e| format!("upgrade probe {probe:?}: {e}"))?;
        }
        // DENY_BOTH obscures the access mask from every competing OPEN.
        // Exercise both rights on the upgraded stateid using the seeded zeros.
        if matches!((held, request), ((1, 1), (2, 2)) | ((2, 2), (1, 1))) {
            let upgraded = next.as_ref().ok_or("missing DENY_BOTH upgrade")?;
            a.trace.write_payload(upgraded, 0, 2, &[0; BLOCK])?;
            a.trace.read(upgraded, 0, BLOCK, None)?;
        }
        a.trace.close(next.as_ref().unwrap_or(&first), false)?;
    } else {
        let second = if requester == Requester::OtherClient {
            &mut *b
        } else {
            &mut *a
        };
        second.probe(owner, request, expected)?;
        a.trace.close(&first, false)?;
    }
    if expected == 10015 {
        // A new SEQUENCE after releasing the conflict must succeed.
        let second = if requester == Requester::OtherClient {
            &mut *b
        } else {
            &mut *a
        };
        second.probe(owner, request, 0)?;
    }
    // DENY_BOTH conflicts with every possible leftover reservation.
    b.probe(OWNER, (3, 3), 0)
}

pub(crate) fn check(
    mut clients: [(TcpStream, impl Write); 2],
    nonce: u64,
    peer: Peer,
    log: &mut impl Write,
) -> Result<()> {
    let [first, second] = &mut clients;
    let mut a = Client::setup(first, nonce)?;
    let mut b = Client::setup(second, !nonce)?;
    ensure(
        a.id != b.id && a.trace.session != b.trace.session && a.dir == b.dir && a.data == b.data,
        "expected independent clients sharing data",
    )?;
    let (mut bad_xdr, mut conflicts) = (0, 0);
    for requester in [
        Requester::OtherClient,
        Requester::OtherOwner,
        Requester::SameOwner,
    ] {
        for held in masks(1) {
            //= rfc8881.txt#section-9.7
            //= type=test
            //# if (request.access == 0) {
            //#   return (NFS4ERR_INVAL)
            for request in masks(0) {
                //= rfc8881.txt#section-9.7
                //= type=test
                //# if ((request.access & file_state.deny)) ||
                //#    (request.deny & file_state.access)) {
                //#   return (NFS4ERR_SHARE_DENIED)
                let rfc = share_spec::status(held.0, held.1, request.0, request.1);
                let expected = match (peer, rfc) {
                    // nfsd4_decode_share_access rejects zero at decode.
                    (Peer::Linux, 22) if request.0 == 0 => 10036,
                    // nfs4_upgrade_open checks the new deny mode, but skips
                    // the existing deny check for an already held access mode.
                    (Peer::Linux, 10015)
                        if requester == Requester::SameOwner
                            && held.0 == request.0
                            && held.1 & request.0 != 0
                            && request.1 & held.0 == 0 =>
                    {
                        0
                    }
                    _ => rfc,
                };
                let case = format!(
                    "{peer:?} requester={requester:?} held={held:?} request={request:?} rfc={rfc}"
                );
                writeln!(
                    log,
                    "{case} a_start={} b_start={}",
                    a.trace.report.pairs + 1,
                    b.trace.report.pairs + 1
                )
                .map_err(|e| e.to_string())?;
                reservation(&mut a, &mut b, held, request, requester, expected)
                    .map_err(|e| format!("{case}, A {}, B {}: {e}", a.trace.step, b.trace.step))?;
                writeln!(
                    log,
                    "status={expected} a_end={} b_end={}",
                    a.trace.report.pairs, b.trace.report.pairs
                )
                .map_err(|e| e.to_string())?;
                if expected != rfc {
                    let finding = if expected == 10036 {
                        bad_xdr += 1;
                        "zero access returned BADXDR instead of INVAL"
                    } else {
                        conflicts += 1;
                        "same-owner upgrade returned OK instead of SHARE_DENIED"
                    };
                    writeln!(log, "REFERENCE FAILURE: Linux OPEN {finding}")
                        .map_err(|e| e.to_string())?;
                }
            }
        }
    }
    if peer == Peer::Linux {
        eprintln!(
            "REFERENCE FAILURE: Linux OPEN returned BADXDR instead of INVAL in {bad_xdr} zero-access cases and OK instead of SHARE_DENIED in {conflicts} same-owner upgrades"
        );
        ensure(
            (bad_xdr, conflicts) == (144, 11),
            "wrong reference failure counts",
        )?;
    }
    a.trace.destroy(a.id)?;
    b.trace.destroy(b.id)
}
