//! RFC 8881 §§2.10.6.4 and 18.36.3. COMMIT is the operation crossing
//! the negotiated limit. Every argument is complete, including on rejection.
use super::*;

const REQUEST: u32 = 8192;
const CACHED: u32 = 2048;
const TOO_MANY_OPS: u32 = 10070;
const REQ_TOO_BIG: u32 = 10065;

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    log: &mut impl Write,
) -> Result<Vec<u8>> {
    let mut t = Trace::new(
        Channel::Live {
            stream: &mut stream,
            capture: &mut capture,
        },
        nonce,
        "limits".into(),
    );
    let (client, first, owner, flags) = t.identify_with_flags()?;
    let role = if peer == Peer::Linux {
        0x20000
    } else {
        0x10000
    };
    ensure(flags & 0x70000 == role, "wrong COMMIT limits peer")?;
    let create = Trace::session_request_with_sizes(client, first, CACHED, 1, REQUEST, 1048576)?;
    let reply = t.rpc(create)?;
    (t.session, t.limits) = t.session_grant(&reply, first, CACHED)?;
    let g = t.limits;
    writeln!(
        log,
        "LIMITS request={} response={} cached={} ops={} slots={}",
        g.request, g.response, g.cached, g.ops, g.slots
    )
    .map_err(|e| e.to_string())?;
    ensure(
        g.request == REQUEST && g.response <= 1048576 && g.ops <= 16 && g.slots == 1,
        "unexpected COMMIT input grant",
    )?;
    let dir = t.reclaim_dir()?;
    let file = t.open(&dir, client, &owner, "data", false, None)?;
    // Even a successful response to the longest operation list would fit.
    let getfh = 12 + size(file.handle.len())?.next_multiple_of(4);
    ensure(
        104 + (g.ops - 2) * getfh <= g.cached,
        "insufficient reply cache",
    )?;
    let mut prior = Case::Prime.send(&mut t, &file)?;
    for (kind, over, exact) in [
        ("ops", Case::Operations(true), Case::Operations(false)),
        ("bytes", Case::Bytes(true), Case::Bytes(false)),
    ] {
        let seq = t.sequence + 1;
        let mut failed = over.send(&mut t, &file)?;
        // A SEQUENCE error preserves the previous slot reply. A later
        // error consumes this sequence and must itself be replayable.
        // COMMIT crosses by four bytes. Inspect the actual stopping point
        // and check the prefix through a later READ.
        //= rfc8881.txt#section-2.10.6.4
        //= type=test
        //# The replier SHOULD set NFS4ERR_REQ_TOO_BIG on
        //# the operation that exceeds ca_maxrequestsize.
        let cached = if failed.count == 1 {
            &mut prior
        } else {
            ensure(peer == Peer::Linux, "expected rejection at SEQUENCE")?;
            &mut failed
        };
        let replay = cached.xid;
        cached.probe(&mut t)?;
        prior = exact.send(&mut t, &file)?;
        prior.probe(&mut t)?;
        writeln!(
            log,
            "LIMITS kind={kind} seq={seq} bytes={} ops={} error={} results={} replay={replay} next={}",
            failed.req.args.0.len(), failed.req.count, failed.status, failed.count, t.sequence
        )
        .map_err(|e| e.to_string())?;
    }
    t.read(&file, 0, 2 * REQUEST as usize, None)?;
    t.close(&file, false)?;
    t.destroy(client)?;
    Ok(t.report.data)
}

struct Cached {
    req: Request,
    xid: usize,
    status: u32,
    count: u32,
    body: Vec<u8>,
}

impl Cached {
    // Deliberate same-connection duplicate to inspect the server's slot.
    fn probe(&mut self, t: &mut Trace<'_>) -> Result<()> {
        let reply = t.exchange(&mut self.req, true)?;
        ensure(
            t.response(&reply, &self.req, self.status, self.count)? == self.body,
            "COMMIT input limit changed cached reply",
        )
    }
}

#[derive(Clone, Copy)]
enum Case {
    Prime,
    Operations(bool),
    Bytes(bool),
}

impl Case {
    fn send(self, t: &mut Trace<'_>, file: &Open) -> Result<Cached> {
        let (ops, status) = match self {
            Self::Prime => (3, 0),
            Self::Operations(over) => (
                t.limits.ops + u32::from(over),
                //= rfc8881.txt#section-18.36.3
                //= type=test
                //# After the session
                //# is created, if a requester sends a COMPOUND or CB_COMPOUND with
                //# more operations than ca_maxoperations, the replier MUST return
                //# NFS4ERR_TOO_MANY_OPS.
                if over { TOO_MANY_OPS } else { 0 },
            ),
            //= rfc8881.txt#section-2.10.6.4
            //= type=test
            //# If a request exceeds ca_maxrequestsize, the reply will have the
            //# status NFS4ERR_REQ_TOO_BIG.
            Self::Bytes(over) => (4, if over { REQ_TOO_BIG } else { 0 }),
        };
        let mut req = t.sequence("COMMIT input limit", ops, true)?;
        req.args.putfh(&file.handle)?;
        // Give an unintended prefix WRITE its own extent. The corrected
        // request cannot hide even a partial effect of the rejected one.
        let offset = if matches!(self, Self::Bytes(true)) {
            REQUEST
        } else {
            0
        };
        let payload = match self {
            Self::Operations(_) => {
                for _ in 3..ops {
                    req.args.words(&[10]);
                }
                Vec::new()
            }
            _ => {
                req.args.words(&[38]);
                req.args.0.extend_from_slice(&file.state);
                req.args.words(&[0, offset, 0]); // UNSTABLE4
                let data = if let Self::Bytes(over) = self {
                    // Unframed RPC, including XID and AUTH_SYS. Allow four
                    // bytes for the opaque length and sixteen for COMMIT.
                    let fixed = req.args.0.len() + 4 + 16;
                    let len = t.limits.request as usize + 4 * usize::from(over) - fixed;
                    vec![if over { 0x52 } else { 0x53 }; len]
                } else {
                    vec![0x51; BLOCK]
                };
                req.args.opaque(&data)?;
                data
            }
        };
        if !matches!(self, Self::Prime) {
            req.args.words(&[5, 0, 0, 0]);
        }
        //= rfc8881.txt#section-18.36.3
        //= type=test
        //# This size represents the XDR encoded size of the
        //# request, including the RPC headers (including security flavor
        //# credentials and verifiers) but excludes any RPC transport
        //# framing headers.
        let bytes = size(req.args.0.len())?;
        ensure(
            match self {
                Self::Bytes(over) => bytes == t.limits.request + 4 * u32::from(over),
                _ => bytes < t.limits.request,
            },
            "wrong COMMIT input size",
        )?;
        let reply = t.exchange(&mut req, false)?;
        let mut header = Xdr(&reply);
        header.take(28)?; // response() validates the RPC and COMPOUND headers.
        let count = header.word()?;
        ensure(
            (1..=ops).contains(&count) && (status != 0 || count == ops),
            "wrong COMMIT input result count",
        )?;
        //= rfc8881.txt#section-2.10.6.4
        //= type=test
        //# A replier MAY return NFS4ERR_REQ_TOO_BIG
        //# as the status for the first operation (SEQUENCE or CB_SEQUENCE) in
        //# the request (which means that no operations in the request executed
        //# and that the state of the slot in the reply cache is unchanged), or
        //# it MAY opt to return it on a subsequent operation in the same
        //# COMPOUND or CB_COMPOUND request (which means that at least one
        //# operation did execute and that the state of the slot in the reply
        //# cache does change).
        let first = if count == 1 {
            req.cached = None; // No SEQUENCE success fields or slot advance.
            t.sequence -= 1;
            1
        } else {
            2 // response() consumes the successful SEQUENCE.
        };
        let body = t.response(&reply, &req, status, count)?;
        let mut res = Xdr(body);
        for pos in first..=count {
            let op = match pos {
                1 => 53,
                2 => 22,
                3 if !payload.is_empty() => 38,
                n if n == ops => 5,
                _ => 10,
            };
            if pos == count && status != 0 {
                res.expect("rejected operation", op)?;
                //= rfc8881.txt#section-18.36.3
                //= type=test
                //# If a requester sends a
                //# request that exceeds ca_maxrequestsize, the error
                //# NFS4ERR_REQ_TOO_BIG will be returned per the description in
                //# Section 2.10.6.4.
                res.expect("input limit error", status)?;
                break;
            }
            res.op(op)?;
            match op {
                38 => {
                    res.expect("WRITE count", size(payload.len())?)?;
                    res.expect("UNSTABLE4", 0)?;
                    let verifier = res.quad()?;
                    ensure(
                        *t.verifier.get_or_insert(verifier) == verifier,
                        "WRITE verifier",
                    )?;
                    t.update(offset as usize, &payload)?;
                }
                10 => ensure(res.opaque(128)? == file.handle, "GETFH changed")?,
                5 => ensure(Some(res.quad()?) == t.verifier, "COMMIT verifier")?,
                _ => {}
            }
        }
        res.end()?;
        Ok(Cached {
            req,
            xid: t.pair,
            status,
            count,
            body: body.to_vec(),
        })
    }
}
