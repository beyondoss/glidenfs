//! Compare COMMIT admission with inode-filtered ext4 sync snapshots.
use super::*;

const TOO_BIG: u32 = 10066;
const TOO_BIG_TO_CACHE: u32 = 10067;

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    log: &mut impl Write,
    mut snapshot: impl FnMut(&str) -> Result<u64>,
) -> Result<()> {
    let mut row = 0_u8;
    let mut pairs = 0;
    let mut syncs = 0;
    // A cached reply exceeding 512 by one word also exceeds 515. Preserve
    // the actual grant, including servers that round the offer down.
    for (i, (cached, response)) in (0_u64..).zip([(512, 4096), (512, 512), (512, 515)]) {
        let mut t = Trace::new(
            Channel::Live {
                stream: &mut stream,
                capture: &mut capture,
            },
            nonce.wrapping_add(i),
            "budget".into(),
        );
        t.report.pairs = pairs;
        let (client, first, owner, flags) = t.identify_with_flags()?;
        let role = if peer == Peer::Linux {
            0x20000
        } else {
            0x10000
        };
        ensure(flags & 0x70000 == role, "wrong COMMIT budget peer")?;
        //= rfc8881.txt#section-2.10.6.4
        //= type=test
        //# When the
        //# session is created (Section 18.36), for each channel (fore and back),
        //# the client and server negotiate the maximum-sized request they will
        //# send or process (ca_maxrequestsize), the maximum-sized reply they
        //# will return or process (ca_maxresponsesize), and the maximum-sized
        //# reply they will store in the reply cache (ca_maxresponsesize_cached).
        let create = Trace::session_request_with_response(client, first, cached, 1, response)?;
        let reply = t
            .rpc(create)
            .map_err(|e| format!("offer {cached}/{response}: {e}"))?;
        (t.session, t.limits) = t.decode_session_grant(&reply, first)?;
        let g = t.limits;
        writeln!(
            log,
            "BUDGET offered={cached}/{response} granted={}/{} request={} ops={} slots={}",
            g.cached, g.response, g.request, g.ops, g.slots
        )
        .map_err(|e| e.to_string())?;
        //= rfc8881.txt#section-18.36.3
        //= type=test
        //# ca_maxresponsesize_cached:
        //# Like ca_maxresponsesize, but the maximum size of a reply that
        //# will be stored in the reply cache (Section 2.10.6.1). For each
        //# channel, the server MAY decrease this value, but MUST NOT
        //# increase it.
        ensure(
            (8192..=1048576).contains(&g.request)
                && (256..=cached).contains(&g.cached)
                && (g.cached..=response).contains(&g.response)
                && (5..=16).contains(&g.ops)
                && g.slots == 1
                && (i != 0 || g.response >= g.cached + 4)
                && (peer == Peer::Linux || (g.cached, g.response) == (cached, response)),
            "infeasible COMMIT budget grant",
        )?;
        let dir = t.reclaim_dir()?;
        let file = t.open(&dir, client, &owner, "data", false, None)?;
        if i == 0 {
            // The live trace must already contain a successful pair before
            // any zero-delta observation can count.
            ensure(
                t.write_payload(&file, 0, 1, &[0; BLOCK])? == 0,
                "warmup WRITE",
            )?;
            t.commit(&file)?;
            syncs = snapshot("warmup")?;
            writeln!(log, "BUDGET snapshot=warmup xid={} sync={syncs}", t.pair)
                .map_err(|e| e.to_string())?;
            ensure(syncs == 1, "expected one warmup sync")?;
        }
        for cache in [true, false] {
            if !cache && i != 0 {
                continue;
            }
            for (tail, reserve) in [(0, 0), (10, 8), (34, 12)] {
                for overflow in [true, false] {
                    let limit = if cache { g.cached } else { g.response };
                    // RPC + COMPOUND + SEQUENCE + PUTFH + READ header + COMMIT.
                    let fit = (limit - (24 + 12 + 44 + 8 + 16 + 16) - reserve) & !3;
                    let probe = Probe {
                        cache,
                        tail,
                        overflow,
                        count: fit + 4 * u32::from(overflow),
                    };
                    let mut mark = |stage: &str, xid, delta: u64| {
                        let label = format!("row-{row}-{stage}");
                        let now = snapshot(&label)?;
                        writeln!(log, "BUDGET snapshot={label} xid={xid} sync={now}")
                            .map_err(|e| e.to_string())?;
                        ensure(now.checked_sub(syncs) == Some(delta), "wrong sync delta")?;
                        syncs = now;
                        Ok(())
                    };
                    let result = probe
                        .run(&mut t, &file, row + 1, peer, &mut mark)
                        .map_err(|e| format!("{peer:?} budget row {row} {}: {e}", t.step))?;
                    writeln!(
                        log,
                        "BUDGET row={row} cache={cache} tail={tail} overflow={overflow} requested={} read={} op={} status={} bytes={}",
                        probe.count, result.read, result.op, result.status, result.bytes
                    )
                    .map_err(|e| e.to_string())?;
                    row += 1;
                }
            }
        }
        t.close(&file, false)?;
        t.destroy(client)?;
        pairs = t.report.pairs;
    }
    Ok(())
}

struct Probe {
    cache: bool,
    tail: u32,
    overflow: bool,
    count: u32,
}

struct Outcome {
    op: u32,
    status: u32,
    read: u32,
    bytes: usize,
}

impl Probe {
    fn run(
        &self,
        t: &mut Trace<'_>,
        file: &Open,
        byte: u8,
        peer: Peer,
        mark: &mut impl FnMut(&str, usize, u64) -> Result<()>,
    ) -> Result<Outcome> {
        let data = [byte; BLOCK];
        ensure(t.write_payload(file, 0, 1, &data)? == 0, "need UNSTABLE4")?;
        mark("before", t.pair, 0)?;
        let ops = 4 + u32::from(self.tail != 0);
        let mut req = t.sequence("READ COMMIT", ops, self.cache)?;
        req.args.putfh(&file.handle)?;
        req.args.words(&[25]);
        req.args.0.extend_from_slice(&file.state);
        req.args.words(&[0, 0, self.count, 5, 0, 0, 0]);
        if self.tail != 0 {
            req.args.words(&[self.tail]);
            if self.tail == 34 {
                req.args.0.extend_from_slice(&file.state);
                req.args.words(&[1, 16, 8, 0, 0]); // SETATTR size=0
            }
        }
        let reply = t.exchange(&mut req, false)?;
        let mut header = Xdr(&reply);
        header.take(20)?; // response() validates the RPC header and count.
        let status = header.word()?;
        header.take(4)?;
        let completed = header.word()?;
        let op = match completed {
            1 => 53,
            2 => 22,
            3 => 25,
            4 => 5,
            5 if self.tail != 0 => self.tail,
            _ => return Err("invalid COMMIT budget operation count".into()),
        };
        ensure(
            (status == 0 && op == 5 && self.tail == 0)
                || status == TOO_BIG
                || (self.cache && status == TOO_BIG_TO_CACHE),
            &format!("unexpected COMMIT budget terminal op={op} status={status}"),
        )?;
        // An error at SEQUENCE has no session result and consumes no slot.
        if op == 53 {
            req.cached = None;
        }
        let body = t.response(&reply, &req, status, completed)?;
        let mut res = Xdr(body);
        let mut read = 0;
        if completed > 2 {
            res.op(22)?;
        }
        if completed > 3 {
            res.op(25)?;
            ensure(!res.boolean()?, "unexpected budget READ EOF")?;
            let actual = res.opaque(BLOCK)?;
            read = size(actual.len())?;
            ensure(
                (1..=self.count).contains(&read) && data.starts_with(actual),
                "wrong budget READ data",
            )?;
        }
        let committed = completed == 5 || status == 0;
        if committed {
            res.op(5)?;
            ensure(Some(res.quad()?) == t.verifier, "budget COMMIT verifier")?;
        }
        if status != 0 {
            res.expect("terminal op", op)?;
            res.expect("terminal error", status)?;
            if op == 34 {
                res.expect("empty SETATTR bitmap", 0)?;
            }
        }
        res.end()?;
        //= rfc8881.txt#section-18.36.3
        //= type=test
        //# ca_maxresponsesize:
        //# The maximum size of a COMPOUND or CB_COMPOUND reply that the
        //# requester will accept from the replier including RPC headers
        //# (see the ca_maxrequestsize definition).
        let bytes = reply.len() + 4;
        if peer == Peer::GlideNfs {
            //= rfc8881.txt#section-18.36.3
            //= type=test
            //# After the session is created, if a requester sends a request for which
            //# the size of the reply would exceed ca_maxresponsesize_cached, the
            //# replier will return NFS4ERR_REP_TOO_BIG_TO_CACHE, per the description in
            //# Section 2.10.6.4.
            let expected = if self.cache && t.limits.cached <= t.limits.response {
                //= rfc8881.txt#section-2.10.6.4
                //= type=test
                //# If the reply exceeds ca_maxresponsesize_cached (and sa_cachethis or
                //# csa_cachethis is TRUE), then the server MUST return
                //# NFS4ERR_REP_TOO_BIG_TO_CACHE.
                TOO_BIG_TO_CACHE
            } else {
                //= rfc8881.txt#section-2.10.6.4
                //= type=test
                //# If a reply exceeds ca_maxresponsesize, the reply will have the
                //# status NFS4ERR_REP_TOO_BIG.
                TOO_BIG
            };
            let target = if self.overflow || self.tail == 0 {
                5
            } else {
                self.tail
            };
            ensure(
                read == self.count
                    //= rfc8881.txt#section-2.10.6.4
                    //= type=test
                    //# A replier MAY return NFS4ERR_REP_TOO_BIG as the status for the
                    //# first operation (SEQUENCE or CB_SEQUENCE) in the request, or it
                    //# MAY opt to return it on a subsequent operation (in the same
                    //# COMPOUND or CB_COMPOUND reply).
                    && op == target
                    && committed != self.overflow
                    //= rfc8881.txt#section-18.36.3
                    //= type=test
                    //# After the session is created, if a requester sends a request for
                    //# which the size of the reply would exceed this value, the replier
                    //# will return NFS4ERR_REP_TOO_BIG, per the description in Section
                    //# 2.10.6.4.
                    && (status == 0 || status == expected),
                "GlideNFS COMMIT budget boundary",
            )?;
        }
        mark("after", t.pair, u64::from(committed))?;
        if self.cache {
            //= rfc8881.txt#section-2.10.6.4
            //= type=test
            //# If sa_cachethis or csa_cachethis is TRUE, then the replier MUST cache a
            //# reply except if an error is returned by the SEQUENCE or CB_SEQUENCE
            //# operation (see Section 2.10.6.1.2).
            let replay = t.exchange(&mut req, true)?;
            ensure(
                //= rfc8881.txt#section-2.10.6.4
                //= type=test
                //# Even if NFS4ERR_REP_TOO_BIG_TO_CACHE (or any other error for that
                //# matter) is returned on an operation other than the first operation
                //# (SEQUENCE or CB_SEQUENCE), then the reply MUST be cached if
                //# sa_cachethis or csa_cachethis is TRUE.
                t.response(&replay, &req, status, completed)? == body,
                "budget replay changed result",
            )?;
            mark("replay", t.pair, 0)?;
        }
        if op == 53 {
            t.sequence -= 1;
        }
        //= rfc8881.txt#section-2.10.6.1.3
        //= type=test
        //# If the result of SEQUENCE or CB_SEQUENCE is NFS4_OK, then the slot's
        //# sequence ID MUST be incremented by one.
        t.commit(file)?;
        mark("control", t.pair, 1)?;
        Ok(Outcome {
            op,
            status,
            read,
            bytes,
        })
    }
}
