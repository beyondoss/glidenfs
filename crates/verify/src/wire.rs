//! A test client separate from the production codec. The same program builds
//! live calls and reconstructs the expected bytes of every archived request.
#[cfg(test)]
pub(crate) mod writeback;

#[cfg(test)]
pub(crate) mod backchannel;
#[cfg(test)]
pub(crate) mod capacity;
#[cfg(test)]
pub(crate) mod commit_args;
#[cfg(test)]
pub(crate) mod commit_budget;
#[cfg(test)]
pub(crate) mod commit_limits;
#[cfg(test)]
pub(crate) mod commit_rows;
#[cfg(test)]
pub(crate) mod commit_stale;
#[cfg(test)]
pub(crate) mod commit_uncached;
mod conformance;
#[cfg(test)]
pub(crate) mod evidence;
#[cfg(test)]
pub(crate) use evidence::Stop;
#[cfg(all(test, feature = "krb5i"))]
pub(crate) mod identity_rows;
#[cfg(test)]
pub(crate) mod io_recovery_rows;
#[cfg(test)]
pub(crate) mod locking_rows;
#[cfg(test)]
pub(crate) mod remainder_rows;
#[cfg(test)]
pub(crate) mod restart_rows;
#[cfg(test)]
pub(crate) mod sessions_rows;
#[cfg(test)]
pub(crate) mod state_rows;
#[cfg(test)]
pub(crate) use conformance::{commit_access, devices, moves, orders, owners, shares};
#[cfg(feature = "krb5i")]
pub(crate) mod integrity;
mod load;
#[cfg(all(test, feature = "krb5i"))]
pub(crate) mod machine_rows;
#[cfg(test)]
pub(crate) mod namespace_rows;
#[cfg(test)]
pub(crate) mod pagination;
mod recovery;
mod rename;
pub(crate) use conformance::{Backing, Peer, conformance, delegation, lock_retirement};
pub(crate) use load::{Auth, Traffic, load, shared_image, validate_load};
pub(crate) use recovery::{Cut, RetryStats, SyncStep, acknowledge, group_commit, observer_commit};
mod transport;
#[cfg(test)]
pub(crate) mod utf8;
mod xdr;

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use transport::Channel;
use xdr::{Call, Xdr};

type Result<T> = std::result::Result<T, String>;
type Id = [u8; 16];
const FILE: usize = 1 << 20;
const BLOCK: usize = 4096;
const NOENT: u32 = 2;

fn ensure(ok: bool, why: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(why.to_owned()) }
}

fn check_stability(requested: u32, committed: u32) -> Result<()> {
    ensure(
        (requested..=2).contains(&committed),
        "WRITE stability downgraded or invalid",
    )
}

fn size(n: usize) -> Result<u32> {
    u32::try_from(n).map_err(|_| "length exceeds u32".to_owned())
}

#[derive(Debug)]
pub(crate) struct Report {
    pub(crate) pairs: usize,
    pub(crate) replays: usize,
    pub(crate) nonce: u64,
    pub(crate) prefix: String,
    pub(crate) events: Vec<String>,
    pub(crate) differences: Vec<String>,
    pub(crate) data: Vec<u8>,
}

// Read backing files independently while the NFS client is idle. Archived
// traces have no such evidence and never earn a live verdict.
pub(crate) struct Checkpoint<'a> {
    pub data: &'a [u8],
    pub created: Option<(&'a str, &'a [u8])>,
}

pub(crate) fn live(
    stream: &mut TcpStream,
    capture: &mut impl Write,
    nonce: u64,
    prefix: &str,
    iterations: u32,
    witness: impl FnMut(Checkpoint<'_>) -> Result<()>,
) -> Result<Report> {
    check_prefix(prefix)?;
    run(
        Channel::Live { stream, capture },
        Some((nonce, prefix)),
        iterations,
        witness,
    )
}

pub(crate) fn replay(capture: &mut impl Read, iterations: u32) -> Result<Report> {
    run(
        Channel::Replay {
            capture,
            pending: None,
        },
        None,
        iterations,
        |_| Ok(()),
    )
}

fn check_prefix(prefix: &str) -> Result<()> {
    ensure(
        (1..=8).contains(&prefix.len()) && prefix.bytes().all(|c| c.is_ascii_alphanumeric()),
        "fixture prefix must be 1..8 ASCII alphanumeric bytes",
    )
}

fn run(
    mut channel: Channel<'_>,
    live: Option<(u64, &str)>,
    iterations: u32,
    witness: impl FnMut(Checkpoint<'_>) -> Result<()>,
) -> Result<Report> {
    ensure(
        (1..=256).contains(&iterations),
        "expected 1..=256 iterations",
    )?;
    let (nonce, prefix) = match live {
        Some((nonce, prefix)) => (nonce, prefix.to_owned()),
        None => {
            let mut fields = Xdr(channel.peek()?);
            fields.take(compound(1)?.0.len() + 4)?; // CALL through EXCHANGE_ID opcode
            (fields.quad()?, String::new())
        }
    };
    let mut trace = Trace::new(channel, nonce, prefix);
    trace
        .script(iterations, witness)
        .map_err(|e| format!("{}: {e}", trace.step))?;
    trace.channel.finish()?;
    Ok(trace.report)
}

#[derive(Default, Clone, Copy)]
struct Limits {
    request: u32,
    response: u32,
    cached: u32,
    ops: u32,
    slots: u32,
}

struct Trace<'a> {
    channel: Channel<'a>,
    report: Report,
    step: String,
    pair: usize,
    session: Id,
    sequence: u32,
    limits: Limits,
    handles: HashSet<Vec<u8>>,
    states: HashSet<Id>,
    last_change: Option<u64>,
    verifier: Option<u64>,
    check_replays: bool,
    measuring: bool,
    /// The client reattaches after a server restart and has not yet completed
    /// RECLAIM_COMPLETE: every SEQUENCE reply must carry SEQ4_STATUS_RESTART_RECLAIM_NEEDED.
    reclaim_needed: bool,
}

/// SEQ4_STATUS_CB_PATH_DOWN (0x1) and SEQ4_STATUS_CB_PATH_DOWN_SESSION (0x200), RFC 8881 §18.46.3.
const CB_PATH_DOWN_FLAGS: u32 = 0x201;
/// SEQ4_STATUS_RESTART_RECLAIM_NEEDED, RFC 8881 §18.46.3.
const RESTART_RECLAIM_NEEDED: u32 = 0x100;

struct Open {
    state: Id,
    handle: Vec<u8>,
}

// One owner, one session and forechannel slot 0. Leave space for XID so
// retransmission changes only that word, never the NFS SEQUENCE.
fn compound(count: u32) -> Result<Call> {
    compound_with_tag(count, b"")
}

fn compound_with_tag(count: u32, tag: &[u8]) -> Result<Call> {
    compound_minor(1, count, tag)
}

/// A COMPOUND header for `minor`; the evidence recorder sends other minor versions on purpose.
fn compound_minor(minor: u32, count: u32, tag: &[u8]) -> Result<Call> {
    let mut call = Call::default();
    call.words(&[0, 0, 2, 100003, 4, 1, 1, 28, 0]);
    call.opaque(b"bench")?;
    call.words(&[1000, 1000, 0, 0, 0]);
    call.opaque(tag)?;
    call.words(&[minor, count]);
    Ok(call)
}

struct Request {
    label: String,
    count: u32,
    args: Call,
    cached: Option<bool>,
    miss: bool,
    replay: bool,
}

/// Where a [`Request`]'s AUTH_SYS uid and gid start: after nine header words
/// and the machine name.
#[cfg(test)]
const CREDENTIAL_AT: usize = 48;

impl Request {
    #[cfg(test)]
    /// Send it as `user`, uid and gid, in place of the recorder's 1000.
    fn run_as(&mut self, user: u32) -> Result<()> {
        let ids = self
            .args
            .0
            .get_mut(CREDENTIAL_AT..CREDENTIAL_AT + 8)
            .ok_or("no credential")?;
        ensure(ids == [0, 0, 3, 232, 0, 0, 3, 232], "the credential moved")?;
        let user = user.to_be_bytes();
        ids.copy_from_slice(&[user, user].concat());
        Ok(())
    }

    fn new(label: &str, count: u32) -> Result<Self> {
        Self::with_tag(label, count, b"")
    }

    fn with_tag(label: &str, count: u32, tag: &[u8]) -> Result<Self> {
        Ok(Self {
            label: label.into(),
            count,
            args: compound_with_tag(count, tag)?,
            cached: None,
            miss: false,
            replay: false,
        })
    }
}

#[cfg(test)]
impl<'a> Trace<'a> {
    fn directory_clients(
        clients: &'a mut [(TcpStream, std::fs::File); 2],
        nonce: u64,
    ) -> [Self; 2] {
        let [(a, ac), (b, bc)] = clients;
        [
            Self::new(
                Channel::Live {
                    stream: a,
                    capture: ac,
                },
                nonce,
                "reader".into(),
            ),
            Self::new(
                Channel::Live {
                    stream: b,
                    capture: bc,
                },
                !nonce,
                "writer".into(),
            ),
        ]
    }

    // Send one RPC on this connection before issuing a second client's
    // call. Leave the first reply unread until the other client returns.
    fn overlap<T>(
        &mut self,
        mut req: Request,
        during: impl FnOnce() -> Result<T>,
    ) -> Result<(Vec<u8>, T)> {
        let xid = self.number(&mut req, false)?;
        let Channel::Live { stream, capture } = &mut self.channel else {
            return Err("expected live directory client".into());
        };
        transport::write_frame(*capture, &req.args.0, 0)?;
        transport::send_call(stream, &req.args.0)?;
        let observed = during()?;
        let reply = transport::record(*stream)?;
        transport::write_frame(*capture, &reply, 0)?;
        let mut res = Xdr(&reply);
        res.expect("unread XID", xid)?;
        Ok((self.envelope(res.0, &req)?.to_vec(), observed))
    }
}

impl<'a> Trace<'a> {
    fn new(channel: Channel<'a>, nonce: u64, prefix: String) -> Self {
        Self {
            channel,
            report: Report {
                nonce,
                prefix,
                pairs: 0,
                replays: 0,
                events: Vec::new(),
                differences: Vec::new(),
                data: vec![0; FILE],
            },
            step: String::new(),
            pair: 0,
            session: [0; 16],
            sequence: 0,
            limits: Limits::default(),
            handles: HashSet::new(),
            states: HashSet::new(),
            last_change: None,
            verifier: None,
            check_replays: true,
            measuring: false,
            reclaim_needed: false,
        }
    }

    fn observe(&mut self, key: &str, value: impl std::fmt::Display) {
        if self.measuring {
            return;
        }
        self.report
            .differences
            .push(format!("pair.{}.{key}={value}", self.pair));
    }

    fn sequence(&mut self, label: &str, count: u32, cached: bool) -> Result<Request> {
        let mut req = Request::new(label, count)?;
        self.sequence = self.sequence.checked_add(1).ok_or("sequence exhausted")?;
        req.cached = Some(cached);
        req.args.words(&[53]);
        req.args.0.extend_from_slice(&self.session);
        req.args.words(&[self.sequence, 0, 0, u32::from(cached)]);
        Ok(req)
    }

    fn number(&mut self, req: &mut Request, replay: bool) -> Result<u32> {
        self.report.pairs += 1;
        self.pair = self.report.pairs;
        let xid = size(self.pair)?;
        let name = if replay { "replay " } else { "" };
        self.step = format!("pair {xid} {name}{}", req.label);
        req.args
            .0
            .get_mut(..4)
            .ok_or("missing XID")?
            .copy_from_slice(&xid.to_be_bytes());
        Ok(xid)
    }

    fn exchange(&mut self, req: &mut Request, replay: bool) -> Result<Vec<u8>> {
        let xid = self.number(req, replay)?;
        let reply = self.channel.send(&req.args.0)?;
        let mut xdr = Xdr(&reply);
        xdr.expect("reply XID", xid)?;
        Ok(xdr.0.to_vec())
    }

    // RFC 8881 §2.10.6. Validate both envelopes independently. Linux can
    // recompute SEQUENCE slot limits and callback flags at replay time.
    fn envelope<'r>(&mut self, reply: &'r [u8], req: &Request) -> Result<&'r [u8]> {
        self.response(
            reply,
            req,
            if req.miss { NOENT } else { 0 },
            req.count - u32::from(req.miss),
        )
    }

    fn response<'r>(
        &mut self,
        reply: &'r [u8],
        req: &Request,
        status: u32,
        completed: u32,
    ) -> Result<&'r [u8]> {
        let mut res = Xdr(reply);
        for (field, value) in [
            ("RPC REPLY", 1),
            ("MSG_ACCEPTED", 0),
            ("AUTH_NONE", 0),
            ("verifier length", 0),
            ("RPC success", 0),
        ] {
            res.expect(field, value)?;
        }
        self.compound_result(
            res,
            req,
            status,
            completed,
            (req.args.0.len(), reply.len() + 4),
        )
    }

    fn compound_result<'r>(
        &mut self,
        mut res: Xdr<'r>,
        req: &Request,
        status: u32,
        completed: u32,
        (request_len, reply_len): (usize, usize),
    ) -> Result<&'r [u8]> {
        for (field, value) in [
            ("COMPOUND status", status),
            ("empty tag", 0),
            ("returned operations", completed),
        ] {
            res.expect(field, value)?;
        }
        if let Some(cached) = req.cached {
            res.op(53)?;
            ensure(
                res.fixed::<16>()? == self.session,
                "SEQUENCE session changed",
            )?;
            res.expect("sequence ID", self.sequence)?;
            res.expect("slot ID", 0)?;
            let highest = res.word()?;
            let target = res.word()?;
            self.observe("sequence.highest_slotid", highest);
            self.observe("sequence.target_highest_slotid", target);
            if self.measuring {
                ensure(
                    highest == 0 && target == 0,
                    "unexpected slot range for one-slot session",
                )?;
            }
            let flags = res.word()?;
            self.observe("sequence.flags", format_args!("{flags:#x}"));
            ensure(
                flags & !(CB_PATH_DOWN_FLAGS | RESTART_RECLAIM_NEEDED) == 0,
                "SEQUENCE flags beyond callback unavailability and reclaim",
            )?;
            // RFC 8881 §18.46.3: "Until the client sends a global RECLAIM_COMPLETE, every
            // SEQUENCE operation will return" the flag, and never afterwards.
            ensure(
                (flags & RESTART_RECLAIM_NEEDED != 0) == self.reclaim_needed,
                "SEQUENCE RESTART_RECLAIM_NEEDED does not match RECLAIM_COMPLETE state",
            )?;
            let len = size(reply_len)?;
            // REQ_TOO_BIG can follow a successful SEQUENCE (§2.10.6.4).
            // Only an explicitly expected rejection permits an oversized call.
            let rejected = cfg!(test) && status == 10065;
            ensure(
                (size(request_len)? <= self.limits.request || rejected)
                    && len <= self.limits.response
                    && (!cached || len <= self.limits.cached),
                "negotiated channel size exceeded",
            )?;
        }
        Ok(res.0)
    }

    fn rpc(&mut self, mut req: Request) -> Result<Vec<u8>> {
        #[cfg(feature = "krb5i")]
        if let Channel::Signed(client) = &mut self.channel {
            let result = client.compound(&req.args)?;
            let body = self.compound_result(
                Xdr(&result.body),
                &req,
                if req.miss { NOENT } else { 0 },
                req.count - u32::from(req.miss),
                result.wire_lengths,
            )?;
            return Ok(body.to_vec());
        }
        let reply = self.exchange(&mut req, false)?;
        let payload = self.envelope(&reply, &req)?;
        if self.measuring {
            // Load runs verify every response without retaining an event per RPC.
            return Ok(payload.to_vec());
        }
        let status = if req.miss { "NOENT" } else { "OK" };
        let seq = if req.cached.is_some() {
            self.sequence
        } else {
            0
        };
        let event = format!("{} seq={seq} status={status}", req.label);
        self.report.events.push(event.clone());
        if self.check_replays && req.replay {
            let first = self.step.clone();
            let repeated = self.exchange(&mut req, true)?;
            ensure(
                self.envelope(&repeated, &req)? == payload,
                "cached result changed after SEQUENCE",
            )?;
            self.report.events.push(format!("REPLAY {event}"));
            self.report.replays += 1;
            self.step = first;
            self.pair -= 1;
        }
        Ok(payload.to_vec())
    }

    fn setup(&mut self) -> Result<(u64, String, Vec<u8>)> {
        self.setup_with_cache(4096)
    }

    fn identify(&mut self) -> Result<(u64, u32, String)> {
        let (client, first, owner, _) = self.identify_with_flags()?;
        Ok((client, first, owner))
    }

    fn identify_with_flags(&mut self) -> Result<(u64, u32, String, u32)> {
        let owner = format!("bench-{}-0", self.report.nonce);
        let mut req = Request::new("EXCHANGE_ID", 1)?;
        req.args.words(&[42]);
        req.args.quad(self.report.nonce);
        req.args.opaque(owner.as_bytes())?;
        req.args.words(&[0, 0, 0]);
        let reply = self.rpc(req)?;
        let (client, first, flags) = self.identity_reply(&reply)?;
        Ok((client, first, owner, flags))
    }

    fn identity_reply(&mut self, reply: &[u8]) -> Result<(u64, u32, u32)> {
        let mut res = Xdr(reply);
        res.op(42)?;
        let client = res.quad()?;
        let first = res.word()?;
        let flags = res.word()?;
        ensure(
            flags & 0x30000 != 0 && flags & 0x8000_0000 == 0,
            "EXCHANGE_ID flags",
        )?;
        self.observe("exchange.flags", format_args!("{flags:#x}"));
        res.expect("SP4_NONE", 0)?;
        res.quad()?; // opaque server_owner minor ID
        let major = res.opaque(1024)?;
        let scope = res.opaque(1024)?;
        self.observe("exchange.owner_length", major.len());
        self.observe("exchange.scope_length", scope.len());
        self.observe("exchange.owner_matches_scope", major == scope);
        let implementation = res.boolean()?; // variable length array with bound one
        self.observe("exchange.implementation_present", implementation);
        if implementation {
            self.observe("exchange.domain_length", res.opaque(1024)?.len());
            self.observe("exchange.name_length", res.opaque(1024)?.len());
            res.quad()?;
            ensure(
                res.word()? < 1_000_000_000,
                "implementation timestamp nanoseconds",
            )?;
        } else {
            self.observe("exchange.domain_length", "absent");
            self.observe("exchange.name_length", "absent");
        }
        res.end()?;
        Ok((client, first, flags))
    }

    fn setup_with_cache(&mut self, offer: u32) -> Result<(u64, String, Vec<u8>)> {
        let (client, first, owner) = self.identify()?;
        let dir = self.confirm(client, first, offer)?;
        Ok((client, owner, dir))
    }

    fn confirm(&mut self, client: u64, first: u32, offer: u32) -> Result<Vec<u8>> {
        let req = Self::session_request(client, first, offer, 1)?;
        let reply = self.rpc(req)?;
        (self.session, self.limits) = self.session_grant(&reply, first, offer)?;
        self.reclaim_dir()
    }

    fn reclaim_dir(&mut self) -> Result<Vec<u8>> {
        let mut req = self.sequence("RECLAIM_COMPLETE", 2, true)?;
        req.args.words(&[58, 0]);
        let reply = self.rpc(req)?;
        // The SEQUENCE of this call was flagged; later ones are not.
        self.reclaim_needed = false;
        let mut res = Xdr(&reply);
        res.op(58)?;
        res.end()?;

        let volume = self.resolve(None, "v000")?;
        self.resolve(Some(&volume), "d000")
    }
    fn script(
        &mut self,
        iterations: u32,
        mut witness: impl FnMut(Checkpoint<'_>) -> Result<()>,
    ) -> Result<()> {
        let (client, owner, dir) = self.setup()?;
        let mut data_handle = None;
        for i in 0..iterations {
            self.lookup(&dir, None)?;
            self.lookup(&dir, Some(i))?;
            let existing =
                self.open(&dir, client, &owner, "data", false, data_handle.as_deref())?;
            let off = usize::try_from((i * 83) % 256).map_err(|_| "offset")? * BLOCK;
            let written = self.write(&existing, i, off, 1)?;
            self.update(off, &written)?;
            self.read(&existing, off, BLOCK, None)?;
            self.commit(&existing)?;
            witness(Checkpoint {
                data: &self.report.data,
                created: None,
            })?;
            let durable = self.write(&existing, i, off, 2)?;
            self.update(off, &durable)?;
            self.read(&existing, off, BLOCK, None)?;
            self.read(&existing, off & !65535, 65536, None)?;
            self.close(&existing, false)?;
            data_handle = Some(existing.handle);

            let name = format!("new{}000{i:08x}", self.report.prefix);
            let created = self.open(&dir, client, &owner, &name, true, None)?;
            let image = self.write(&created, i, 0, 3)?;
            self.read(&created, 0, BLOCK, Some(&image))?;
            self.close(&created, true)?;
            witness(Checkpoint {
                data: &self.report.data,
                created: Some((&name, &image)),
            })?;
            self.remove(&dir, &name)?;
        }
        self.destroy(client)
    }

    fn destroy_session(&mut self, id: Id) -> Result<()> {
        let mut req = Request::new("DESTROY_SESSION", 1)?;
        req.args.words(&[44]);
        req.args.0.extend_from_slice(&id);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(44)?;
        res.end()
    }

    fn destroy(&mut self, client: u64) -> Result<()> {
        self.destroy_session(self.session)?;
        let mut req = Request::new("DESTROY_CLIENTID", 1)?;
        req.args.words(&[57]);
        req.args.quad(client);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(57)?;
        res.end()
    }

    fn session_request(client: u64, first: u32, offer: u32, slots: u32) -> Result<Request> {
        Self::session_request_with_response(client, first, offer, slots, 1048576)
    }

    fn session_request_with_response(
        client: u64,
        first: u32,
        offer: u32,
        slots: u32,
        response: u32,
    ) -> Result<Request> {
        Self::session_request_with_sizes(client, first, offer, slots, 1048576, response)
    }

    fn session_request_with_sizes(
        client: u64,
        first: u32,
        offer: u32,
        slots: u32,
        request: u32,
        response: u32,
    ) -> Result<Request> {
        let mut req = Request::new("CREATE_SESSION", 1)?;
        req.args.words(&[43]);
        req.args.quad(client);
        req.args.words(&[
            first, 0, 0, request, response, offer, 16, slots, 0, 0, 4096, 4096, 0, 2, 1, 0, 0, 1, 0,
        ]);
        Ok(req)
    }

    fn session_grant(&mut self, reply: &[u8], first: u32, offer: u32) -> Result<(Id, Limits)> {
        let (id, fore) = self.decode_session_grant(reply, first)?;
        ensure(
            fore.request >= 8192
                && fore.response >= 66000
                && fore.cached >= offer.min(512)
                && fore.cached <= offer
                && fore.ops >= 4
                && fore.slots >= 1,
            "insufficient forechannel limits",
        )?;
        Ok((id, fore))
    }

    fn decode_session_grant(&mut self, reply: &[u8], first: u32) -> Result<(Id, Limits)> {
        let mut res = Xdr(reply);
        res.op(43)?;
        let session = res.fixed()?;
        res.expect("session sequence", first)?;
        res.expect("session flags", 0)?;
        let mut fore = None;
        for key in ["fore", "back"] {
            let [pad, request, response, cached, ops, slots] = [
                res.word()?,
                res.word()?,
                res.word()?,
                res.word()?,
                res.word()?,
                res.word()?,
            ];
            let rdma = if res.boolean()? {
                Some(res.word()?)
            } else {
                None
            };
            for (field, value) in [
                ("header_pad", pad),
                ("max_request", request),
                ("max_response", response),
                ("max_cached_response", cached),
                ("max_ops", ops),
                ("max_requests", slots),
            ] {
                self.observe(&format!("{key}.{field}"), value);
            }
            self.observe(&format!("{key}.rdma_ird"), format_args!("{rdma:?}"));
            if key == "fore" {
                fore = Some(Limits {
                    request,
                    response,
                    cached,
                    ops,
                    slots,
                });
            }
        }
        res.end()?;
        Ok((session, fore.ok_or("missing forechannel")?))
    }

    fn resolve(&mut self, parent: Option<&[u8]>, name: &str) -> Result<Vec<u8>> {
        let mut req = self.sequence(&format!("LOOKUP {name} GETFH"), 4, true)?;
        if let Some(fh) = parent {
            req.args.putfh(fh)?;
        } else {
            req.args.words(&[24]);
        }
        req.args.words(&[15]);
        req.args.opaque(name.as_bytes())?;
        req.args.words(&[10]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(if parent.is_some() { 22 } else { 24 })?;
        res.op(15)?;
        self.handle(res, None)
    }

    fn handle(&mut self, mut res: Xdr<'_>, prior: Option<&[u8]>) -> Result<Vec<u8>> {
        res.op(10)?;
        let fh = res.opaque(128)?;
        ensure(!fh.is_empty(), "empty file handle")?;
        if let Some(old) = prior {
            ensure(old == fh, "data handle changed")?;
        } else {
            ensure(self.handles.insert(fh.to_vec()), "aliased file handles")?;
        }
        self.observe("getfh.length", fh.len());
        res.end()?;
        Ok(fh.to_vec())
    }

    fn lookup(&mut self, dir: &[u8], miss: Option<u32>) -> Result<()> {
        let mut req = self.sequence(
            if miss.is_some() {
                "LOOKUP missing"
            } else {
                "LOOKUP item GETATTR"
            },
            4,
            true,
        )?;
        req.args.putfh(dir)?;
        req.args.words(&[15]);
        if let Some(i) = miss {
            req.miss = true;
            let suffix = format!("000{i:08x}");
            if self.report.prefix.is_empty() {
                let mut next = Xdr(self.channel.peek()?);
                next.take(req.args.0.len())?;
                let prefix = std::str::from_utf8(next.opaque(255)?)
                    .map_err(|_| "bad miss name")?
                    .strip_prefix("miss")
                    .and_then(|n| n.strip_suffix(&suffix))
                    .ok_or("bad miss prefix")?;
                check_prefix(prefix)?;
                self.report.prefix = prefix.into();
            }
            req.args
                .opaque(format!("miss{}{suffix}", self.report.prefix).as_bytes())?;
        } else {
            req.args.opaque(b"item")?;
        }
        req.args.words(&[9, 1, 0x12]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        if miss.is_some() {
            res.expect("LOOKUP opcode", 15)?;
            res.expect("LOOKUP NOENT", NOENT)?;
        } else {
            res.op(15)?;
            res.op(9)?;
            res.expect("GETATTR bitmap length", 1)?;
            res.expect("GETATTR attributes", 0x12)?;
            res.expect("GETATTR data length", 12)?;
            res.expect("item type NF4REG", 1)?;
            ensure(res.quad()? == 31, "item size")?;
        }
        res.end()
    }

    fn change(&mut self, res: &mut Xdr<'_>, mutation: bool) -> Result<()> {
        let atomic = res.boolean()?;
        let before = res.quad()?;
        let after = res.quad()?;
        let continuous = self.last_change.is_none_or(|previous| previous == before);
        self.observe("change.atomic", atomic);
        self.observe("change.continuous", continuous);
        self.observe("change.changed", before != after);
        ensure(continuous, "unexpected directory change in private fixture")?;
        if mutation {
            ensure(
                !atomic || before != after,
                "unchanged atomic change_info on mutation",
            )?;
        } else {
            ensure(before == after, "opening existing data changed directory")?;
        }
        self.last_change = Some(after);
        Ok(())
    }

    fn open(
        &mut self,
        dir: &[u8],
        client: u64,
        owner: &str,
        name: &str,
        create: bool,
        prior: Option<&[u8]>,
    ) -> Result<Open> {
        let req = self.open_request(dir, client, owner, name, create.then_some(0o600))?;
        let reply = self.rpc(req)?;
        self.open_result(&reply, create, prior)
    }

    fn open_request(
        &mut self,
        dir: &[u8],
        client: u64,
        owner: &str,
        name: &str,
        mode: Option<u32>,
    ) -> Result<Request> {
        let label = if mode.is_some() {
            "OPEN create GETFH"
        } else {
            "OPEN data GETFH"
        };
        let mut req = self.sequence(label, 4, true)?;
        req.replay = mode.is_some();
        req.args.putfh(dir)?;
        req.args.words(&[18, 0, 3, 0]);
        req.args.quad(client);
        req.args.opaque(owner.as_bytes())?;
        if let Some(mode) = mode {
            req.args.words(&[1, 0, 2, 0, 2, 4, mode]);
        } else {
            req.args.words(&[0]);
        }
        req.args.words(&[0]);
        req.args.opaque(name.as_bytes())?;
        req.args.words(&[10]);
        Ok(req)
    }

    fn open_result(&mut self, reply: &[u8], create: bool, prior: Option<&[u8]>) -> Result<Open> {
        self.open_with_attrs(reply, create, prior, if create { 1 << 33 } else { 0 })
    }

    fn open_with_attrs(
        &mut self,
        reply: &[u8],
        create: bool,
        prior: Option<&[u8]>,
        expected: u128,
    ) -> Result<Open> {
        let mut res = Xdr(reply);
        res.op(22)?;
        res.op(18)?;
        let state: Id = res.fixed()?;
        let mut id = Xdr(&state);
        id.expect("new open state sequence", 1)?;
        ensure(
            id.0 != [0; 12] && id.0 != [0xff; 12] && self.states.insert(state),
            "reserved or reused OPEN stateid",
        )?;
        self.change(&mut res, create)?;
        let flags = res.word()?;
        ensure(flags & 2 == 0, "unexpected OPEN_CONFIRM")?;
        self.observe("open.flags", format_args!("{flags:#x}"));
        let words = res.word()?;
        ensure(words <= 3, "oversize OPEN attrset")?;
        let attrs = (0..words).map(|_| res.word()).collect::<Result<Vec<_>>>()?;
        self.observe("open.attrset", format_args!("{attrs:?}"));
        let actual = attrs
            .iter()
            .rev()
            .fold(0_u128, |mask, &word| (mask << 32) | u128::from(word));
        if actual != expected {
            return Err(format!(
                "OPEN attrset expected {expected:#x}, got {actual:#x}"
            ));
        }
        res.expect("no delegation", 0)?;
        let handle = self.handle(res, prior)?;
        Ok(Open { state, handle })
    }

    fn write(&mut self, file: &Open, iteration: u32, off: usize, phase: u32) -> Result<Vec<u8>> {
        let mut payload = Call::default();
        payload.words(&[iteration, phase]);
        payload.0.resize(BLOCK, 1);
        self.write_payload(file, off, phase, &payload.0)?;
        Ok(payload.0)
    }

    fn write_payload(
        &mut self,
        file: &Open,
        off: usize,
        phase: u32,
        payload: &[u8],
    ) -> Result<u32> {
        self.write_request(
            file,
            off,
            if phase == 1 { 0 } else { 2 },
            phase != 1,
            payload,
        )
    }

    fn write_request(
        &mut self,
        file: &Open,
        off: usize,
        stability: u32,
        replay: bool,
        payload: &[u8],
    ) -> Result<u32> {
        let count = size(payload.len())?;
        let mut req = self.sequence(
            &format!("WRITE stable={stability} offset={off} count={count}"),
            3,
            true,
        )?;
        req.replay = replay;
        req.args.putfh(&file.handle)?;
        req.args.words(&[38]);
        req.args.0.extend_from_slice(&file.state);
        req.args.quad(u64::from(size(off)?));
        req.args.words(&[stability]);
        req.args.opaque(payload)?;
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(38)?;
        res.expect("WRITE count", count)?;
        let committed = res.word()?;
        check_stability(stability, committed)?;
        self.observe("write.committed", committed);
        let verifier = res.quad()?;
        //= rfc8881.txt#section-18.32.3
        //= type=test
        //# This cookie MUST be unchanged during a single
        //# instance of the NFSv4.1 server and MUST be unique between instances
        //# of the NFSv4.1 server.
        let matches = *self.verifier.get_or_insert(verifier) == verifier;
        ensure(matches, "WRITE verifier changed")?;
        res.end()?;
        Ok(committed)
    }

    fn update(&mut self, off: usize, payload: &[u8]) -> Result<()> {
        self.report
            .data
            .get_mut(off..off + payload.len())
            .ok_or("bad model offset")?
            .copy_from_slice(payload);
        Ok(())
    }

    fn commit(&mut self, file: &Open) -> Result<()> {
        let mut req = self.sequence("COMMIT data", 3, true)?;
        req.args.putfh(&file.handle)?;
        req.args.words(&[5, 0, 0, 0]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(5)?;
        ensure(
            Some(res.quad()?) == self.verifier,
            "COMMIT verifier changed",
        )?;
        res.end()
    }

    fn read(
        &mut self,
        file: &Open,
        off: usize,
        count: usize,
        created: Option<&[u8]>,
    ) -> Result<()> {
        let mut req = self.sequence(&format!("READ offset={off} count={count}"), 3, false)?;
        req.args.putfh(&file.handle)?;
        req.args.words(&[25]);
        req.args.0.extend_from_slice(&file.state);
        req.args.quad(u64::from(size(off)?));
        req.args.words(&[size(count)?]);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(25)?;
        let image = created.unwrap_or(&self.report.data);
        let start = off.min(image.len());
        let end = off.saturating_add(count).min(image.len());
        ensure(res.boolean()? == (end == image.len()), "READ EOF")?;
        let actual = res.opaque(count)?;
        let expected = image.get(start..end).ok_or("bad read model offset")?;
        if actual != expected {
            let pos = actual
                .iter()
                .zip(expected)
                .take_while(|(a, b)| a == b)
                .count();
            return Err(format!(
                "READ length or payload differs at file byte {}",
                off + pos
            ));
        }
        res.end()
    }

    fn close(&mut self, file: &Open, created: bool) -> Result<()> {
        let mut req = self.sequence(
            if created {
                "CLOSE created"
            } else {
                "CLOSE data"
            },
            3,
            true,
        )?;
        req.replay = created;
        req.args.putfh(&file.handle)?;
        req.args.words(&[4, 0]);
        req.args.0.extend_from_slice(&file.state);
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(4)?;
        let seq = res.word()?;
        let other = res.take(12)?;
        if seq == u32::MAX && other == [0; 12] {
            self.observe("close.stateid", "invalid");
        } else {
            ensure(
                seq == Xdr(&file.state).word()?.wrapping_add(1).max(1)
                    && Some(other) == file.state.get(4..),
                "unrelated CLOSE stateid",
            )?;
            self.observe("close.stateid", "incremented");
        }
        res.end()
    }

    fn remove(&mut self, dir: &[u8], name: &str) -> Result<()> {
        let mut req = self.sequence("REMOVE created", 3, true)?;
        req.replay = true;
        req.args.putfh(dir)?;
        req.args.words(&[28]);
        req.args.opaque(name.as_bytes())?;
        let reply = self.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(28)?;
        self.change(&mut res, true)?;
        res.end()
    }
}

pub(crate) fn procedures(stream: &mut TcpStream, log: &mut impl Write) -> Result<()> {
    // RFC 8881 sections 16.1 and 16.2. Exact RPC bytes, with known XIDs.
    let mut batch = Call::default();
    let mut replies = Vec::new();
    for (xid, procedure, tag, minor, status) in [
        (1, 0, b"".as_slice(), 1, 0),
        (2, 1, b"hello", 1, 0),
        (3, 1, b"v", 99, 10021),
        (4, 1, b"", 1, 0),
    ] {
        let mut call = Call::default();
        call.words(&[xid, 0, 2, 100003, 4, procedure, 1, 28, 0]);
        call.opaque(b"probe")?;
        call.words(&[1000, 1000, 0, 0, 0]);
        let mut reply = Call::default();
        reply.words(&[xid, 1, 0, 0, 0, 0]);
        if procedure == 1 {
            call.opaque(tag)?;
            call.words(&[minor, 0]);
            reply.words(&[status]);
            reply.opaque(tag)?;
            reply.words(&[0]);
        }
        let mut rest = call.0.as_slice();
        if xid == 2 {
            let (first, second) = rest.split_at_checked(13).ok_or("short probe")?;
            batch.words(&[size(first.len())?]);
            batch.0.extend_from_slice(first);
            rest = second;
        }
        batch.words(&[0x8000_0000 | size(rest.len())?]);
        batch.0.extend_from_slice(rest);
        replies.push(reply.0);
    }
    stream.write_all(&batch.0).map_err(|e| e.to_string())?;
    for _ in 0..4 {
        let actual = transport::record(stream)?;
        let Some(index) = replies.iter().position(|r| *r == actual) else {
            return Err(format!("unexpected RPC reply {actual:02x?}"));
        };
        replies.swap_remove(index);
    }
    writeln!(
        log,
        "PASS NULL, tagged fragmented COMPOUND, minor mismatch, empty COMPOUND"
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

mod paired;
pub(crate) use paired::measurement;
mod isolation;
pub(crate) use isolation::isolate;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_reply_matches_rfc_table_20() {
        const ALLOWED: [(u32, u32); 6] = include!("../../../verify/fixtures/write-stability.in");
        for requested in [0, 1, 2, 3, u32::MAX] {
            for committed in [0, 1, 2, 3, u32::MAX] {
                assert_eq!(
                    check_stability(requested, committed).is_ok(),
                    ALLOWED.contains(&(requested, committed)),
                    "stable={requested} committed={committed}"
                );
            }
        }
    }

    // A complete cached RECLAIM_COMPLETE pair with a new XID and mutable
    // SEQUENCE fields. Construct the response independently of rpc().
    fn cached_pair(flags: u32, body_status: u32, sequence: u32) -> Result<Report> {
        let mut tape = Vec::new();
        let append = |out: &mut Vec<u8>, frame: &[u8]| -> Result<()> {
            out.extend_from_slice(&size(frame.len())?.to_be_bytes());
            out.extend_from_slice(frame);
            Ok(())
        };
        for xid in [1, 2] {
            let repeated = xid == 2;
            let mut request = compound(2)?;
            request
                .0
                .get_mut(..4)
                .ok_or("missing XID")?
                .copy_from_slice(&u32::to_be_bytes(xid));
            request.words(&[53, 1, 2, 3, 4, 1, 0, 0, 1, 58, 0]);
            let mut reply = Call::default();
            reply.words(&[xid, 1, 0, 0, 0, 0, 0, 0, 2, 53, 0, 1, 2, 3, 4]);
            if repeated {
                reply.words(&[sequence, 0, 1, 1, flags, 58, body_status]);
            } else {
                reply.words(&[1, 0, 0, 0, 1, 58, 0]);
            }
            append(&mut tape, &request.0)?;
            append(&mut tape, &reply.0)?;
        }

        let mut input = tape.as_slice();
        let mut trace = Trace::new(
            Channel::Replay {
                capture: &mut input,
                pending: None,
            },
            0,
            "test".into(),
        );
        trace.session = [0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4];
        trace.limits = Limits {
            request: 512,
            response: 512,
            cached: 512,
            ops: 4,
            slots: 1,
        };
        let mut req = trace.sequence("RECLAIM_COMPLETE", 2, true)?;
        req.args.words(&[58, 0]);
        req.replay = true;
        let bytes = trace.rpc(req)?;
        let mut result = Xdr(&bytes);
        result.op(58)?;
        result.end()?;
        trace.channel.finish()?;
        Ok(trace.report)
    }

    #[test]
    fn replay_sequence_recomputation_stays_observable() -> Result<()> {
        let report = cached_pair(0, 0, 1)?;
        assert_eq!(report.replays, 1);
        assert!(
            report
                .differences
                .iter()
                .any(|s| s == "pair.1.sequence.flags=0x1")
        );
        assert!(
            report
                .differences
                .iter()
                .any(|s| s == "pair.2.sequence.flags=0x0")
        );
        assert!(cached_pair(0, 5, 1).is_err_and(|e| e.contains("cached result changed")));
        assert!(cached_pair(0, 0, 2).is_err_and(|e| e.contains("sequence ID")));
        assert!(cached_pair(0x1000, 0, 1).is_err_and(|e| e.contains("SEQUENCE flags")));
        Ok(())
    }

    #[test]
    fn reject_missing_or_unbounded_script_inputs() {
        for prefix in ["", "a/b", "abcdefghij", "a\0b"] {
            assert!(check_prefix(prefix).is_err());
        }
        for iterations in [0, 1, 257] {
            assert!(replay(&mut [].as_slice(), iterations).is_err());
        }
    }
}
