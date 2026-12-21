//! RFC 2203 client for the disposable MIT load fixture. No archived
//! AUTH_SYS envelope or credential is transmitted on a signed channel.
use super::{Call, Result, Xdr, ensure, transport};
use libgssapi::{
    context::{ClientCtx, CtxFlags, SecurityContext},
    credential::{Cred, CredUsage},
    name::Name,
    oid::{GSS_MECH_KRB5, GSS_NT_KRB5_PRINCIPAL},
};
use std::net::TcpStream;

pub(crate) const SERVICE: &str = "nfs/localhost@GLIDENFS.TEST";
pub(crate) const PRINCIPAL: &str = "alice@GLIDENFS.TEST";
const GSS: u32 = 6;
const INTEGRITY: u32 = 2;
const MAX_TOKEN: usize = 65536;

pub(crate) fn check_realm() -> Result<()> {
    use std::env::var;
    let invalid = "use verify/kerberos.sh with a disposable realm";
    let dir = var("KRB5RCACHEDIR").map_err(|_| invalid)?;
    let suffix = dir
        .strip_prefix("/dev/shm/glidenfs-kerberos.")
        .ok_or(invalid)?;
    ensure(
        suffix.len() == 8
            && suffix.bytes().all(|c| c.is_ascii_alphanumeric())
            && var("KRB5_CONFIG").as_deref() == Ok(format!("{dir}/krb5.conf").as_str())
            && var("KRB5_KTNAME").as_deref() == Ok(format!("FILE:{dir}/nfs.keytab").as_str())
            && var("KRB5CCNAME").as_deref() == Ok(format!("FILE:{dir}/alice.ccache").as_str()),
        invalid,
    )
}

/// One RPCSEC_GSS context: the GSS state, the server's handle and the last sequence number used.
/// It holds no connection, so two contexts (two principals) can share one TCP connection.
pub(super) struct Session {
    ctx: ClientCtx,
    handle: Vec<u8>,
    sequence: u32,
}

/// What one signed exchange put on the wire, and the protected reply body inside it.
pub(super) struct Wire {
    pub(super) request: Vec<u8>,
    pub(super) reply: Vec<u8>,
    pub(super) body: Vec<u8>,
}

pub(super) struct Verified {
    pub(super) body: Vec<u8>,
    pub(super) wire_lengths: (usize, usize),
}

fn gss(error: libgssapi::error::Error) -> String {
    format!("load client GSS: {error}")
}

fn header(xid: u32, procedure: u32, control: u32, sequence: u32, handle: &[u8]) -> Result<Call> {
    let mut cred = Call::default();
    cred.words(&[1, control, sequence, INTEGRITY]);
    cred.opaque(handle)?;
    let mut req = Call::default();
    req.words(&[xid, 0, 2, 100003, 4, procedure, GSS]);
    req.opaque(&cred.0)?;
    Ok(req)
}

fn accepted<'a>(reply: &mut Xdr<'a>, xid: u32) -> Result<&'a [u8]> {
    reply.expect("XID", xid)?;
    reply.expect("RPC REPLY", 1)?;
    reply.expect("MSG_ACCEPTED", 0)?;
    reply.expect("RPCSEC_GSS", GSS)?;
    let mic = reply.opaque(400)?;
    reply.expect("RPC SUCCESS", 0)?;
    Ok(mic)
}

/// A request built for AUTH_SYS (24 header bytes, the AUTH_SYS credential, an AUTH_NONE verifier): the
/// COMPOUND that follows, which RPCSEC_GSS protects instead.
pub(super) fn compound_of(call: &[u8]) -> Result<&[u8]> {
    let mut request = Xdr(call);
    request.take(24)?;
    request.expect("fixture AUTH_SYS", 1)?;
    request.opaque(400)?;
    request.expect("fixture AUTH_NONE", 0)?;
    request.expect("empty verifier", 0)?;
    Ok(request.0)
}

impl Session {
    /// Create a context for `who` (a credential named from the ccache collection, or the default one, which must be `PRINCIPAL`, when None) and
    /// return the INIT exchange with it. `xid` numbers the INIT call.
    pub(super) fn connect(
        stream: &mut TcpStream,
        who: Option<&str>,
        xid: u32,
    ) -> Result<(Self, Wire)> {
        let target = Name::new(SERVICE.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL)).map_err(gss)?;
        let required = CtxFlags::GSS_C_MUTUAL_FLAG | CtxFlags::GSS_C_INTEG_FLAG;
        let cred = match who {
            None => None,
            Some(name) => {
                let name = Name::new(name.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL)).map_err(gss)?;
                Some(Cred::acquire(Some(&name), None, CredUsage::Initiate, None).map_err(gss)?)
            }
        };
        let who = who.unwrap_or(PRINCIPAL);
        let mut ctx = ClientCtx::new(cred, target, required, Some(GSS_MECH_KRB5));
        let token = ctx
            .step(None, None)
            .map_err(gss)?
            .ok_or("missing Kerberos INIT token")?;
        let mut init = header(xid, 0, 1, 0, &[])?;
        init.words(&[0, 0]);
        init.opaque(&token)?;
        transport::send_call(stream, &init.0)?;
        let bytes = transport::record(stream)?;
        let mut reply = Xdr(&bytes);
        let mic = accepted(&mut reply, xid)?;
        let handle = reply.opaque(380)?.to_vec();
        reply.expect("GSS_S_COMPLETE", 0)?;
        reply.expect("minor status", 0)?;
        let window = reply.word()?;
        let response = reply.opaque(MAX_TOKEN)?;
        reply.end()?;
        ensure(
            !handle.is_empty() && window > 0 && !response.is_empty(),
            "incomplete INIT",
        )?;
        ensure(
            ctx.step(Some(response), None).map_err(gss)?.is_none() && ctx.is_complete(),
            "Kerberos context incomplete",
        )?;
        let info = ctx.info().map_err(gss)?;
        ensure(
            info.local
                && info.open
                && !info.lifetime.is_zero()
                && info.mechanism == GSS_MECH_KRB5
                && info.flags.contains(required)
                && !info
                    .flags
                    .intersects(CtxFlags::GSS_C_ANON_FLAG | CtxFlags::GSS_C_DELEG_FLAG)
                && &*info.source_name.display_name().map_err(gss)? == who.as_bytes()
                && &*info.target_name.display_name().map_err(gss)? == SERVICE.as_bytes(),
            "unexpected Kerberos identities or context properties",
        )?;
        ctx.verify_mic(&window.to_be_bytes(), mic).map_err(gss)?;
        let wire = Wire {
            request: init.0,
            reply: bytes,
            body: Vec::new(),
        };
        Ok((
            Self {
                ctx,
                handle,
                sequence: 0,
            },
            wire,
        ))
    }

    /// The signed request for `compound` (a COMPOUND without its RPC header), or for destroying the
    /// context when it is None, and the sequence number it carries.
    fn request(&mut self, xid: u32, compound: Option<&[u8]>) -> Result<(Call, u32)> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .filter(|&s| s < 1 << 31)
            .ok_or("GSS sequence exhausted")?;
        let seq = self.sequence;
        let (procedure, control) = if compound.is_some() { (1, 0) } else { (0, 3) };
        let mut req = header(xid, procedure, control, seq, &self.handle)?;
        let verifier = self.ctx.get_mic(&req.0).map_err(gss)?;
        req.words(&[GSS]);
        req.opaque(&verifier)?;
        if let Some(args) = compound {
            let mut data = Call::default();
            data.words(&[seq]);
            data.0.extend_from_slice(args);
            req.opaque(&data.0)?;
            req.opaque(&self.ctx.get_mic(&data.0).map_err(gss)?)?;
        }
        Ok((req, seq))
    }

    /// Send `compound` under integrity protection, or destroy the context when it is None, and verify
    /// every MIC of the reply. `xid` numbers the call.
    pub(super) fn protected(
        &mut self,
        stream: &mut TcpStream,
        xid: u32,
        compound: Option<&[u8]>,
    ) -> Result<Wire> {
        let (req, seq) = self.request(xid, compound)?;
        transport::send_call(stream, &req.0)?;
        let bytes = transport::record(stream)?;
        let mut reply = Xdr(&bytes);
        let verifier = accepted(&mut reply, xid)?;
        self.ctx
            .verify_mic(&seq.to_be_bytes(), verifier)
            .map_err(gss)?;
        let body = if compound.is_some() {
            let data = reply.opaque(1 << 20)?;
            let mic = reply.opaque(400)?;
            self.ctx.verify_mic(data, mic).map_err(gss)?;
            let mut res = Xdr(data);
            res.expect("protected sequence", seq)?;
            res.0.to_vec()
        } else {
            Vec::new()
        };
        reply.end()?;
        Ok(Wire {
            request: req.0,
            reply: bytes,
            body,
        })
    }
}

pub(super) struct Client<'a> {
    stream: &'a mut TcpStream,
    session: Session,
}

impl<'a> Client<'a> {
    pub(super) fn connect(stream: &'a mut TcpStream) -> Result<Self> {
        let (session, _) = Session::connect(stream, None, 0)?;
        Ok(Self { stream, session })
    }

    pub(super) fn compound(&mut self, call: &Call) -> Result<Verified> {
        // Request builds a conventional CALL for the other fixture profiles.
        self.protected(Some(compound_of(&call.0)?))
    }

    pub(super) fn destroy(&mut self) -> Result<()> {
        self.protected(None).map(drop)
    }

    fn protected(&mut self, compound: Option<&[u8]>) -> Result<Verified> {
        // The load client numbers each call by its sequence number.
        let xid = self.session.sequence + 1;
        let wire = self.session.protected(self.stream, xid, compound)?;
        Ok(Verified {
            wire_lengths: (wire.request.len(), wire.reply.len()),
            body: wire.body,
        })
    }
}

// Linux may let an unsigned client negotiate a session before the
// namespace enforces sec=krb5i. A failed connection proves nothing.
pub(crate) fn unsigned_denied(stream: &mut TcpStream, nonce: u64) -> Result<&'static str> {
    use super::{Channel, Trace};
    transport::send_call(stream, &super::compound(0)?.0)?;
    let bytes = transport::record(stream)?;
    let mut reply = Xdr(&bytes);
    reply.expect("XID", 0)?;
    reply.expect("REPLY", 1)?;
    let status = reply.word()?;
    if status == 1 {
        reply.expect("AUTH_ERROR", 1)?;
        ensure(
            matches!(reply.word()?, 1 | 5),
            "unexpected authentication error",
        )?;
        reply.end()?;
        return Ok("RPC_AUTH_ERROR");
    }
    ensure(status == 0, "invalid RPC reply status")?;
    for field in [
        "AUTH_NONE",
        "empty verifier",
        "RPC success",
        "COMPOUND success",
        "empty tag",
        "no operations",
    ] {
        reply.expect(field, 0)?;
    }
    reply.end()?;
    let mut sink = std::io::sink();
    let mut trace = Trace::new(
        Channel::Live {
            stream,
            capture: &mut sink,
        },
        nonce,
        "unsigned".into(),
    );
    let (client, first, _) = trace.identify()?;
    let response = trace.rpc(Trace::session_request(client, first, 4096, 1)?)?;
    (trace.session, trace.limits) = trace.session_grant(&response, first, 4096)?;
    let mut req = trace.sequence("unsigned export", 4, true)?;
    req.args.words(&[24, 15]);
    req.args.opaque(b"v000")?;
    req.args.words(&[10]);
    let raw = trace.exchange(&mut req, false)?;
    let mut fields = Xdr(&raw);
    fields.take(28)?;
    let count = fields.word()?;
    ensure((2..=4).contains(&count), "invalid denial operation count")?;
    let mut response = Xdr(trace.response(&raw, &req, 10016, count)?);
    for (index, opcode) in (2..=count).zip([24, 15, 10]) {
        response.expect("operation", opcode)?;
        response.expect("WRONGSEC", if index == count { 10016 } else { 0 })?;
    }
    response.end()?;
    trace.destroy(client)?;
    Ok("NFS4ERR_WRONGSEC")
}

#[cfg(test)]
mod tests {
    use super::*;
    use libgssapi::context::ServerCtx;
    use std::{
        net::{Ipv4Addr, TcpListener},
        time::Duration,
    };

    // Exercise the load client's actual decode path with a local test peer
    // and real MIT MICs. A transport error must not count as a rejection.
    #[test]
    #[ignore = "requires the disposable realm from verify/kerberos.sh"]
    fn signed_load_replies() -> std::result::Result<(), Box<dyn std::error::Error>> {
        check_realm()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mut sock = TcpStream::connect(listener.local_addr()?)?;
        let (mut peer, _) = listener.accept()?;
        sock.set_read_timeout(Some(Duration::from_secs(3)))?;
        peer.set_read_timeout(Some(Duration::from_secs(3)))?;
        let target = Name::new(SERVICE.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL))?;
        let mut ctx = ClientCtx::new(
            None,
            target,
            CtxFlags::GSS_C_MUTUAL_FLAG | CtxFlags::GSS_C_INTEG_FLAG,
            Some(GSS_MECH_KRB5),
        );
        let mut service = ServerCtx::new(None);
        let token = ctx.step(None, None)?.ok_or("missing client token")?;
        let response = service
            .step(&token, None)?
            .ok_or("missing acceptor token")?;
        assert!(ctx.step(Some(&response), None)?.is_none());
        assert!(ctx.is_complete() && service.is_complete());
        let mut client = Client {
            stream: &mut sock,
            session: Session {
                ctx,
                handle: vec![1; 16],
                sequence: 0,
            },
        };
        for (case, expected) in [
            ("control", None),
            ("xid", Some("XID:")),
            ("flavor", Some("RPCSEC_GSS:")),
            ("verifier", Some("load client GSS:")),
            ("body", Some("load client GSS:")),
            ("sequence", Some("protected sequence:")),
            ("trailing", Some("trailing XDR")),
            ("repeat control", None),
        ] {
            let seq = client.session.sequence + 1;
            let mut reply = Call::default();
            reply.words(&[
                seq + u32::from(case == "xid"),
                1,
                0,
                if case == "flavor" { 0 } else { 6 },
            ]);
            let signed = seq + u32::from(case == "verifier");
            reply.opaque(&service.get_mic(&signed.to_be_bytes())?)?;
            reply.words(&[0]);
            let mut data = Call::default();
            data.words(&[seq + u32::from(case == "sequence"), 0, 0, 0]);
            let mic = service.get_mic(&data.0)?;
            if case == "body" {
                data.words(&[1]);
            }
            reply.opaque(&data.0)?;
            reply.opaque(&mic)?;
            if case == "trailing" {
                reply.words(&[1]);
            }
            transport::send_call(&mut peer, &reply.0)?;
            let result = client.compound(&super::super::compound(0)?);
            let sent = transport::record(&mut peer)?;
            if let Some(prefix) = expected {
                let problem = result
                    .err()
                    .ok_or_else(|| format!("accepted invalid {case}"))?;
                assert!(problem.starts_with(prefix), "{case}: {problem}");
            } else {
                let valid = result?;
                assert_eq!(valid.body, [0; 12]);
                assert_eq!(valid.wire_lengths, (sent.len(), reply.0.len()));
            }
        }
        Ok(())
    }
}
