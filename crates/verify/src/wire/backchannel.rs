//! Candidate-specific CB_NULL probes, independent of server code. The captures
//! preserve RPC record order, including nested CALLs while a reply is pending.
use super::*;
pub(crate) mod mounted;
pub(crate) mod recall;
use std::net::Shutdown;
use std::time::{Duration, Instant};

const INITIAL: u32 = 0x4000_0101;
const MISSING: u32 = 0x4000_0102;
const REPLACEMENT: u32 = 0x4000_0103;
const REMOTE: u32 = 0x4000_0104;
const FORE: u32 = 1;
const BACK: u32 = 2;
const SUCCESS: u32 = 0;
const PROG_UNAVAIL: u32 = 1;
const CLIENT_DOWN: u32 = 1;
const SESSION_DOWN: u32 = 0x200;

pub(crate) fn check(mut links: [(TcpStream, impl Write); 6], nonce: u64) -> Result<()> {
    let [
        mut primary,
        mut sibling,
        mut unrelated,
        mut back,
        mut peer,
        mut rebound,
    ] = links.each_mut().map(|(stream, capture)| {
        Trace::new(Channel::Live { stream, capture }, nonce, String::new())
    });
    let (client, first, _) = primary.identify()?;
    create_both(&mut primary, client, first)?;
    let probe = callback(&mut primary, INITIAL, 0, &[])?;

    // RPC XIDs are independent in the two directions. Require the server to
    // answer the forechannel even while awaiting this exact XID as a reply.
    let mut req = status_request(&mut primary)?;
    req.args
        .0
        .get_mut(..4)
        .ok_or("missing XID")?
        .copy_from_slice(&probe.to_be_bytes());
    let raw = primary.channel.send(&req.args.0)?;
    let mut res = Xdr(&raw);
    res.expect("forechannel XID", probe)?;
    ensure(
        sequence_flags(&mut primary, &req, res.0)? & CLIENT_DOWN != 0,
        "path up before CB_NULL reply",
    )?;
    reply_to_probe(&mut primary, probe, SUCCESS)?;
    let reply = primary.exchange(&mut req, true)?;
    ensure(
        sequence_flags(&mut primary, &req, &reply)? & CLIENT_DOWN == 0,
        "cached retry kept stale CB_PATH_DOWN",
    )?;

    let stale = probe;
    let auth = update_program(&mut primary, MISSING)?;
    let probe = callback(&mut primary, MISSING, 1, &auth.0)?;
    ensure(probe != stale, "reused the previous probe XID")?;
    reply_to_probe(&mut primary, stale, SUCCESS)?;
    ensure(
        client_down(&mut primary)?,
        "old callback reply granted a path",
    )?;
    reply_to_probe(&mut primary, probe, PROG_UNAVAIL)?;
    ensure(client_down(&mut primary)?, "PROG_UNAVAIL granted a path")?;

    let auth = update_program(&mut primary, REPLACEMENT)?;
    let probe = callback(&mut primary, REPLACEMENT, 1, &auth.0)?;
    reply_to_probe(&mut primary, probe, SUCCESS)?;
    ensure(
        !client_down(&mut primary)?,
        "AUTH_SYS callback did not establish a path",
    )?;

    create_fore(&mut sibling, client, first.wrapping_add(1))?;
    ensure(sibling.session != primary.session, "reused session ID")?;
    ensure(
        !client_down(&mut sibling)?,
        "sibling missed client's working path",
    )?;
    unrelated.report.nonce ^= 1;
    let (other, serial, _) = unrelated.identify()?;
    ensure(other != client, "reused client ID")?;
    create_fore(&mut unrelated, other, serial)?;
    ensure(
        client_down(&mut unrelated)?,
        "another client inherited a path",
    )?;
    unrelated.destroy(other)?;

    bind(&mut back, primary.session, BACK)?;
    let probe = callback(&mut back, REPLACEMENT, 1, &auth.0)?;
    disconnect(&mut primary)?;
    await_flags(&mut sibling, CLIENT_DOWN, CLIENT_DOWN)?;
    reply_to_probe(&mut back, probe, SUCCESS)?;
    await_flags(&mut sibling, CLIENT_DOWN, 0)?;
    sibling.destroy_session(sibling.session)?;

    // Resume the original slot on the remaining forechannel. An idle BACK
    // connection must receive the new probe without any traffic from us.
    bind(&mut sibling, primary.session, FORE)?;
    let mut fore = Trace {
        session: primary.session,
        limits: primary.limits,
        sequence: primary.sequence,
        ..sibling
    };
    let auth = update_program(&mut fore, REMOTE)?;
    let probe = callback(&mut back, REMOTE, 1, &auth.0)?;
    ensure(
        client_down(&mut fore)?,
        "idle path still up during renegotiation",
    )?;
    reply_to_probe(&mut back, probe, SUCCESS)?;
    await_flags(&mut fore, CLIENT_DOWN, 0)?;

    // Lose this session's last backchannel while a second session keeps
    // the client reachable. Only the first session should report the loss.
    create_both(&mut peer, client, first.wrapping_add(2))?;
    ensure(peer.session != fore.session, "reused active session ID")?;
    let probe = callback(&mut peer, INITIAL, 0, &[])?;
    reply_to_probe(&mut peer, probe, SUCCESS)?;
    ensure(flags(&mut peer)? == 0, "new session reported path loss")?;
    disconnect(&mut back)?;
    let both = CLIENT_DOWN | SESSION_DOWN;
    await_flags(&mut fore, both, SESSION_DOWN)?;
    ensure(flags(&mut peer)? == 0, "session loss leaked to sibling")?;
    bind(&mut rebound, fore.session, BACK)?;
    let probe = callback(&mut rebound, REMOTE, 1, &auth.0)?;
    reply_to_probe(&mut rebound, probe, SUCCESS)?;
    await_flags(&mut fore, both, 0)?;
    ensure(flags(&mut peer)? == 0, "rebind affected sibling")?;
    peer.destroy_session(peer.session)?;
    await_flags(&mut fore, both, 0)?;
    disconnect(&mut rebound)?;
    await_flags(&mut fore, both, both)?;
    fore.destroy(client)
}

fn create_both(t: &mut Trace<'_>, client: u64, serial: u32) -> Result<()> {
    let mut req = Request::new("CREATE_SESSION", 1)?;
    req.args.words(&[43]);
    req.args.quad(client);
    req.args.words(&[serial, 2]); // CREATE_SESSION4_FLAG_CONN_BACK_CHAN
    let limits = [0, 4096, 4096, 1024, 4, 1, 0];
    req.args.words(&limits);
    req.args.words(&limits);
    req.args.words(&[INITIAL, 1, 0]);
    let reply = t.rpc(req)?;
    let mut res = Xdr(&reply);
    res.op(43)?;
    t.session = res.fixed()?;
    res.expect("session sequence", serial)?;
    res.expect("CREATE_SESSION backchannel flag", 2)?;
    for channel in ["forechannel", "backchannel"] {
        for value in limits {
            res.expect(channel, value)?;
        }
    }
    res.end()?;
    t.limits = Limits {
        request: 4096,
        response: 4096,
        cached: 1024,
        ops: 4,
        slots: 1,
    };
    Ok(())
}

fn create_fore(t: &mut Trace<'_>, client: u64, serial: u32) -> Result<()> {
    let reply = t.rpc(Trace::session_request(client, serial, 1024, 1)?)?;
    (t.session, t.limits) = t.session_grant(&reply, serial, 1024)?;
    Ok(())
}

fn update_program(t: &mut Trace<'_>, program: u32) -> Result<Call> {
    let mut auth = Call::default();
    auth.words(&[0x1234]);
    auth.opaque(b"fixture")?;
    auth.words(&[1011, 1012, 2, 1013, 1014]);
    let mut req = t.sequence("BACKCHANNEL_CTL", 2, true)?;
    req.args.words(&[40, program, 1, 1]);
    req.args.0.extend_from_slice(&auth.0);
    let reply = t.rpc(req)?;
    let mut res = Xdr(&reply);
    res.op(40)?;
    res.end()?;
    Ok(auth)
}

fn bind(t: &mut Trace<'_>, session: Id, direction: u32) -> Result<()> {
    let mut req = Request::new("BIND_CONN_TO_SESSION", 1)?;
    req.args.words(&[41]);
    req.args.0.extend_from_slice(&session);
    req.args.words(&[direction, 0]);
    let reply = t.rpc(req)?;
    let mut res = Xdr(&reply);
    res.op(41)?;
    ensure(res.fixed::<16>()? == session, "bound wrong session")?;
    res.expect("bound direction", direction)?;
    res.expect("RDMA", 0)?;
    res.end()
}

fn status_request(t: &mut Trace<'_>) -> Result<Request> {
    let mut req = t.sequence("PUTROOTFH", 2, true)?;
    req.args.words(&[24]);
    Ok(req)
}

fn sequence_flags(t: &mut Trace<'_>, req: &Request, reply: &[u8]) -> Result<u32> {
    let mut res = Xdr(t.envelope(reply, req)?);
    res.op(24)?;
    res.end()?;
    // The fixed final three words are sr_status_flags and PUTROOTFH4res.
    Xdr(reply.last_chunk::<12>().ok_or("missing SEQUENCE flags")?).word()
}

fn client_down(t: &mut Trace<'_>) -> Result<bool> {
    Ok(flags(t)? & CLIENT_DOWN != 0)
}

fn flags(t: &mut Trace<'_>) -> Result<u32> {
    let mut req = status_request(t)?;
    let reply = t.exchange(&mut req, false)?;
    sequence_flags(t, &req, &reply)
}

// A different TCP connection observes the reply or disconnect asynchronously.
fn await_flags(t: &mut Trace<'_>, mask: u32, expected: u32) -> Result<()> {
    let start = Instant::now();
    loop {
        let observed = flags(t)?;
        if observed & mask == expected {
            return Ok(());
        }
        if start.elapsed() >= Duration::from_secs(2) {
            return Err(format!(
                "SEQUENCE flags {observed:#x} with mask {mask:#x}, expected {expected:#x}"
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn save(capture: &mut dyn Write, record: &[u8]) -> Result<()> {
    capture
        .write_all(&size(record.len())?.to_be_bytes())
        .and_then(|()| capture.write_all(record))
        .map_err(|e| e.to_string())
}

fn callback(t: &mut Trace<'_>, program: u32, flavor: u32, body: &[u8]) -> Result<u32> {
    let Channel::Live { stream, capture } = &mut t.channel else {
        return Err("live RPC required".into());
    };
    let bytes = transport::record(*stream)?;
    save(*capture, &bytes)?;
    let mut res = Xdr(&bytes);
    let xid = res.word()?;
    res.expect("RPC CALL", 0)?;
    res.expect("RPC version", 2)?;
    res.expect("callback program", program)?;
    res.expect("callback version", 1)?;
    res.expect("CB_NULL", 0)?;
    res.expect("credential flavor", flavor)?;
    ensure(res.opaque(400)? == body, "callback credential changed")?;
    res.expect("AUTH_NONE verifier", 0)?;
    res.expect("verifier length", 0)?;
    res.end()?;
    Ok(xid)
}

fn reply_to_probe(t: &mut Trace<'_>, xid: u32, accept_status: u32) -> Result<()> {
    let Channel::Live { stream, capture } = &mut t.channel else {
        return Err("live RPC required".into());
    };
    let mut reply = Call::default();
    reply.words(&[xid, 1, 0, 0, 0, accept_status]);
    save(*capture, &reply.0)?;
    transport::send_call(stream, &reply.0)
}

fn disconnect(t: &mut Trace<'_>) -> Result<()> {
    let Channel::Live { stream, .. } = &mut t.channel else {
        return Err("live RPC required".into());
    };
    stream.shutdown(Shutdown::Both).map_err(|e| e.to_string())
}
