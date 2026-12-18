//! Real CREATE_SESSION pressure, callback replay and forechannel retirement.
use super::*;

fn create(t: &mut Trace<'_>) -> Result<()> {
    let (client, serial, _) = t.identify()?;
    let mut req = Request::new("CREATE_SESSION", 1)?;
    req.args.words(&[43]);
    req.args.quad(client);
    req.args.words(&[serial, 2]);
    let fore = [0, 69632, 69632, 2128, 16, 16, 0];
    // Exercise a zero-length callback reply cache as offered by Linux.
    let back = [0, 4096, 4096, 0, 2, 1, 0];
    req.args.words(&fore);
    req.args.words(&back);
    req.args.words(&[INITIAL, 1, 0]);
    let raw = t.rpc(req)?;
    let mut res = Xdr(&raw);
    res.op(43)?;
    t.session = res.fixed()?;
    res.expect("sequence", serial)?;
    res.expect("backchannel", 2)?;
    for value in fore.into_iter().chain(back) {
        res.expect("grant", value)?;
    }
    res.end()?;
    let probe = callback(t, INITIAL, 0, &[])?;
    reply_to_probe(t, probe, SUCCESS)
}

fn recall(t: &mut Trace<'_>, id: Id, serial: u32, target: u32) -> Result<u32> {
    let Channel::Live { stream, capture } = &mut t.channel else {
        return Err("live callback required".into());
    };
    let bytes = transport::record(*stream)?;
    save(*capture, &bytes)?;
    let mut x = Xdr(&bytes);
    let xid = x.word()?;
    for word in [0, 2, INITIAL, 1, 1, 0, 0, 0, 0, 0, 1, 0, 2, 11] {
        x.expect("CB_COMPOUND", word)?;
    }
    ensure(x.fixed::<16>()? == id, "wrong callback session")?;
    for word in [serial, 0, 0, 0, 0, 10, target] {
        x.expect("slot recall", word)?;
    }
    x.end()?;
    Ok(xid)
}

fn answer(t: &mut Trace<'_>, xid: u32, seq: u32, status: u32) -> Result<()> {
    let mut reply = Call::default();
    reply.words(&[xid, 1, 0, 0, 0, 0, status, 0]);
    if status == 10008 {
        reply.words(&[1, 11, status]);
    } else {
        reply.words(&[2, 11, 0]);
        reply.0.extend_from_slice(&t.session);
        reply.words(&[seq, 0, 0, 0, 10, status]);
    }
    let Channel::Live { stream, capture } = &mut t.channel else {
        return Err("live callback required".into());
    };
    save(*capture, &reply.0)?;
    transport::send_call(stream, &reply.0)
}

fn request(id: Id, slot: u32, seq: u32) -> Result<Request> {
    let count = if matches!(slot, 7 | 15) { 2 } else { 1 };
    let mut req = Request::new("SEQUENCE", count)?;
    req.args.words(&[53]);
    req.args.0.extend_from_slice(&id);
    req.args.words(&[seq, slot, slot, 1]);
    if slot == 15 {
        req.args.words(&[58, 0]);
    } else if slot == 7 {
        req.args.words(&[24]); // PUTROOTFH, not a solo slot report
    }
    Ok(req)
}

fn limits(t: &mut Trace<'_>, slot: u32, seq: u32, highest: u32, target: u32) -> Result<u32> {
    // A second execution of the high-slot request would fail COMPLETE_ALREADY.
    let mut req = request(t.session, slot, seq)?;
    let raw = t.exchange(&mut req, slot == 15 && target != 15)?;
    let mut res = Xdr(t.envelope(&raw, &req)?);
    res.op(53)?;
    ensure(res.fixed::<16>()? == t.session, "session changed")?;
    for word in [seq, slot, highest, target] {
        res.expect("forechannel limit", word)?;
    }
    let flags = res.word()?;
    if slot == 15 {
        res.op(58)?;
    } else if slot == 7 {
        res.op(24)?;
    }
    res.end()?;
    Ok(flags)
}

fn retired(t: &mut Trace<'_>, slot: u32, seq: u32) -> Result<()> {
    let mut req = request(t.session, slot, seq)?;
    let raw = t.exchange(&mut req, true)?;
    let mut res = Xdr(t.response(&raw, &req, 10053, 1)?);
    res.expect("SEQUENCE", 53)?;
    res.expect("BADSLOT", 10053)?;
    res.end()
}

fn attach(next: &mut Trace<'_>, id: Id) -> Result<()> {
    // BACK_OR_BOTH on a fresh connection. Use the same stream for the
    // subsequent foreground barrier so the callback reply precedes it.
    let mut bind = Request::new("BIND_CONN_TO_SESSION", 1)?;
    bind.args.words(&[41]);
    bind.args.0.extend_from_slice(&id);
    bind.args.words(&[7, 0]);
    let raw = next.rpc(bind)?;
    let mut bound = Xdr(&raw);
    bound.op(41)?;
    ensure(bound.fixed::<16>()? == id, "wrong session")?;
    bound.expect("BOTH", 3)?;
    bound.expect("RDMA", 0)?;
    bound.end()?;
    next.session = id;
    let probe = callback(next, INITIAL, 0, &[])?;
    reply_to_probe(next, probe, SUCCESS)?;
    Ok(())
}

pub(crate) fn check(mut links: [(TcpStream, impl Write); 6], nonce: u64) -> Result<()> {
    let [mut a, mut fore, mut demand, mut next, mut backup, mut last] =
        links.each_mut().map(|(stream, capture)| {
            Trace::new(Channel::Live { stream, capture }, nonce, String::new())
        });
    create(&mut a)?;
    let id = a.session;
    ensure(limits(&mut a, 15, 1, 15, 15)? == 0, "initial callback down")?;
    bind(&mut fore, id, FORE)?;
    fore.session = id;
    demand.report.nonce ^= 1;
    let (client, mut serial, _) = demand.identify()?;
    for _ in 0..64 {
        let (_, grant) = demand.grant(client, serial)?;
        serial = serial.wrapping_add(1);
        if grant.slots < 16 {
            break;
        }
    }
    let mut denied = Trace::session_request(client, serial, 2128, 16)?;
    demand.no_space(&mut denied, false)?;
    recall(&mut a, id, 1, 7)?;
    limits(&mut fore, 15, 1, 15, 7)?;
    disconnect(&mut a)?;
    let start = Instant::now();
    while limits(&mut fore, 15, 1, 15, 7)? & SESSION_DOWN == 0 {
        ensure(
            start.elapsed() < Duration::from_secs(2),
            "disconnect missed",
        )?;
        std::thread::sleep(Duration::from_millis(5));
    }
    // The only solo report arrives after the connection failed, before
    // the retry. Subsequent low-slot requests carry another operation.
    limits(&mut fore, 0, 1, 15, 7)?;
    attach(&mut next, id)?;
    let xid = recall(&mut next, id, 1, 7)?;
    answer(&mut next, xid, 1, 0)?;
    limits(&mut next, 7, 1, 7, 7)?;
    limits(&mut fore, 15, 1, 7, 7)?;
    // A fresh serial must still fail. A cached denial alone cannot
    // distinguish an early refund from correct accounting.
    serial = serial.wrapping_add(1);
    let mut denied = Trace::session_request(client, serial, 2128, 16)?;
    let failure = demand.no_space(&mut denied, false)?;
    limits(&mut next, 7, 2, 7, 7)?;
    retired(&mut fore, 15, 1)?;
    ensure(
        demand.no_space(&mut denied, true)? == failure,
        "changed NOSPC replay",
    )?;
    serial = serial.wrapping_add(1);
    ensure(
        demand.grant(client, serial)?.1.slots == 8,
        "wrong first refund",
    )?;
    for attempt in 0..2 {
        serial = serial.wrapping_add(1);
        let mut denied = Trace::session_request(client, serial, 2128, 16)?;
        demand.no_space(&mut denied, false)?;
        let xid = recall(&mut next, id, 2, 3)?;
        if attempt == 0 {
            answer(&mut next, xid, 2, 10008)?;
            limits(&mut next, 3, 1, 7, 3)?;
        } else {
            answer(&mut next, xid, 2, 0)?;
        }
    }
    limits(&mut next, 3, 2, 3, 3)?;
    limits(&mut next, 3, 3, 3, 3)?;
    retired(&mut fore, 7, 2)?;
    ensure(
        demand.grant(client, serial.wrapping_add(1))?.1.slots == 4,
        "wrong second refund",
    )?;

    // A definite RPC rejection invalidates this callback path, but it
    // must leave the forechannel usable and the callback serial unchanged.
    serial = serial.wrapping_add(2);
    let mut denied = Trace::session_request(client, serial, 2128, 16)?;
    demand.no_space(&mut denied, false)?;
    let xid = recall(&mut next, id, 3, 1)?;
    reply_to_probe(&mut next, xid, PROG_UNAVAIL)?;
    ensure(
        limits(&mut next, 1, 1, 3, 1)? == CLIENT_DOWN | SESSION_DOWN,
        "rejected callback stayed healthy",
    )?;
    attach(&mut backup, id)?;
    ensure(
        limits(&mut backup, 1, 2, 3, 1)? == 0,
        "new callback path unavailable",
    )?;
    serial = serial.wrapping_add(1);
    let mut denied = Trace::session_request(client, serial, 2128, 16)?;
    demand.no_space(&mut denied, false)?;
    recall(&mut backup, id, 3, 1)?;
    disconnect(&mut backup)?;
    attach(&mut last, id)?;
    let xid = recall(&mut last, id, 3, 1)?;
    // The client may have processed the callback before the lost reply.
    // CB_SEQUENCE succeeds, but the idempotent operation was not cached.
    answer(&mut last, xid, 3, 10068)?;
    let xid = recall(&mut last, id, 4, 1)?;
    answer(&mut last, xid, 4, 0)?;
    limits(&mut last, 1, 3, 1, 1)?;
    limits(&mut last, 1, 4, 1, 1)?;
    retired(&mut fore, 3, 3)?;
    ensure(
        demand.grant(client, serial.wrapping_add(1))?.1.slots == 2,
        "wrong third refund",
    )
}
