//! OPEN delegation decisions with a callback path and another client on the same file.
use super::*;
use std::fs::File;

const PROGRAM: u32 = 0x4000_0110;
const FORE: [u32; 7] = [0, 8192, 8192, 1024, 8, 1, 0];
const BACK: [u32; 7] = [0, 4096, 4096, 0, 4, 1, 0];
const WANT_NONE: u32 = 0x400;
const SHARE_DENIED: u32 = 10015;

fn record(capture: &mut dyn Write, data: &[u8]) -> Result<()> {
    capture
        .write_all(&size(data.len())?.to_be_bytes())
        .and_then(|()| capture.write_all(data))
        .map_err(|e| e.to_string())
}

fn null_reply(call: &[u8]) -> Result<Call> {
    let mut x = Xdr(call);
    let xid = x.word()?;
    for word in [0, 2, PROGRAM, 1, 0, 0, 0, 0, 0] {
        x.expect("AUTH_NONE CB_NULL", word)?;
    }
    x.end()?;
    let mut answer = Call::default();
    answer.words(&[xid, 1, 0, 0, 0, 0]);
    Ok(answer)
}

// CB_NULL can arrive either side of the CREATE_SESSION reply. Keep the
// candidate's four records in order. Linux 6.12 skips CB_NULL on the
// NFSv4.1 backchannel, so expect just the two forechannel records there.
fn establish(t: &mut Trace<'_>, client: u64, serial: u32, peer: Peer) -> Result<()> {
    let mut req = Request::new("CREATE_SESSION with callback", 1)?;
    req.args.words(&[43]);
    req.args.quad(client);
    req.args.words(&[serial, 2]);
    req.args.words(&FORE);
    req.args.words(&BACK);
    req.args.words(&[PROGRAM, 1, 0]);
    let Channel::Live { stream, capture } = &mut t.channel else {
        return Err("live delegation transport required".into());
    };
    record(*capture, &req.args.0)?;
    transport::send_call(stream, &req.args.0)?;
    let mut reply = None;
    let mut probed = false;
    let expect_probe = peer == Peer::GlideNfs;
    for _ in 0..=usize::from(expect_probe) {
        let raw = transport::record(*stream).map_err(|e| format!("CREATE_SESSION/CB_NULL: {e}"))?;
        record(*capture, &raw)?;
        let mut x = Xdr(&raw);
        let xid = x.word()?;
        match x.word()? {
            0 if !probed => {
                let answer = null_reply(&raw)?;
                record(*capture, &answer.0)?;
                transport::send_call(stream, &answer.0)?;
                probed = true;
            }
            1 if xid == 0 && reply.is_none() => reply = Some(raw),
            _ => return Err("unexpected or duplicate RPC during backchannel setup".into()),
        }
    }
    ensure(probed == expect_probe, "unexpected CB_NULL observation")?;
    let raw = reply.ok_or("missing CREATE_SESSION reply")?;
    let mut x = Xdr(&raw);
    x.expect("CREATE_SESSION XID", 0)?;
    let mut res = Xdr(t.response(x.0, &req, 0, 1)?);
    res.op(43)?;
    t.session = res.fixed()?;
    res.expect("session sequence", serial)?;
    res.expect("backchannel flag", 2)?;
    for value in FORE.into_iter().chain(BACK) {
        res.expect("delegation channel grant", value)?;
    }
    res.end()?;
    t.limits = Limits {
        request: 8192,
        response: 8192,
        cached: 1024,
        ops: 8,
        slots: 1,
    };
    let mut req = t.sequence("RECLAIM_COMPLETE", 2, true)?;
    req.args.words(&[58, 0]);
    let raw = t.rpc(req)?;
    let mut res = Xdr(&raw);
    res.op(58)?;
    res.end()
}

fn path_up(t: &mut Trace<'_>) -> Result<()> {
    let mut req = t.sequence("PUTROOTFH after CB_NULL", 2, false)?;
    req.args.words(&[24]);
    let raw = t.exchange(&mut req, false)?;
    let mut res = Xdr(t.envelope(&raw, &req)?);
    res.op(24)?;
    res.end()?;
    let mut tail = Xdr(raw.last_chunk::<12>().ok_or("short SEQUENCE")?);
    tail.expect("callback path flags", 0)
}

fn open_request(
    t: &mut Trace<'_>,
    dir: &[u8],
    client: u64,
    access: u32,
    deny: u32,
) -> Result<Request> {
    let mut req = t.sequence("OPEN delegation", 4, true)?;
    req.args.putfh(dir)?;
    req.args.words(&[18, 0, access, deny]);
    req.args.quad(client);
    req.args.opaque(b"delegation-test")?;
    req.args.words(&[0, 0]);
    req.args.opaque(b"item")?;
    req.args.words(&[10]);
    Ok(req)
}

fn refusal(x: &mut Xdr<'_>, peer: Peer, want: u32) -> Result<u32> {
    x.expect("OPEN_DELEGATE_NONE_EXT", 3)?;
    let expected = match (peer, want) {
        (_, WANT_NONE) => 0,
        (Peer::GlideNfs, _) => 3,
        (Peer::Linux, _) => 2,
    };
    x.expect("delegation refusal", expected)?;
    if expected == 2 {
        ensure(!x.boolean()?, "unexpected callback promise")?;
    }
    Ok(expected)
}

fn open(
    t: &mut Trace<'_>,
    req: Request,
    item: &[u8],
    peer: Peer,
    want: u32,
) -> Result<(Open, u32)> {
    let reply = t.rpc(req)?;
    let mut x = Xdr(&reply);
    x.op(22)?;
    x.op(18)?;
    let state: Id = x.fixed()?;
    let mut id = Xdr(&state);
    id.expect("fresh OPEN sequence", 1)?;
    ensure(
        id.0 != [0; 12] && id.0 != [0xff; 12],
        "reserved OPEN stateid",
    )?;
    x.boolean()?;
    ensure(x.quad()? == x.quad()?, "OPEN changed directory")?;
    ensure(x.word()? & 2 == 0, "unexpected OPEN_CONFIRM")?;
    let words = x.word()?;
    ensure(words <= 4, "oversize OPEN attrset")?;
    for _ in 0..words {
        x.expect("empty attrset", 0)?;
    }
    let reason = refusal(&mut x, peer, want)?;
    let handle = t.handle(x, Some(item))?;
    Ok((Open { state, handle }, reason))
}

pub(crate) fn check(
    mut links: [(TcpStream, File); 2],
    nonce: u64,
    peer: Peer,
    log: &mut impl Write,
) -> Result<()> {
    let [mut holder, mut other] = links.each_mut().map(|(stream, capture)| {
        Trace::new(Channel::Live { stream, capture }, nonce, String::new())
    });
    let (client, serial, _) = holder.identify()?;
    establish(&mut holder, client, serial, peer)?;
    let volume = holder.resolve(None, "v000")?;
    let dir = holder.resolve(Some(&volume), "d000")?;
    let item = holder.resolve(Some(&dir), "item")?;
    path_up(&mut holder)?;
    writeln!(
        log,
        "delegation CB_NULL answered={}, SEQUENCE callback flags clear",
        peer == Peer::GlideNfs
    )
    .map_err(|e| e.to_string())?;

    other.report.nonce ^= 1;
    let (writer, _, writer_dir) = other.setup()?;
    ensure(
        writer != client && other.session != holder.session && dir == writer_dir,
        "delegation clients or directory",
    )?;
    let req = open_request(&mut holder, &dir, client, 1 | WANT_NONE, 2)?;
    let (reader, _) = open(&mut holder, req, &item, peer, WANT_NONE)?;
    let mut req = open_request(&mut other, &dir, writer, 3 | WANT_NONE, 0)?;
    let reply = other.exchange(&mut req, false)?;
    let mut x = Xdr(other.response(&reply, &req, SHARE_DENIED, 3)?);
    x.op(22)?;
    x.expect("OPEN", 18)?;
    x.expect("SHARE_DENIED", SHARE_DENIED)?;
    x.end()?;
    holder.read(&reader, 0, 31, Some(&[b'x'; 31]))?;
    holder.close(&reader, false)?;
    let req = open_request(&mut other, &dir, writer, 3 | WANT_NONE, 0)?;
    let (write, _) = open(&mut other, req, &item, peer, WANT_NONE)?;
    writeln!(
        log,
        "delegation NO_DELEG, DENY_WRITE blocked peer OPEN, CLOSE released peer OPEN"
    )
    .map_err(|e| e.to_string())?;

    for (access, want) in [
        (1, 0x100),
        (3, 0x200),
        (1, 0x300),
        (1, 0x10100),
        (3, 0x20200),
        (1, 0x30300),
    ] {
        let req = open_request(&mut holder, &dir, client, access | want, 0)?;
        let (file, reason) = open(&mut holder, req, &item, peer, want)
            .map_err(|e| format!("{peer:?} delegation want={want:#x}: {e}"))?;
        holder.read(&file, 0, 31, Some(&[b'x'; 31]))?;
        holder.close(&file, false)?;
        other.read(&write, 0, 31, Some(&[b'x'; 31]))?;
        writeln!(
            log,
            "delegation concurrent writer want={want:#x} ond_why={reason} READ and CLOSE"
        )
        .map_err(|e| e.to_string())?;
    }
    path_up(&mut holder)?;
    other.close(&write, false)?;
    other.destroy(writer)?;
    holder.destroy(client)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_round_trip_rejects_wrong_program_version_flavor_and_payload() -> Result<()> {
        let mut wire = Call::default();
        wire.words(&[123, 0, 2, PROGRAM, 1, 0, 0, 0, 0, 0]);
        let ack = null_reply(&wire.0)?;
        let mut expected = Call::default();
        expected.words(&[123, 1, 0, 0, 0, 0]);
        assert_eq!(ack.0, expected.0);
        for index in 4..wire.0.len() {
            let mut bad = wire.0.clone();
            *bad.get_mut(index).ok_or("byte")? ^= 1;
            assert!(null_reply(&bad).is_err());
        }
        wire.words(&[0]);
        assert!(null_reply(&wire.0).is_err());
        Ok(())
    }

    #[test]
    fn no_promise_or_downgrade_to_none() -> Result<()> {
        let decode = |peer, want, words: &[u32]| {
            let mut wire = Call::default();
            wire.words(words);
            let mut x = Xdr(&wire.0);
            refusal(&mut x, peer, want)?;
            x.end()
        };
        for peer in [Peer::Linux, Peer::GlideNfs] {
            decode(peer, WANT_NONE, &[3, 0])?;
            assert!(decode(peer, WANT_NONE, &[3, 3]).is_err());
            for bad in [
                &[0][..],
                &[1],
                &[2],
                &[3],
                &[3, 0],
                &[3, 1, 1],
                &[3, 2, 1],
                &[3, 3, 0],
            ] {
                assert!(decode(peer, 0x10100, bad).is_err());
            }
        }
        decode(Peer::Linux, 0x10100, &[3, 2, 0])?;
        decode(Peer::GlideNfs, 0x100, &[3, 3])?;
        assert!(decode(Peer::Linux, 0x100, &[3, 3]).is_err());
        Ok(())
    }
}
