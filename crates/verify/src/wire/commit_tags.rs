//! RFC 8881 §2.10.6.4 permits REP_TOO_BIG at SEQUENCE even when
//! the echoed COMPOUND tag makes that error larger than the grant.
use super::*;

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
        "tags".into(),
    );
    let (client, first, owner, flags) = t.identify_with_flags()?;
    let role = if peer == Peer::Linux {
        0x20000
    } else {
        0x10000
    };
    ensure(flags & 0x70000 == role, "wrong COMMIT tag peer")?;
    let reply = t.rpc(Trace::session_request_with_response(
        client, first, 512, 1, 512,
    )?)?;
    (t.session, t.limits) = t.decode_session_grant(&reply, first)?;
    let g = t.limits;
    ensure(
        (8192..=1048576).contains(&g.request)
            && (256..=512).contains(&g.response)
            && (256..=g.response).contains(&g.cached)
            && (4..=16).contains(&g.ops)
            && g.slots == 1,
        "COMMIT tag grant",
    )?;
    let dir = t.reclaim_dir()?;
    let file = t.open(&dir, client, &owner, "data", false, None)?;
    // The same compound reads zeros then changes them. Re-execution
    // would return the new bytes even though the WRITE is idempotent.
    let mut prior = t.sequence("prime tagged COMMIT slot", 4, true)?;
    prior.args.putfh(&file.handle)?;
    for op in [25, 38] {
        prior.args.words(&[op]);
        prior.args.0.extend_from_slice(&file.state);
        prior.args.quad(0);
        if op == 25 {
            prior.args.words(&[32]);
        } else {
            prior.args.words(&[0]);
            prior.args.opaque(&[b'P'; 32])?;
        }
    }
    let original = t.exchange(&mut prior, false)?;
    let suffix = t.envelope(&original, &prior)?;
    let mut res = Xdr(suffix);
    res.op(22)?;
    res.op(25)?;
    ensure(!res.boolean()? && res.opaque(32)? == [0; 32], "prime READ")?;
    res.op(38)?;
    res.expect("prime length", 32)?;
    res.expect("UNSTABLE4", 0)?;
    t.verifier = Some(res.quad()?);
    res.end()?;
    t.update(0, &[b'P'; 32])?;

    for extra in [false, true] {
        boundary(&mut t, &file, Some((&mut prior, suffix)), peer, log, extra)?;
    }
    t.commit(&file)?;
    // Linux can reject a long tag in the RPC layer, before SEQUENCE.
    // A smaller grant puts the same boundary inside a short tag.
    let limit = if peer == Peer::Linux { 128 } else { 256 };
    let trials = [
        Trial::Control,
        Trial::Direct,
        Trial::Replay,
        Trial::Overflow,
    ];
    for (offset, trial) in (1_u32..).zip(trials) {
        let original = (t.session, t.limits, t.sequence);
        let next = first.wrapping_add(offset);
        let reply = t.rpc(Trace::session_request_with_response(
            client, next, limit, 1, limit,
        )?)?;
        (t.session, t.limits) = t.decode_session_grant(&reply, next)?;
        ensure(
            t.session != original.0
                && t.limits.response == limit
                && t.limits.cached == limit
                && t.limits.slots == 1,
            "short tag grant",
        )?;
        t.sequence = 0;
        short_session(&mut t, &file, peer, log, trial)?;
        t.destroy_session(t.session)?;
        (t.session, t.limits, t.sequence) = original;
    }
    t.read(&file, 0, 64, None)?;
    t.close(&file, false)?;
    t.destroy(client)?;
    Ok(t.report.data)
}

// Each trial begins on a new slot with the same cached reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trial {
    Control,
    Direct,
    Replay,
    Overflow,
}

fn short_session(
    t: &mut Trace<'_>,
    file: &Open,
    peer: Peer,
    log: &mut impl Write,
    trial: Trial,
) -> Result<()> {
    let mut root = t.sequence("prime short tag slot", 2, true)?;
    root.args.words(&[24]);
    let initial = t.exchange(&mut root, false)?;
    let root_result = t.envelope(&initial, &root)?;
    let mut res = Xdr(root_result);
    res.op(24)?;
    res.end()?;
    let root_retry = t.exchange(&mut root, true)?;
    ensure(
        t.envelope(&root_retry, &root)? == root_result,
        "prior replay before tag",
    )?;
    if trial == Trial::Control {
        return t.commit(file);
    }
    let prior = (trial != Trial::Direct).then_some((&mut root, root_result));
    if !boundary(t, file, prior, peer, log, trial == Trial::Overflow)? {
        // Incomplete reference result. Do not use that slot again.
        return Ok(());
    }
    let mut corrected = t.sequence("corrected tag", 3, true)?;
    corrected.args.putfh(&file.handle)?;
    corrected.args.words(&[5, 0, 0, 0]);
    let reply = t.exchange(&mut corrected, false)?;
    let mut false_retry = Call::default();
    false_retry.words(&[1, 0, 0, 0, 0, 10076, 0, 1, 53, 10076]);
    if peer == Peer::Linux && reply == false_retry.0 {
        eprintln!("REFERENCE FAILURE: Linux SEQ_FALSE_RETRY on corrected serial 2 ({trial:?})");
        t.commit(file)?;
    } else {
        let mut res = Xdr(t.envelope(&reply, &corrected)?);
        res.op(22)?;
        res.op(5)?;
        ensure(Some(res.quad()?) == t.verifier, "corrected COMMIT verifier")?;
        res.end()?;
    }
    Ok(())
}

fn boundary(
    t: &mut Trace<'_>,
    file: &Open,
    prior: Option<(&mut Request, &[u8])>,
    peer: Peer,
    log: &mut impl Write,
    extra: bool,
) -> Result<bool> {
    // 24 RPC bytes, 12 COMPOUND bytes and an 8-byte SEQUENCE error.
    let fit = (t.limits.response as usize - 44) & !3;
    let len = fit + usize::from(extra);
    let tag = vec![b't'; len];
    let mut req = Request::with_tag("COMMIT tag", 4, &tag)?;
    req.args.words(&[53]);
    req.args.0.extend_from_slice(&t.session);
    req.args.words(&[t.sequence + 1, 0, 0, 0]);
    req.args.putfh(&file.handle)?;
    req.args.words(&[38]);
    req.args.0.extend_from_slice(&file.state);
    req.args.words(&[0, 32, 0]);
    req.args.opaque(&[b'X'; 32])?;
    req.args.words(&[5, 0, 0, 0]);
    let reply = t.exchange(&mut req, false)?;
    let mut expected = Call::default();
    expected.words(&[1, 0, 0, 0, 0, 10066]);
    expected.opaque(&tag)?;
    expected.words(&[1, 53, 10066]);
    let mut garbage = Call::default();
    garbage.words(&[1, 0, 0, 0, 4]);
    if peer == Peer::Linux && t.limits.response == 128 && extra {
        let mut incomplete = Call::default();
        incomplete.words(&[1, 0, 0, 0, 0, 10066]);
        incomplete.opaque(&tag)?;
        incomplete.words(&[3, 53]);
        if reply == incomplete.0 {
            eprintln!("REFERENCE FAILURE: Linux incomplete SEQUENCE result");
            writeln!(
                log,
                "TAG result=INCOMPLETE grant=128 len=85 bytes=128 seq=1 replay=NONE"
            )
            .map_err(|e| e.to_string())?;
            return Ok(false);
        }
    }
    let result = if reply == expected.0 {
        "REP_TOO_BIG"
    } else {
        ensure(
            peer == Peer::Linux && t.limits.response == 512 && reply == garbage.0,
            "expected tagged REP_TOO_BIG at SEQUENCE",
        )?;
        "GARBAGE_ARGS"
    };
    let replay = if let Some((prior, suffix)) = prior {
        let retry = t.exchange(prior, true)?;
        let mut misordered = Call::default();
        misordered.words(&[1, 0, 0, 0, 0, 10063, 0, 1, 53, 10063]);
        if peer == Peer::Linux && t.limits.response == 128 && retry == misordered.0 {
            eprintln!("REFERENCE FAILURE: Linux SEQ_MISORDERED on prior replay after tag {len}");
            "SEQ_MISORDERED"
        } else {
            ensure(t.envelope(&retry, prior)? == suffix, "changed cached reply")?;
            "OK"
        }
    } else {
        "DIRECT"
    };
    writeln!(
        log,
        "TAG result={result} grant={} len={len} bytes={} seq={} replay={replay}",
        t.limits.response,
        reply.len() + 4,
        t.sequence
    )
    .map_err(|e| e.to_string())?;
    Ok(true)
}
