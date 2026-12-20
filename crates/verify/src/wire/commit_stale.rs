//! RFC 8881 §§4.2.2–3 and 18.3. Compare a saved filehandle across
//! removal of the last link with a fresh PUTFH in the next compound.
use super::*;

const NAME: &str = "commit-stale";
const STALE: u32 = 70;

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    log: &mut impl Write,
) -> Result<()> {
    let mut t = Trace::new(
        Channel::Live {
            stream: &mut stream,
            capture: &mut capture,
        },
        nonce,
        "stale".into(),
    );
    t.check_replays = false;
    let (client, owner, dir) = t.setup()?;
    ensure(
        t.limits.ops >= 8,
        "insufficient operations for saved COMMIT",
    )?;

    // GUARDED4 ensures REMOVE only targets a file created by this probe.
    let mut create = t.sequence("OPEN guarded temporary file", 4, true)?;
    create.args.putfh(&dir)?;
    create.args.words(&[18, 0, 3, 0]);
    create.args.quad(client);
    create.args.opaque(owner.as_bytes())?;
    create.args.words(&[1, 1, 2, 0, 2, 4, 0o600, 0]); // mode, CLAIM_NULL
    create.args.opaque(NAME.as_bytes())?;
    create.args.words(&[10]);
    let reply = t.rpc(create)?;
    let file = t.open_result(&reply, true, None)?;
    t.close(&file, true)?;

    let (expire, verifier) = baseline(&mut t, peer, &file.handle)?;
    let (terminal, status) = remove_and_commit(&mut t, &dir, &file.handle, verifier)?;

    // A fresh presentation must resolve the opaque handle independently.
    let mut fresh = t.sequence("PUTFH after final REMOVE", 3, true)?;
    fresh.args.putfh(&file.handle)?;
    fresh.args.words(&[10]);
    let reply = t.exchange(&mut fresh, false)?;
    let mut result = Xdr(t.response(&reply, &fresh, STALE, 2)?);
    result.expect("retired PUTFH", 22)?;
    result.expect("PUTFH status", STALE)?;
    result.end()?;
    t.entry(&dir, NAME, None)?;
    writeln!(
        log,
        "STALE expire={expire} terminal={terminal} status={status} putfh={STALE} lookup={NOENT}"
    )
    .map_err(|e| e.to_string())?;
    t.destroy(client)
}

fn baseline(t: &mut Trace<'_>, peer: Peer, fh: &[u8]) -> Result<(u32, u64)> {
    let mut req = t.sequence("GETATTR COMMIT GETFH before REMOVE", 5, true)?;
    req.args.putfh(fh)?;
    req.args.words(&[9, 2, 6, 8, 5, 0, 0, 0, 10]);
    let reply = t.rpc(req)?;
    let mut res = Xdr(&reply);
    res.op(22)?;
    res.op(9)?;
    res.expect("bitmap length", 2)?;
    res.expect("type and fh_expire_type", 6)?;
    res.expect("numlinks", 8)?;
    res.expect("attribute length", 12)?;
    res.expect("NF4REG", 1)?;
    let expire = res.word()?;
    ensure(
        expire == if peer == Peer::Linux { 0 } else { 2 },
        "unexpected fh_expire_type",
    )?;
    res.expect("one link before REMOVE", 1)?;
    res.op(5)?;
    let verifier = res.quad()?;
    t.handle(res, Some(fh))?;
    Ok((expire, verifier))
}

fn remove_and_commit(
    t: &mut Trace<'_>,
    dir: &[u8],
    fh: &[u8],
    verifier: u64,
) -> Result<(u32, u32)> {
    let mut req = t.sequence("REMOVE RESTOREFH COMMIT GETFH", 8, true)?;
    req.args.putfh(fh)?;
    req.args.words(&[32]);
    req.args.putfh(dir)?;
    req.args.words(&[28]);
    req.args.opaque(NAME.as_bytes())?;
    req.args.words(&[31, 5, 0, 0, 0, 10]);
    let reply = t.exchange(&mut req, false)?;
    let mut header = Xdr(&reply);
    header.take(20)?; // response validates the RPC envelope below.
    let status = header.word()?;
    header.expect("empty tag", 0)?;
    let count = header.word()?;
    let terminal = match (status, count) {
        (STALE, 6) => 31,
        (STALE, 7) => 5,
        (STALE | 0, 8) => 10,
        _ => {
            return Err(format!(
                "unexpected REMOVE compound status={status} count={count}"
            ));
        }
    };
    let mut res = Xdr(t.response(&reply, &req, status, count)?);
    for op in [22, 32, 22, 28] {
        res.op(op)?;
    }
    t.change(&mut res, true)?;
    if count >= 7 {
        res.op(31)?;
    }
    if count == 8 {
        res.op(5)?;
        ensure(
            res.quad()? == verifier,
            "COMMIT verifier changed after REMOVE",
        )?;
    }
    if status == STALE {
        res.expect("stale operation", terminal)?;
        res.expect("stale status", STALE)?;
        res.end()?;
    } else {
        t.handle(res, Some(fh))?;
    }
    Ok((terminal, status))
}
