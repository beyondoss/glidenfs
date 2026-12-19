//! A real lock conflict during client replacement. The pinned DSESS9006
//! body only creates a session. No callback or expiry helper is involved.
use super::*;
use std::{fs::File, sync::Barrier, time::Instant};

const DENIED: u32 = 10010;
const CLIENTID_BUSY: u32 = 10074;
const READ: u32 = 1;
const WRITE: u32 = 2;
const READ_WAIT: u32 = 3;
// A finite range gives both peers an identical upper bound in LOCK4denied.
const LENGTH: u64 = 4096;

#[derive(Clone, Copy)]
struct Owner {
    client: u64,
    name: &'static [u8],
    kind: u32,
}

fn conflict(mut res: Xdr<'_>, owner: Owner) -> Result<()> {
    ensure(
        res.quad()? == 0 && res.quad()? == LENGTH,
        "wrong conflicting range",
    )?;
    res.expect("conflicting lock type", owner.kind)?;
    ensure(res.quad()? == owner.client, "wrong conflicting client ID")?;
    ensure(
        res.opaque(1024)? == owner.name,
        "wrong conflicting lock-owner",
    )?;
    res.end()
}

fn acquire(t: &mut Trace<'_>, file: &Open, owner: Owner) -> Result<Request> {
    let mut req = t.sequence("LOCK", 3, true)?;
    req.args.putfh(&file.handle)?;
    let kind = if owner.kind == READ { READ_WAIT } else { WRITE };
    req.args.words(&[12, kind, 0]);
    req.args.quad(0);
    req.args.quad(LENGTH);
    req.args.words(&[1, 0]);
    req.args.0.extend_from_slice(&file.state);
    req.args.words(&[0]);
    req.args.quad(owner.client);
    req.args.opaque(owner.name)?;
    Ok(req)
}

// NFSv4.1 §18.10.3 requires the *actual* opposing lock owner in DENIED.
// Only the raced LOCK is allowed either outcome.
fn attempt(t: &mut Trace<'_>, mut req: Request, opponent: Owner) -> Result<Option<Id>> {
    let reply = t.exchange(&mut req, false)?;
    lock_result(t, &req, &reply, opponent)
}

fn lock_result(
    t: &mut Trace<'_>,
    req: &Request,
    reply: &[u8],
    opponent: Owner,
) -> Result<Option<Id>> {
    let mut header = Xdr(reply);
    header.take(20)?; // t.response validates all five RPC fields below.
    let status = header.word()?;
    let mut res = Xdr(t.response(reply, req, status, 3)?);
    res.op(22)?;
    res.expect("LOCK", 12)?;
    res.expect("LOCK status", status)?;
    match status {
        DENIED => {
            conflict(res, opponent)?;
            Ok(None)
        }
        0 => {
            let state: Id = res.fixed()?;
            let mut id = Xdr(&state);
            id.expect("new lock state sequence", 1)?;
            ensure(
                id.0 != [0; 12] && id.0 != [0xff; 12] && t.states.insert(state),
                "invalid lock stateid",
            )?;
            res.end()?;
            Ok(Some(state))
        }
        _ => Err(format!("unexpected LOCK status {status}")),
    }
}

fn inspect(t: &mut Trace<'_>, file: &Open, client: u64, holder: Option<Owner>) -> Result<()> {
    let mut req = t.sequence("LOCKT", 3, true)?;
    req.args.putfh(&file.handle)?;
    req.args.words(&[13, WRITE]);
    req.args.quad(0);
    req.args.quad(LENGTH);
    req.args.quad(client);
    req.args.opaque(b"observer")?;
    let reply = t.exchange(&mut req, false)?;
    let status = if holder.is_some() { DENIED } else { 0 };
    let mut res = Xdr(t.response(&reply, &req, status, 3)?);
    res.op(22)?;
    res.expect("LOCKT", 13)?;
    res.expect("LOCKT status", status)?;
    match holder {
        Some(owner) => conflict(res, owner),
        None => res.end(),
    }
}

fn release(t: &mut Trace<'_>, file: &Open, state: Id) -> Result<()> {
    let mut req = t.sequence("LOCKU", 3, true)?;
    req.args.putfh(&file.handle)?;
    req.args.words(&[14, READ, 0]);
    req.args.0.extend_from_slice(&state);
    req.args.quad(0);
    req.args.quad(LENGTH);
    let reply = t.rpc(req)?;
    let mut res = Xdr(&reply);
    res.op(22)?;
    res.op(14)?;
    res.expect("unlocked lock sequence", 2)?;
    ensure(Some(res.take(12)?) == state.get(4..), "wrong LOCKU stateid")?;
    res.end()
}

fn replacement(t: &mut Trace<'_>, owner: &str, verifier: u64, client: u64) -> Result<(u64, u32)> {
    // Destroying a client with a live session and locks cannot release them.
    let mut req = Request::new("DESTROY_CLIENTID while busy", 1)?;
    req.args.words(&[57]);
    req.args.quad(client);
    let reply = t.exchange(&mut req, false)?;
    let mut res = Xdr(t.response(&reply, &req, CLIENTID_BUSY, 1)?);
    res.expect("DESTROY_CLIENTID", 57)?;
    res.expect("CLIENTID_BUSY", CLIENTID_BUSY)?;
    res.end()?;

    let mut req = Request::new("new verifier for holder", 1)?;
    req.args.words(&[42]);
    req.args.quad(verifier);
    req.args.opaque(owner.as_bytes())?;
    req.args.words(&[0, 0, 0]);
    let reply = t.rpc(req)?;
    let (next, first, _) = t.identity_reply(&reply)?;
    ensure(next != client, "replacement reused live client ID")?;
    Ok((next, first))
}

fn link(socket: &mut (TcpStream, File), nonce: u64) -> Trace<'_> {
    Trace::new(
        Channel::Live {
            stream: &mut socket.0,
            capture: &mut socket.1,
        },
        nonce,
        String::new(),
    )
}

pub(crate) fn check(
    [mut first, mut second, mut third]: [(TcpStream, File); 3],
    nonce: u64,
    log: &mut impl Write,
) -> Result<()> {
    let mut holder = link(&mut first, nonce);
    let mut waiter = link(&mut second, nonce ^ 1);
    let (old, owner, dir) = holder.setup()?;
    let (other, name, path) = waiter.setup()?;
    ensure(
        old != other && dir == path,
        "lock clients or shared directory",
    )?;
    let write = holder.open(&dir, old, &owner, "data", false, None)?;
    let read = waiter.open(&path, other, &name, "data", false, Some(&write.handle))?;
    let writer = Owner {
        client: old,
        name: b"writer",
        kind: WRITE,
    };
    let reader = Owner {
        client: other,
        name: b"reader",
        kind: READ,
    };
    let req = acquire(&mut holder, &write, writer)?;
    ensure(
        attempt(&mut holder, req, reader)?.is_some(),
        "initial write lock denied",
    )?;
    let req = acquire(&mut waiter, &read, reader)?;
    ensure(
        attempt(&mut waiter, req, writer)?.is_none(),
        "read bypassed writer",
    )?;

    let (new, serial) = replacement(&mut holder, &owner, !nonce, old)?;
    ensure(new != other, "replacement reused waiter ID")?;
    let req = acquire(&mut waiter, &read, reader)?;
    ensure(
        attempt(&mut waiter, req, writer)?.is_none(),
        "unconfirmed client retired the lock",
    )?;
    writeln!(
        log,
        "LOCK WRITE_LT, READW_LT DENIED, DESTROY_CLIENTID BUSY, new verifier, READW_LT DENIED"
    )
    .map_err(|e| e.to_string())?;

    // Start both operations together on independent connections. The replacement
    // starts a fresh transport at XID 0, then Trace takes over at XID 1.
    let confirm = Trace::session_request(new, serial, 4096, 1)?;
    let mut req = acquire(&mut waiter, &read, reader)?;
    let ready = Barrier::new(2);
    let (raw, raced, overlap) = std::thread::scope(|scope| -> Result<_> {
        let confirm_call = scope.spawn(|| {
            let mut channel = Channel::Live {
                stream: &mut third.0,
                capture: &mut third.1,
            };
            ready.wait();
            let start = Instant::now();
            let reply = channel.send(&confirm.args.0);
            (start, Instant::now(), reply)
        });
        ready.wait();
        let start = Instant::now();
        let outcome = waiter.exchange(&mut req, false);
        let end = Instant::now();
        let (begin, finish, raw) = confirm_call
            .join()
            .map_err(|_| "confirmation worker failed")?;
        let overlap = end.min(finish).saturating_duration_since(start.max(begin));
        Ok((raw?, outcome?, overlap))
    })?;

    let acquired = lock_result(&mut waiter, &req, &raced, writer)?;
    let mut renewed = link(&mut third, !nonce);
    let mut raw = Xdr(&raw);
    raw.expect("confirmation XID", 0)?;
    let payload = renewed.response(raw.0, &confirm, 0, 1)?;
    (renewed.session, renewed.limits) = renewed.session_grant(payload, serial, 4096)?;
    ensure(
        renewed.session != holder.session && renewed.session != waiter.session,
        "session ID reused",
    )?;
    let mut req = renewed.sequence("RECLAIM_COMPLETE", 2, true)?;
    req.args.words(&[58, 0]);
    let reply = renewed.rpc(req)?;
    let mut res = Xdr(&reply);
    res.op(58)?;
    res.end()?;

    let state = if let Some(id) = acquired {
        id
    } else {
        // §20.11.4. A pending request cannot become a grant on its own.
        inspect(&mut renewed, &read, new, None)?;
        let req = acquire(&mut waiter, &read, reader)?;
        attempt(&mut waiter, req, writer)?.ok_or("write lock survived retirement")?
    };
    inspect(&mut renewed, &read, new, Some(reader))?;
    release(&mut waiter, &read, state)?;
    inspect(&mut renewed, &read, new, None)?;
    waiter.close(&read, false)?;
    waiter.destroy(other)?;
    renewed.destroy(new)?;
    writeln!(log, "LOCK vs replacement CREATE_SESSION: client overlap {overlap:?}, grant on {}, LOCKT reader, LOCKU, LOCKT clear", if acquired.is_some() { "race" } else { "poll" }).map_err(|e| e.to_string())?;
    ensure(
        !overlap.is_zero(),
        "inconclusive lock race: no client overlap",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denial_requires_exact_holder_and_range() -> Result<()> {
        let owner = Owner {
            client: 13,
            kind: WRITE,
            name: b"test",
        };
        let mut xdr = Call::default();
        xdr.quad(0);
        xdr.quad(LENGTH);
        xdr.words(&[WRITE]);
        xdr.quad(13);
        xdr.opaque(owner.name)?;
        conflict(Xdr(&xdr.0), owner)?;
        for index in 0..xdr.0.len() {
            let mut bad = xdr.0.clone();
            *bad.get_mut(index).ok_or("byte")? ^= 1;
            assert!(conflict(Xdr(&bad), owner).is_err());
        }
        Ok(())
    }
}
