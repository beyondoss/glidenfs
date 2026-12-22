//! Malformed wire input (RFC 5531 §9, §11, RFC 8881 §15.1.1, §16.2): a real
//! call record, damaged or cut or mis-framed any way a client could send it,
//! gets a well-formed RPC reply or a closed connection, and the server stays
//! up, bounded in memory, and serves the next valid client.
//!
//! The server under test is a private two-export process (`tenants::Pair`),
//! so a record that destroys state can only destroy state this property made.
use super::generators::malformed::{self as m, Case, Live};
use super::wire::{Client, Conn, Dec, End, Farm, How};
use super::{Res, check, settings};
use hegel::TestCase;
use std::sync::OnceLock;
use std::time::Duration;

/// Each connection has this long, in all, to answer and to close.
const DEADLINE: Duration = Duration::from_secs(10);
/// The server may grow by this much resident memory over a property's run:
/// a record that makes it allocate what it claims (a 4 GiB length) would pass
/// this on the first case, and a leak per case would pass it only for a while.
const RSS_GROWTH_CAP: u64 = 1 << 30;

/// Resident memory of this process in bytes (`/proc/self/statm`, in pages).
fn rss() -> Res<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").map_err(|e| e.to_string())?;
    let pages: u64 = statm
        .split_whitespace()
        .nth(1)
        .ok_or("statm has no resident field")?
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    Ok(pages * 4096)
}

/// RFC 8881 §15 and RFC 7862 §11.1 together: every status a COMPOUND can carry.
fn is_nfs_status(status: u32) -> bool {
    status <= 70 || (10001..=10098).contains(&status)
}

/// A reply the RFC allows (RFC 5531 §9): an accepted reply with a verifier and
/// one of the five accept statuses that is not SYSTEM_ERR (the server did not
/// run out of anything), or a denial that carries its reason.
pub(crate) fn well_formed(reply: &[u8], xid: Option<u32>) -> Res<()> {
    let mut d = Dec(reply);
    let got = d.word()?;
    if xid.is_some_and(|x| x != got) {
        return Err(format!("reply xid {got:#x}, call {xid:#x?}"));
    }
    let kind = d.word()?;
    // A damaged BIND_CONN_TO_SESSION or CREATE_SESSION can bind this very
    // connection as a back channel (RFC 8881 §18.34, §18.36), and the server
    // then calls on it: a CALL of RPC version 2, callback version 1 and
    // procedure CB_NULL or CB_COMPOUND (§20.1, §20.2).
    if kind == 0 && xid.is_none() {
        let (rpcvers, _prog, vers, proc_) = (d.word()?, d.word()?, d.word()?, d.word()?);
        return if rpcvers == 2 && vers == 1 && proc_ <= 1 {
            Ok(())
        } else {
            Err(format!(
                "a call from the server: rpc {rpcvers} version {vers} procedure {proc_}"
            ))
        };
    }
    if kind != 1 {
        return Err("a reply that is not a REPLY".into());
    }
    match d.word()? {
        0 => {
            d.word()?;
            d.opaque(400)?;
            match d.word()? {
                0 => {
                    // Whatever follows is a procedure result: NULL's is empty,
                    // COMPOUND's starts with a status.
                    if !d.0.is_empty() {
                        let status = d.word()?;
                        if !is_nfs_status(status) {
                            return Err(format!("COMPOUND status {status}"));
                        }
                        d.opaque(1024)?;
                    }
                    Ok(())
                }
                1 | 3 | 4 => d.end(),
                2 => {
                    d.word()?;
                    d.word()?;
                    d.end()
                }
                other => Err(format!("accept status {other}")),
            }
        }
        1 => match d.word()? {
            0 => {
                d.word()?;
                d.word()?;
                d.end()
            }
            1 => {
                let auth = d.word()?;
                if (1..=14).contains(&auth) {
                    d.end()
                } else {
                    Err(format!("auth status {auth}"))
                }
            }
            other => Err(format!("reject status {other}")),
        },
        other => Err(format!("reply status {other}")),
    }
}

/// The one server of this property, for every case: it is the server under
/// attack, so nothing else in the process shares it. It is never stopped; the
/// process exit ends it.
fn farm() -> Res<&'static Farm> {
    static FARM: OnceLock<Res<Farm>> = OnceLock::new();
    FARM.get_or_init(|| Farm::start("malformed", 1))
        .as_ref()
        .map_err(Clone::clone)
}

/// The resident memory when the first case began.
static BASE: OnceLock<u64> = OnceLock::new();

fn run(pair: &Farm, case: &Case, base: u64) -> Res<()> {
    let (port, root) = pair.exports.first().ok_or("no export")?;
    let mut conn = Conn::open_at(*port)?;
    let wire = case.framing.encode(&case.record);
    conn.send_raw(&wire);
    conn.finish_sending();
    let (replies, end) = conn.drain(DEADLINE);
    // The server must close once the client has finished and it has answered.
    if end != End::Closed {
        return Err(format!(
            "after {} replies the connection ended {end:?}",
            replies.len()
        ));
    }
    // An undamaged record sent whole is answered: a reply to every call the
    // RFC defines an answer for (RFC 5531 §9, even a rejected credential).
    if !case.damaged && case.framing.is_exact() && replies.is_empty() {
        return Err("an undamaged record got no reply".into());
    }
    let exact = case.framing.is_exact() && case.record.len() >= 4;
    for (i, reply) in replies.iter().enumerate() {
        let sent = case
            .record
            .get(..4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_be_bytes);
        let xid = if exact && i == 0 { sent } else { None };
        well_formed(reply, xid).map_err(|e| format!("reply {i}: {e}: {reply:02x?}"))?;
    }
    pair.alive()?;
    let grown = rss()?.saturating_sub(base);
    if grown > RSS_GROWTH_CAP {
        return Err(format!("resident memory grew by {grown} bytes"));
    }
    // The next valid client, on a fresh connection, still works.
    let mut next = Client::on(*port, root.clone(), 1, b"after-damage")?;
    let (names, _) = next.list()?;
    if !names.is_empty() {
        return Err(format!("a fresh directory lists {names:?}"));
    }
    Ok(())
}

/// RFC 5531 §9: "the server... MUST reply" with a reject or GARBAGE_ARGS for
/// a call it cannot decode, and RFC 8881 §16.2: arguments that do not decode
/// are NFS4ERR_BADXDR; nothing in either allows a hang, a dead server, or a
/// reply that is not an RPC reply. A record the client truncates or lies about
/// (RFC 5531 §11) can only be answered by closing the connection once the
/// client has stopped sending, never by waiting for it.
#[hegel::test(settings())]
fn damaged_records_get_a_reply_or_a_close(tc: TestCase) {
    check(|| {
        let pair = farm()?;
        let base = *BASE.get_or_init(|| rss().unwrap_or(0));
        let mut client = pair.client(0, "malformed-live")?;
        let file = client.open(3, 0, b"live", How::Create(b"f"))?;
        let live = Live {
            clientid: client.clientid,
            session: client.session,
            dir: client.dir.clone(),
            fh: file.fh.clone(),
            id: file.id,
            name: b"f".to_vec(),
            next: client.seq.first().copied().unwrap_or(0).wrapping_add(1),
        };
        let case = tc.draw(m::case(&live));
        run(pair, &case, base)?;
        Ok(())
    });
}
