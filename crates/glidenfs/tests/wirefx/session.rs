//! Restart and lease expiry as a client sees them: SS-03, SS-10, LK-51; and
//! a client ID presented to an export that did not issue it: TI-17.
use crate::{
    ops::{self, Out, granted, lock_new, open_fh},
    rfc,
    server::{SHORT_LEASE, Server, Turn},
    stay_alive,
    wire::{Conn, Dec, Enc, How, ReplyLimits, Res, create_session_op, fail, nfs},
};
use std::time::{Duration, Instant};

const WRITE_LT: u32 = 2;
const LIMITS: ReplyLimits = ReplyLimits {
    response: 1 << 20,
    cached: 2128,
};

/// The status of one operation sent alone, without a session.
fn bare(conn: &mut Conn, ops: &Enc) -> Res<u32> {
    let reply = conn.compound(ops, 1)?;
    let mut d = Dec(&reply.results);
    let code = d.word()?;
    let status = d.word()?;
    if status != reply.status {
        return fail(format!(
            "operation {code} said {status}, COMPOUND {}",
            reply.status
        ));
    }
    Ok(status)
}

fn create_session(conn: &mut Conn, clientid: u64) -> Res<u32> {
    bare(conn, &create_session_op(clientid, 1, 2, LIMITS))
}

fn destroy_clientid(conn: &mut Conn, clientid: u64) -> Res<u32> {
    let mut ops = Enc::default();
    ops.word(nfs::DESTROY_CLIENT).quad(clientid);
    bare(conn, &ops)
}

// RFC 8881 §15.1.13.5: NFS4ERR_STALE_CLIENTID is "A client ID not recognized
// by the server" and "when there is a server restart, it is first manifested
// through an error on the associated session, and the staleness of the client
// ID is detected when trying to associate a client ID with a new session."
// §8.4.2 (1) and (3): SEQUENCE on the old session gets NFS4ERR_BADSESSION;
// CREATE_SESSION and DESTROY_CLIENTID, which take a client ID, get
// NFS4ERR_STALE_CLIENTID. Liveness: the same owner can start over.
#[test]
fn ss_03_after_a_restart_the_old_session_is_badsession_and_the_old_client_id_is_stale() -> Res<()> {
    let _turn = Turn::real_lease();
    let server = Server::single("wirefx-ss03", false)?;
    let mut old = server.client(0, b"ss03")?;
    let clientid = old.clientid;
    let server = server.restart()?;
    old.conns[0] = Conn::open_at(server.port(0)?)?;
    let next = old.seq[0] + 1;
    let sequence = old
        .call(0, (next, 0, 0, false), &Enc::default(), 0)?
        .sequence;
    assert_eq!(sequence, rfc::BADSESSION, "SEQUENCE on the old session");
    let conn = &mut old.conns[0];
    assert_eq!(create_session(conn, clientid)?, rfc::STALE_CLIENTID);
    assert_eq!(destroy_clientid(conn, clientid)?, rfc::STALE_CLIENTID);
    // The owner is not locked out: it establishes a new client ID.
    server.client(0, b"ss03")?;
    Ok(())
}

// RFC 8881 §15.1.13.5: NFS4ERR_STALE_CLIENTID is "A client ID not recognized
// by the server". Each export is a server of its own (its own client table),
// so a client ID that export A issued is not recognized by export B:
// CREATE_SESSION and DESTROY_CLIENTID (§15.2 lists STALE_CLIENTID for both)
// naming it on B get STALE_CLIENTID, and A still knows it afterwards.
#[test]
fn ti_17_a_client_id_of_another_export_is_stale() -> Res<()> {
    let _turn = Turn::real_lease();
    let roots = (0..2)
        .map(|i| crate::server::fresh_root(&format!("wirefx-ti17-{i}"), false))
        .collect::<Res<Vec<_>>>()?;
    let server = Server::start(&roots, false)?;
    let mut owner = server.client(0, b"ti17")?;
    let clientid = owner.clientid;
    let mut foreign = Conn::open_at(server.port(1)?)?;
    assert_eq!(create_session(&mut foreign, clientid)?, rfc::STALE_CLIENTID);
    assert_eq!(
        destroy_clientid(&mut foreign, clientid)?,
        rfc::STALE_CLIENTID
    );
    // The issuing export is unharmed: its client still has a working session.
    owner.run(&Enc::default(), 0)?;
    Ok(())
}

// RFC 8881 §8.4.3: when the lease has expired the server "may choose to
// invalidate the session and the associated client ID. In this case, once the
// client can communicate with the server, it will receive an NFS4ERR_BADSESSION
// error. Upon attempting to create a new session, it would get an
// NFS4ERR_STALE_CLIENTID." The other choice the RFC allows is to keep both, so
// BADSESSION must be followed by STALE_CLIENTID and a kept session must be
// fully usable; nothing in between is allowed.
#[test]
fn ss_10_an_invalidated_session_is_followed_by_a_stale_client_id() -> Res<()> {
    let _turn = Turn::short_lease();
    let server = Server::single("wirefx-ss10", false)?;
    let mut idle = server.client(0, b"ss10")?;
    let clientid = idle.clientid;
    std::thread::sleep(2 * SHORT_LEASE);
    let next = idle.seq[0] + 1;
    let reply = idle.call(0, (next, 0, 0, false), &Enc::default(), 0)?;
    match reply.sequence {
        rfc::BADSESSION => {
            let conn = &mut idle.conns[0];
            assert_eq!(create_session(conn, clientid)?, rfc::STALE_CLIENTID);
            assert_eq!(destroy_clientid(conn, clientid)?, rfc::STALE_CLIENTID);
        }
        nfs::OK => {
            // Kept: the session answers a second call in sequence.
            idle.run(&Enc::default(), 0)?;
        }
        other => return fail(format!("SEQUENCE after expiry answered {other}")),
    }
    Ok(())
}

// RFC 8881 §8.3: the lease lets the server "remove stale locking-related
// objects that are held by a client that has crashed or is otherwise
// unreachable, once the relevant lease expires. This in turn allows other
// clients to obtain conflicting locks without being delayed indefinitely".
// So a conflicting LOCK is refused (§18.10.3, NFS4ERR_DENIED) while the
// holder's lease runs, and once it has run out, with the holder silent and the
// other client renewing, the same LOCK is OK.
#[test]
fn lk_51_a_conflicting_lock_is_granted_once_the_holders_lease_has_run_out() -> Res<()> {
    let _turn = Turn::short_lease();
    let server = Server::single("wirefx-lk51", false)?;
    let mut holder = server.client(0, b"lk51-holder")?;
    let mut other = server.client(0, b"lk51-other")?;
    let file = holder.open(3, 0, b"o", How::Create(b"f"))?;
    granted(lock_new(
        &mut holder,
        &file.fh,
        file.id,
        (WRITE_LT, 0, 10),
        b"a",
    ))?;
    let theirs = open_fh(&mut other, &file.fh, b"w")?;
    let want = (WRITE_LT, 5, 2);
    let early = lock_new(&mut other, &file.fh, theirs, want, b"b")?;
    assert!(
        matches!(early, Out::Denied { .. }),
        "before expiry: {early:?}"
    );
    // The holder falls silent; the other client keeps its own lease.
    stay_alive(&mut other, 2 * SHORT_LEASE)?;
    let end = Instant::now() + 3 * SHORT_LEASE;
    loop {
        match lock_new(&mut other, &file.fh, theirs, want, b"b")? {
            Out::Granted(_) => return Ok(()),
            Out::Status(ops::DELAY) if Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(250));
            }
            late => return fail(format!("after the holder's lease ran out: {late:?}")),
        }
    }
}

/// Far more client IDs than one principal can have a use for at once.
const CHURN: usize = 4096;

/// EXCHANGE_ID for a new owner: the client ID and its first sequence id, or
/// `None` when the server refuses another.
fn exchange(conn: &mut Conn, owner: &[u8]) -> Res<Option<(u64, u32)>> {
    let mut ops = Enc::default();
    ops.word(nfs::EXCHANGE_ID)
        .quad(1)
        .opaque(owner)
        .words(&[0, 0, 0]);
    let reply = conn.compound(&ops, 1)?;
    let mut d = Dec(&reply.results);
    if d.op(nfs::EXCHANGE_ID)? != nfs::OK {
        return Ok(None);
    }
    Ok(Some((d.quad()?, d.word()?)))
}

/// CREATE_SESSION, then DESTROY_SESSION of what it made: the client ID stays
/// confirmed with no session. The status of CREATE_SESSION.
fn confirm_and_leave(conn: &mut Conn, clientid: u64, first: u32) -> Res<u32> {
    let reply = conn.compound(&create_session_op(clientid, first, 1, LIMITS), 1)?;
    let mut d = Dec(&reply.results);
    let status = d.op(nfs::CREATE_SESSION)?;
    if status == nfs::OK {
        let mut ops = Enc::default();
        ops.word(nfs::DESTROY_SESSION).fixed(&d.fixed::<16>()?);
        assert_eq!(bare(conn, &ops)?, nfs::OK, "DESTROY_SESSION");
    }
    Ok(status)
}

// Audit F5. One principal that loops EXCHANGE_ID, CREATE_SESSION,
// DESTROY_SESSION with new owners must not grow the client table without
// limit. The RFC allows either bound: refuse another client ID, or (§2.4.2,
// "If the server determines that the client holds no associated state for its
// client ID ... the server MAY choose to unilaterally release the client ID in
// order to conserve resources") release an old one, which then gets
// NFS4ERR_STALE_CLIENTID (§15.1.13.5). All of it within one lease, so expiry
// cannot be what released it.
#[test]
fn a_principal_cannot_grow_the_client_table_by_destroying_its_sessions() -> Res<()> {
    let _turn = Turn::real_lease();
    let server = Server::single("wirefx-idle", false)?;
    let mut conn = Conn::open_at(server.port(0)?)?;
    let started = Instant::now();
    let mut oldest = None;
    let mut refused = false;
    for i in 0..CHURN {
        let Some((id, first)) = exchange(&mut conn, format!("idle-{i}").as_bytes())? else {
            refused = true;
            break;
        };
        if confirm_and_leave(&mut conn, id, first)? != nfs::OK {
            refused = true;
            break;
        }
        if oldest.is_none() {
            oldest = Some((id, first));
            // The server orders records by the whole second it last heard
            // from them: put the first one alone in its own.
            std::thread::sleep(Duration::from_millis(1100));
        }
    }
    let Some((id, first)) = oldest else {
        return fail("no client ID was ever confirmed");
    };
    let released = confirm_and_leave(&mut conn, id, first.wrapping_add(1))? == rfc::STALE_CLIENTID;
    assert!(
        started.elapsed() < Duration::from_secs(90),
        "the churn outlived a lease: inconclusive"
    );
    assert!(
        refused || released,
        "{CHURN} client IDs without a session, all kept"
    );
    Ok(())
}
