//! SS-06, TI-24 and TI-28 over the wire (lane RT-li): the server scope across
//! a restart, and one export's client and session budget against another's.
use crate::{
    server::{Server, Turn, fresh_root},
    wire::{Conn, Dec, Enc, ReplyLimits, Res, create_session_op, fail, nfs},
};

const EXCHANGE_ID: u32 = 42;
const LIMITS: ReplyLimits = ReplyLimits {
    response: 1 << 20,
    cached: 2128,
};

/// EXCHANGE_ID with SP4_NONE (§18.35.2): the status and, when OK, the client
/// ID, the sequence for CREATE_SESSION and eir_server_scope.
fn exchange(conn: &mut Conn, owner: &[u8]) -> Res<(u32, u64, u32, Vec<u8>)> {
    let mut ops = Enc::default();
    ops.word(EXCHANGE_ID).quad(1).opaque(owner);
    ops.words(&[0, 0, 0]);
    let reply = conn.compound(&ops, 1)?;
    let mut d = Dec(&reply.results);
    let status = d.op(EXCHANGE_ID)?;
    if status != nfs::OK {
        return Ok((status, 0, 0, Vec::new()));
    }
    let clientid = d.quad()?;
    let sequence = d.word()?;
    d.word()?; // eir_flags
    d.word()?; // spr_how
    d.quad()?; // so_minor_id
    d.opaque(1024)?; // so_major_id
    let scope = d.opaque(1024)?.to_vec();
    Ok((status, clientid, sequence, scope))
}

// RFC 8881 §2.10.4 and §8.4.2.1: a client reclaims after a restart only when
// it can tell it has the same server, which eir_server_scope says; a server
// that keeps reclaimable state returns the same scope after its restart.
#[test]
fn ss_06_the_server_scope_is_the_same_after_a_restart_with_recovery() -> Res<()> {
    let _turn = Turn::real_lease();
    let server = Server::single("wirefx-ss06", true)?;
    let mut conn = Conn::open_at(server.port(0)?)?;
    let (status, _, _, before) = exchange(&mut conn, b"ss06")?;
    assert_eq!(status, nfs::OK);
    assert!(!before.is_empty());
    let server = server.restart()?;
    let mut conn = Conn::open_at(server.port(0)?)?;
    let (status, _, _, after) = exchange(&mut conn, b"ss06")?;
    assert_eq!(status, nfs::OK);
    assert_eq!(before, after, "eir_server_scope");
    Ok(())
}

// The isolation invariant (verify/isolation-design.md; the RFC sets no
// per-client-population limit, §2.10.6.4 only bounds one session): client
// records, sessions and reply-cache memory are budgets per export. Clients of
// export 0 establish sessions until one is refused; that refusal is bounded,
// and a client of export 1 still joins and is served.
#[test]
fn ti_24_28_an_export_out_of_clients_or_sessions_leaves_the_other_export_its_own() -> Res<()> {
    let _turn = Turn::real_lease();
    let roots = (0..2)
        .map(|i| fresh_root(&format!("wirefx-ti28-{i}"), false))
        .collect::<Res<Vec<_>>>()?;
    let server = Server::start(&roots, false)?;
    let mut conn = Conn::open_at(server.port(0)?)?;
    let mut made = 0_u32;
    loop {
        if made > 5_000 {
            return fail("5000 clients with sessions and none refused".to_string());
        }
        let owner = format!("ti28-{made}");
        let (status, clientid, sequence, _) = exchange(&mut conn, owner.as_bytes())?;
        if status != nfs::OK {
            break;
        }
        let ops = create_session_op(clientid, sequence, 64, LIMITS);
        if conn.compound(&ops, 1)?.status != nfs::OK {
            break;
        }
        made += 1;
    }
    assert!(made > 0, "export 0 refused its first client");
    let mut other = server.client(1, b"ti28-other")?;
    other.run(&Enc::default(), 0)?;
    Ok(())
}
