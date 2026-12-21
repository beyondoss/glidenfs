//! Tests written to kill mutants of `session.rs`. Expectations come from the
//! quoted text, not from the code under test.
use super::*;
use crate::session::callback_client::{bring_up, create_fore, new_client, next_call, space_export};
use crate::status::NO_SPACE;

// RFC 8881 §18.35.3: "eir_server_owner ... so_major_id" and "eir_server_scope"
// name the server instance; an export that has an identity of its own
// (recovery mode: the identity derived from its key) reports that one in both,
// so two exports are never mistaken for one server. The identity set on the
// registry is the identity the client reads back.
#[test]
fn the_exchange_id_reply_names_the_identity_set_on_the_registry() -> Result<()> {
    const IDENTITY: [u8; 18] = [0x42; 18];
    let mut sessions = Sessions::new()?;
    sessions.set_owner(IDENTITY);
    let mut arg = Output::default();
    arg.quad(7);
    arg.opaque(b"owner")?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    sessions.exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
    let found = reply
        .0
        .windows(IDENTITY.len())
        .filter(|w| *w == IDENTITY)
        .count();
    assert_eq!(found, 2, "so_major_id and eir_server_scope");
    Ok(())
}

// RFC 8881 §18.36.3: "the server MAY change the requested value" of a
// session's resources: a CREATE_SESSION it cannot grant fails, and a server
// short of replay space then asks a session to give slots back (§20.8.3). That
// only helps when the shortage is space. At the limit of session positions an
// export has room for the replay buffers and a recall would free nothing a new
// session could use, so a refusal for positions asks nobody for slots.
#[test]
fn a_session_refused_for_lack_of_positions_recalls_no_slots() -> Result<()> {
    // Two session positions (one per 8,192 bytes), room enough for both in full.
    let export = space_export(2 * 8192)?;
    let (mut first_wire, mut second_wire) = (Bindings::default(), Bindings::default());
    let first = create_fore(&export, new_client(&export, b"first")?, 8, 256, 256)?;
    let second = create_fore(&export, new_client(&export, b"second")?, 8, 256, 256)?;
    bring_up(&export, first, &mut first_wire)?;
    bring_up(&export, second, &mut second_wire)?;
    let third = new_client(&export, b"third")?;
    assert_eq!(create_fore(&export, third, 1, 256, 256), Err(NO_SPACE));
    assert!(next_call(&mut first_wire)?.is_none(), "recall to the first");
    assert!(
        next_call(&mut second_wire)?.is_none(),
        "recall to the second"
    );
    Ok(())
}

#[cfg(feature = "krb5i")]
mod machine {
    use super::*;
    use crate::rpc::krb5i::seam;
    use crate::session::callback_gss::fixture;
    use crate::status::INVAL;
    use libgssapi::{
        context::{ClientCtx, CtxFlags},
        name::Name,
        oid::{GSS_MECH_KRB5, GSS_NT_KRB5_PRINCIPAL},
    };

    const SERVICE: &str = "nfs/localhost@GLIDENFS.TEST";

    /// The smallest reply room an EXCHANGE_ID with spa_how `how` is granted,
    /// and the number of bytes its result takes.
    fn smallest_room(sessions: &Sessions, how: &[u32]) -> Result<(usize, usize)> {
        for room in 0..1024 {
            let mut arg = Output::default();
            arg.quad(7);
            arg.opaque(format!("owner-{room}").as_bytes())?;
            arg.word(0);
            arg.words(how);
            let mut out = Output::default();
            let budget = Budget::new(room, 0, REP_TOO_BIG_STATUS);
            if sessions
                .exchange(&mut Input(&arg.0), &mut out, budget)
                .is_ok()
            {
                return Ok((room, out.0.len()));
            }
        }
        Err(BAD_XDR)
    }
    /// NFS4ERR_REP_TOO_BIG (RFC 8881 §15.1.1.5).
    const REP_TOO_BIG_STATUS: u32 = 10_066;

    // RFC 8881 §2.10.6.4: "the replier MUST ... NFS4ERR_REP_TOO_BIG" when a
    // result does not fit the response size, and not otherwise. An offer of
    // SP4_MACH_CRED is answered with the two bitmaps of the machine
    // credential, so it needs exactly the bytes those add: the room an offer
    // needs grows by what its result grows by.
    #[test]
    fn a_machine_credential_reply_needs_exactly_the_room_its_result_takes() -> Result<()> {
        let f = fixture()?;
        let plain = smallest_room(&f.export.sessions, &[0, 0])?;
        let machine = smallest_room(&f.export.sessions, &[1, 2, 0, 0, 0, 0])?;
        assert_eq!(machine.0 - plain.0, machine.1 - plain.1);
        Ok(())
    }

    // RFC 2203 §5.2.3.1 carries the negotiation token in an opaque of its own;
    // this server bounds one at 65,536 bytes (the limit it puts on the tokens
    // it reads, too). A token of exactly that size is sent and one byte more
    // is a context problem. The mechanism's AP-REP is a few hundred bytes, so
    // the seam resizes the one it produced.
    #[test]
    fn negotiation_tokens_are_sent_up_to_the_limit() -> Result<()> {
        const LIMIT: usize = 65_536;
        type Change = fn(&mut Vec<u8>);
        let cases: [(Change, Option<&str>); 2] = [
            (|t| t.resize(LIMIT, 0), None),
            (|t| t.resize(LIMIT + 1, 0), Some("context problem")),
        ];
        for (change, refused) in cases {
            let f = fixture()?;
            let acceptor = f.export.sessions.integrity.as_ref().ok_or(INVAL)?;
            let target =
                Name::new(SERVICE.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL)).map_err(|_| INVAL)?;
            let mut client = ClientCtx::new(
                None,
                target,
                CtxFlags::GSS_C_INTEG_FLAG | CtxFlags::GSS_C_MUTUAL_FLAG,
                Some(GSS_MECH_KRB5),
            );
            let token = client.step(None, None).map_err(|_| INVAL)?.ok_or(INVAL)?;
            seam::arm(seam::Token::Negotiation, change);
            let result = acceptor.negotiate_for_test(&token);
            assert_eq!(result.err().map(|e| e.to_string()).as_deref(), refused);
        }
        Ok(())
    }
}
