//! RFC-derived tests for the weak rows of `verify/audit/sessions.md` and
//! `state.md` (independence pass, 12-20). Every expectation is quoted from
//! RFC 8881 in the comment above its test; the server was not consulted.
use super::*;
use crate::status::{BAD_SESSION, OP_NOT_IN_SESSION};

const OP_FREE_STATEID: u32 = 45;
const OP_TEST_STATEID: u32 = 55;
const OP_GETFH: u32 = 10;
const OPEN_NULL: &[u32] = &[0, 0]; // OPEN4_NOCREATE, CLAIM_NULL (name follows)
const OK: u32 = 0;

// The OPEN stateid of "item", created through `session`.
fn created_item(f: &Fixture, session: [u8; 16], serial: u32) -> Result<[u32; 4]> {
    let reply = f.run(&open_in(f, session, serial, CREATE_NULL, b"item")?, OK, 4)?;
    let mut x = Input(&reply);
    x.take(24)?;
    Ok([x.word()?, x.word()?, x.word()?, x.word()?])
}

fn free_args(stateid: &[u32; 4]) -> Vec<u32> {
    let mut a = vec![OP_FREE_STATEID];
    a.extend_from_slice(stateid);
    a
}

fn test_args(stateids: &[[u32; 4]]) -> Vec<u32> {
    let mut a = vec![
        OP_TEST_STATEID,
        u32::try_from(stateids.len()).unwrap_or(u32::MAX),
    ];
    a.extend(stateids.iter().flatten());
    a
}

// 2.10.1: "A single session MUST NOT serve multiple clients", and 18.46.4
// (cited by the state audit): "the server MUST maintain a mapping of session
// ID to client ID to validate stateid-taking operations". So a request on
// client Y's session cannot use client X's stateid in any stateid-taking
// operation: FREE_STATEID and TEST_STATEID answer NFS4ERR_BAD_STATEID, READ
// is refused, and none of it disturbs X, whose own session still closes it.
#[test]
fn ss1_another_clients_session_cannot_use_or_free_a_stateid() -> Result<()> {
    let f = Fixture::new()?;
    let (owner_session, owner) = f.fresh_session(256)?;
    let (other_session, other) = f.fresh_session(256)?;
    f.export.volume.complete(owner)?;
    f.export.volume.complete(other)?;
    let id = created_item(&f, owner_session, 1)?;

    let free = f.steps(other_session, 1, &[&free_args(&id)])?;
    assert_eq!(
        f.run(&free, BAD_STATEID, 2)?,
        be(&[OP_FREE_STATEID, BAD_STATEID])
    );
    let test = f.steps(other_session, 2, &[&test_args(&[id])])?;
    assert_eq!(
        f.run(&test, OK, 2)?,
        be(&[OP_TEST_STATEID, OK, 1, BAD_STATEID])
    );
    let mut read = vec![25];
    read.extend_from_slice(&id);
    read.extend_from_slice(&[0, 0, 1]);
    let read = f.steps(
        other_session,
        3,
        &[PUTROOTFH, LOOKUP_V000, LOOKUP_ITEM, &read],
    )?;
    assert_eq!(
        f.run(&read, BAD_STATEID, 5)?,
        be(&[24, OK, 15, OK, 15, OK, 25, BAD_STATEID])
    );
    // Untouched for its owner: still valid, and still closable.
    let still = f.steps(owner_session, 2, &[&test_args(&[id])])?;
    assert_eq!(f.run(&still, OK, 2)?, be(&[OP_TEST_STATEID, OK, 1, OK]));
    f.run(&close_item(&f, owner_session, 3, &id)?, OK, 5)?;
    Ok(())
}

// 18.48.3: "Returning such a status indication is not an error and does not
// cause COMPOUND processing to terminate"; "Special stateids are always
// considered invalid (they result in the error code NFS4ERR_BAD_STATEID)";
// there is "no reference to the current filehandle". So a COMPOUND that tests
// a special stateid, a never-issued stateid and a valid one reports OK, runs
// the operations after it, and the valid one tests OK with another file
// current.
#[test]
fn st_t04_test_stateid_failures_do_not_stop_the_compound() -> Result<()> {
    let f = Fixture::new()?;
    let (session, client) = f.fresh_session(256)?;
    f.export.volume.complete(client)?;
    let id = created_item(&f, session, 1)?;
    let ids = [[0, 0, 0, 0], [7, 0x5a5a_5a5a, 0x5a5a_5a5a, 0x5a5a_5a5a], id];
    let request = f.steps(
        session,
        2,
        &[PUTROOTFH, &test_args(&ids), &[OP_GETFH], PUTROOTFH],
    )?;
    let reply = f.run(&request, OK, 5)?;
    assert!(reply.starts_with(&be(&[
        24,
        OK,
        OP_TEST_STATEID,
        OK,
        3,
        BAD_STATEID,
        BAD_STATEID,
        OK,
        OP_GETFH,
        OK,
    ])));
    assert!(reply.ends_with(&be(&[24, OK])));
    Ok(())
}

// 15.1.3.5: "Most forward operations and all callback operations are only
// valid within the context of a session, so that the Compound request in
// question MUST begin with a Sequence operation. If an attempt is made to
// execute these operations outside the context of session, this error
// [NFS4ERR_OP_NOT_IN_SESSION] results." The five session-creating and
// -destroying operations (BIND_CONN_TO_SESSION, EXCHANGE_ID, CREATE_SESSION,
// DESTROY_SESSION, DESTROY_CLIENTID) are exempt; this sends many others,
// each well-formed, as the only operation of a COMPOUND with no SEQUENCE.
#[test]
fn sq2_forward_operations_without_a_leading_sequence_are_op_not_in_session() -> Result<()> {
    let f = Fixture::new()?;
    let stateid: &[u32] = &[0, 0, 0, 0];
    let with = |op: u32, rest: &[&[u32]]| {
        let mut words = vec![op];
        rest.iter().for_each(|r| words.extend_from_slice(r));
        words
    };
    let name: &[u32] = &[4, 0x6974_656d];
    let operations = [
        with(3, &[&[1]]),                             // ACCESS
        with(4, &[&[0], stateid]),                    // CLOSE
        with(5, &[&[0, 0, 0]]),                       // COMMIT
        with(8, &[stateid]),                          // DELEGRETURN
        with(9, &[&[0]]),                             // GETATTR
        with(10, &[]),                                // GETFH
        with(14, &[&[2, 0], stateid, &[0, 0, 0, 1]]), // LOCKU
        with(15, &[name]),                            // LOOKUP
        with(16, &[]),                                // LOOKUPP
        with(22, &[name]),                            // PUTFH
        with(23, &[]),                                // PUTPUBFH
        with(24, &[]),                                // PUTROOTFH
        with(25, &[stateid, &[0, 0, 1]]),             // READ
        with(27, &[]),                                // READLINK
        with(28, &[name]),                            // REMOVE
        with(31, &[]),                                // RESTOREFH
        with(32, &[]),                                // SAVEFH
        with(38, &[stateid, &[0, 0, 0, 0, 0]]),       // WRITE
        with(40, &[&[0, 0]]),                         // BACKCHANNEL_CTL
        with(OP_FREE_STATEID, &[stateid]),
        with(OP_TEST_STATEID, &[&[0]]),
        with(58, &[&[0]]), // RECLAIM_COMPLETE
    ];
    for words in operations {
        let mut request = Output::default();
        request.words(&[0, 1, 1]);
        request.words(&words);
        assert_eq!(
            status(&f, &mut Bindings::default(), &request)?,
            OP_NOT_IN_SESSION.0,
            "operation {:?}",
            words.first()
        );
    }
    Ok(())
}

// 18.35.3: "SP4_NONE. The client does not request the NFSv4.1 server to
// enforce state protection. The NFSv4.1 server MUST NOT enforce state
// protection for the returned client ID." A reply of SP4_MACH_CRED or SP4_SSV
// would enforce it, so spr_how in the reply to an SP4_NONE request is SP4_NONE
// (0, state_protect_how4, 18.35.2).
#[test]
fn cl9_exchange_id_with_sp4_none_gets_sp4_none_back() -> Result<()> {
    const SP4_NONE: u32 = 0;
    let f = Fixture::new()?;
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(b"sp4-none-client")?;
    arg.words(&[0, SP4_NONE, 0]);
    let mut reply = Output::default();
    f.export
        .sessions
        .exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
    let mut x = Input(&reply.0);
    x.quad()?; // eir_clientid
    x.word()?; // eir_sequenceid
    x.word()?; // eir_flags
    assert_eq!(x.word()?, SP4_NONE);
    Ok(())
}

// 18.37.3: "Locks, delegations, layouts, wants, and the lease, which are all
// tied to the client ID, are not affected by DESTROY_SESSION." After one of a
// client's two sessions is destroyed, its open is still valid through the
// other, which can close it; and the destroyed session is BADSESSION.
#[test]
fn ds1_destroying_a_session_leaves_the_clients_open_state() -> Result<()> {
    let f = Fixture::new()?;
    let (first, client) = f.fresh_session(256)?;
    let second = f.create_session(client, 2, 256)?;
    f.export.volume.complete(client)?;
    let id = created_item(&f, first, 1)?;
    // The destroying connection must be associated with the session (18.37.3).
    let mut link = Bindings::default();
    assert_eq!(
        status(&f, &mut link, &standalone(53, &first, &[2, 0, 0, 1]))?,
        OK
    );
    assert_eq!(status(&f, &mut link, &standalone(44, &first, &[]))?, OK);
    assert_eq!(
        status(&f, &mut link, &standalone(53, &first, &[3, 0, 0, 1]))?,
        BAD_SESSION.0
    );
    let still = f.steps(second, 1, &[&test_args(&[id])])?;
    assert_eq!(f.run(&still, OK, 2)?, be(&[OP_TEST_STATEID, OK, 1, OK]));
    f.run(&close_item(&f, second, 2, &id)?, OK, 5)?;
    Ok(())
}

// 18.16.3: "Upon success (which might entail creation of a new file), the
// current filehandle is replaced by that of the created or existing object."
// GETFH after OPEN of "item" returns the same handle as GETFH after LOOKUP.
#[test]
fn st_o03_open_makes_the_opened_file_the_current_filehandle() -> Result<()> {
    let f = Fixture::new()?;
    let (session, client) = f.fresh_session(256)?;
    f.export.volume.complete(client)?;
    created_item(&f, session, 1)?;
    let looked_up = f.steps(
        session,
        2,
        &[PUTROOTFH, LOOKUP_V000, LOOKUP_ITEM, &[OP_GETFH]],
    )?;
    let looked_up = f.run(&looked_up, OK, 5)?;
    let handle = looked_up
        .get(be(&[24, OK, 15, OK, 15, OK]).len()..)
        .ok_or(BAD_XDR)?;
    let mut open = open_in(&f, session, 3, OPEN_NULL, b"item")?;
    open.patch(8, 5)?;
    open.word(OP_GETFH);
    let opened = f.run(&open, OK, 5)?;
    assert!(
        opened.ends_with(handle),
        "GETFH after OPEN is the opened file"
    );
    Ok(())
}
