//! RFC-derived tests for the weak rows of `verify/audit/sessions.md` and
//! `state.md` (independence pass, 12-20). Every expectation is quoted from
//! RFC 8881 in the comment above its test; the server was not consulted.
use super::*;
use crate::ids::ClientId;
use crate::status::{BAD_SESSION, OP_NOT_IN_SESSION, TOOSMALL};

const OP_FREE_STATEID: u32 = 45;
const OP_TEST_STATEID: u32 = 55;
const OP_GETFH: u32 = 10;
const OP_OPEN: u32 = 18;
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
    f.export.reclaim_completed(owner)?;
    f.export.reclaim_completed(other)?;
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
    f.export.reclaim_completed(client)?;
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
    f.export.exchange(&arg.0, &mut reply)?;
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
    f.export.reclaim_completed(client)?;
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
    f.export.reclaim_completed(client)?;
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

const BAD_HIGH_SLOT: u32 = 10077;
const REP_TOO_BIG: u32 = 10066;
const EXCHGID4_FLAG_USE_NON_PNFS: u32 = 0x1_0000;
const EXCHGID4_FLAG_USE_PNFS_MDS: u32 = 0x2_0000;
const EXCHGID4_FLAG_USE_PNFS_DS: u32 = 0x4_0000;

// EXCHANGE_ID with the given eia_flags; returns (eir_clientid, eir_flags).
fn exchange_with(f: &Fixture, owner: &[u8], flags: u32) -> Result<(u64, u32)> {
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(owner)?;
    arg.words(&[flags, 0, 0]);
    let mut reply = Output::default();
    f.export.exchange(&arg.0, &mut reply)?;
    let mut x = Input(&reply.0);
    let client = x.quad()?;
    x.word()?; // eir_sequenceid
    Ok((client, x.word()?))
}

// 18.35.3: "The client MAY request zero or more of EXCHGID4_FLAG_USE_NON_PNFS,
// EXCHGID4_FLAG_USE_PNFS_DS, or EXCHGID4_FLAG_USE_PNFS_MDS, even though some
// combinations ... are contradictory. However, the server MUST only return
// the following acceptable combinations" (Table 8): PNFS_MDS; PNFS_MDS |
// PNFS_DS; PNFS_DS; NON_PNFS; PNFS_DS | NON_PNFS. So for every one of the
// eight possible requests the reply's role bits are one of those five (in
// particular never zero roles, and never NON_PNFS together with PNFS_MDS).
#[test]
fn cl8_exchange_id_replies_only_with_an_acceptable_role_combination() -> Result<()> {
    let f = Fixture::new()?;
    let (non, mds, ds) = (
        EXCHGID4_FLAG_USE_NON_PNFS,
        EXCHGID4_FLAG_USE_PNFS_MDS,
        EXCHGID4_FLAG_USE_PNFS_DS,
    );
    let acceptable = [mds, mds | ds, ds, non, ds | non];
    for requested in 0..8u32 {
        let (_, flags) = exchange_with(&f, format!("cl8-{requested}").as_bytes(), requested << 16)?;
        let roles = flags & (non | mds | ds);
        assert!(
            acceptable.contains(&roles),
            "requested {requested:#05b}: replied roles {roles:#x}"
        );
    }
    Ok(())
}

// RFC 8881 §13.1 and Table 8: a server that answers pNFS operations with NFS4ERR_NOTSUPP has neither the
// metadata-server nor the data-server role, whatever the client asks for, so
// of Table 8's combinations only EXCHGID4_FLAG_USE_NON_PNFS is true of it
// (PN04).
#[test]
fn exchange_id_claims_no_pnfs_role_however_it_is_asked() -> Result<()> {
    let f = Fixture::new()?;
    let roles = EXCHGID4_FLAG_USE_NON_PNFS | EXCHGID4_FLAG_USE_PNFS_MDS | EXCHGID4_FLAG_USE_PNFS_DS;
    for requested in 0..8u32 {
        let (_, flags) =
            exchange_with(&f, format!("pn04-{requested}").as_bytes(), requested << 16)?;
        assert_eq!(
            flags & roles,
            EXCHGID4_FLAG_USE_NON_PNFS,
            "asked {requested:#05b}"
        );
    }
    Ok(())
}

// 18.35.4 item 1: a co_ownerid with no client record gets "a new shorthand
// client ID" and "the following unconfirmed record is added"; the confirmed
// record of another owner is not among the things that item changes. 18.35.4
// also says an unconfirmed record "is not confirmed within a lease period
// SHOULD be removed", so a flood of unconfirmed owners may be cleaned up, but
// a client ID that has been confirmed keeps its state and its session. After
// 2,000 further owners, the confirmed client's session still serves SEQUENCE
// and its OPEN stateid is still valid.
#[test]
fn cl25_a_flood_of_unconfirmed_owners_leaves_a_confirmed_client_intact() -> Result<()> {
    let f = Fixture::new()?;
    let (session, client) = f.fresh_session(256)?;
    f.export.reclaim_completed(client)?;
    let id = created_item(&f, session, 1)?;
    for n in 0..2000u32 {
        exchange_with(&f, format!("flood-{n}").as_bytes(), 0)?;
    }
    let still = f.steps(session, 2, &[&test_args(&[id])])?;
    assert_eq!(f.run(&still, OK, 2)?, be(&[OP_TEST_STATEID, OK, 1, OK]));
    Ok(())
}

// SEQUENCE alone on `slot`, naming `highest` as sa_highest_slotid.
fn sequence_with_highest(session: [u8; 16], serial: u32, highest: u32) -> Output {
    let mut x = Output::default();
    x.words(&[0, 1, 1, 53]);
    x.0.extend_from_slice(&session);
    x.words(&[serial, 0, highest, 0]);
    x
}

// 15.1.11.3: "The highest_slot argument in a Sequence operation exceeds the
// replier's enforced highest_slotid" is NFS4ERR_BAD_HIGH_SLOT; 2.10.6.1: the
// replier's enforced highest_slotid "SHOULD be no less than the
// highest_slotid the requester indicated", and "the server MAY return
// NFS4ERR_BAD_HIGH_SLOT" only once it has forcibly lowered it. RFC leaves
// the choice, so the allowed outcomes for a highest_slot far above the table
// are success or BAD_HIGH_SLOT, and nothing else; the slot itself is valid, so
// BADSLOT would be wrong. The next sequence on the slot must work either way
// if the first was refused (a refused SEQUENCE does not consume it), or move
// on if it executed.
#[test]
fn sl9_a_highest_slot_above_the_table_is_ok_or_bad_high_slot() -> Result<()> {
    let f = Fixture::new()?;
    let (session, _) = f.fresh_session(256)?;
    let (status, _) = f.outcome(&sequence_with_highest(session, 1, 50))?;
    assert!(status == OK || status == BAD_HIGH_SLOT, "status {status}");
    let next = if status == OK { 2 } else { 1 };
    assert_eq!(f.outcome(&sequence_with_highest(session, next, 0))?.0, OK);
    Ok(())
}

// CREATE_SESSION with `headerpad` and `ird` (an IRD array of one element when
// given) offered on both channels and a back channel of 2 operations and 3
// requests; returns the reply decoded as the two channel_attrs4.
fn offered_attrs(
    f: &Fixture,
    owner: &[u8],
    headerpad: u32,
    ird: Option<u32>,
) -> Result<[[u32; 7]; 2]> {
    let (client, _) = exchange_with(f, owner, 0)?;
    let ird_words: Vec<u32> = ird.map_or(vec![0], |v| vec![1, v]);
    let mut arg = Output::default();
    arg.quad(client);
    arg.words(&[1, 0]);
    for (ops, requests) in [(16, 1), (2, 3)] {
        arg.words(&[headerpad, 8192, 8192, 256, ops, requests]);
        arg.words(&ird_words);
    }
    arg.words(&[0, 0]);
    let mut reply = Output::default();
    f.export
        .create_session(&arg.0, &mut reply, &mut Bindings::default())?;
    let mut x = Input(&reply.0);
    x.take(24)?; // sessionid, sequence, flags
    let mut channels = [[0; 7]; 2];
    for channel in &mut channels {
        for slot in channel.iter_mut().take(6) {
            *slot = x.word()?;
        }
        let count = x.word()?;
        channel[6] = if count == 0 { u32::MAX } else { x.word()? };
    }
    Ok(channels)
}

// 18.36.3: ca_headerpadsize: the server "MAY decrease this value but MUST NOT
// increase it"; ca_rdma_ird: "the server MAY decrease this value, but MUST
// NOT increase it" (an empty array offers none, so none may come back); and
// ca_maxoperations / ca_maxrequests: "For the backchannel, the server MUST NOT
// change the value the client offers." Offers of zero, one, a small and a
// large padding all come back no larger; the back channel is as offered.
#[test]
fn cs26_create_session_never_raises_a_headerpad_or_ird_offer() -> Result<()> {
    let f = Fixture::new()?;
    for (n, (headerpad, ird)) in [(0, None), (1, Some(1)), (64, Some(4)), (4096, None)]
        .into_iter()
        .enumerate()
    {
        let channels = offered_attrs(&f, format!("cs26-{n}").as_bytes(), headerpad, ird)?;
        for (name, c) in ["fore", "back"].into_iter().zip(channels) {
            assert!(c[0] <= headerpad, "{name} headerpad {} > {headerpad}", c[0]);
            match ird {
                None => assert_eq!(c[6], u32::MAX, "{name}: IRD returned though none offered"),
                Some(offered) => {
                    assert!(c[6] == u32::MAX || c[6] <= offered, "{name} IRD {}", c[6])
                }
            }
        }
        assert_eq!(
            (channels[1][4], channels[1][5]),
            (2, 3),
            "back channel counts"
        );
    }
    Ok(())
}

// A fresh client's session offering `response` bytes (and as much reply
// cache) on both channels. 18.36.3 lets the server change the fore channel's
// values, so the limit it GRANTED is returned; None when the offer is
// TOOSMALL (nothing could be carried), which 18.36.3 permits.
fn granted_session(f: &Fixture, response: u32) -> Result<Option<([u8; 16], ClientId, u32)>> {
    let (client, _) = exchange_with(f, &random::<8>()?, 0)?;
    let mut arg = Output::default();
    arg.quad(client);
    arg.words(&[1, 0]);
    for _ in 0..2 {
        arg.words(&[0, 8192, response, response, 16, 1, 0]);
    }
    arg.words(&[0, 0]);
    let mut reply = Output::default();
    match f
        .export
        .create_session(&arg.0, &mut reply, &mut Bindings::default())
    {
        Err(e) if e == TOOSMALL => return Ok(None),
        other => other?,
    }
    let mut x = Input(&reply.0);
    let session = x.fixed()?;
    x.take(12)?;
    x.word()?; // ca_maxrequestsize
    Ok(Some((session, ClientId(client), x.word()?)))
}

// 2.10.6.4: "If a reply exceeds ca_maxresponsesize, the reply will have the
// status NFS4ERR_REP_TOO_BIG. A replier MAY return NFS4ERR_REP_TOO_BIG as the
// status for the first operation (SEQUENCE ...), or it MAY opt to return it
// on a subsequent operation"; and "A server MAY return NFS4ERR_REP_TOO_BIG
// ... on a filehandle-changing operation if the reply would be too large on
// the next operation." So how early the refusal comes is the server's choice,
// but the reply it actually sends can never exceed ca_maxresponsesize, and
// the only status it may give the COMPOUND here is OK or REP_TOO_BIG. A
// SEQUENCE, PUTROOTFH, LOOKUP, OPEN(create), GETFH request is tried against a
// sweep of response limits, with room to spare at the top of the sweep. An
// OPEN that the reply budget refused did not execute: its file does not exist
// (rows SL29, SL31, ST-O33).
#[test]
fn sl29_a_reply_never_exceeds_the_response_limit_and_only_ever_says_rep_too_big() -> Result<()> {
    let f = Fixture::new()?;
    let mut limits: Vec<u32> = (120..=400).step_by(8).collect();
    limits.push(8192);
    let mut tried = 0;
    for offered in limits {
        let Some((session, client, limit)) = granted_session(&f, offered)? else {
            continue;
        };
        tried += 1;
        f.export.reclaim_completed(client)?;
        let name = format!("sl29-{offered}");
        let mut request = open_in(&f, session, 1, CREATE_NULL, name.as_bytes())?;
        request.patch(8, 5)?;
        request.word(OP_GETFH);
        let reply = f.dispatch(&request)?;
        let mut x = Input(&reply.0);
        x.take(28)?;
        let status = x.word()?;
        assert!(
            status == OK || status == REP_TOO_BIG,
            "limit {limit}: compound status {status}"
        );
        // An OPEN that was refused (or never reached) created nothing: its
        // status is REP_TOO_BIG or it is absent from the reply.
        x.opaque(1024)?;
        let results = x.word()?;
        let opened = if results >= 4 {
            x.take(44 + 16)?; // SEQUENCE, PUTROOTFH, LOOKUP results
            x.word()? == OP_OPEN && x.word()? == OK
        } else {
            false
        };
        let exists = f.root.join(&name).exists() || f.root.join("v000").join(&name).exists();
        assert_eq!(exists, opened, "limit {limit}: OPEN reported {opened}");
        assert!(
            reply.0.len() - 4 <= usize::try_from(limit).unwrap_or(usize::MAX),
            "limit {limit}: reply of {} bytes",
            reply.0.len() - 4
        );
        if offered == 8192 {
            assert_eq!(status, OK, "a reply with room is never refused");
        }
    }
    assert!(tried >= 2, "the sweep exercised only {tried} limit(s)");
    Ok(())
}
