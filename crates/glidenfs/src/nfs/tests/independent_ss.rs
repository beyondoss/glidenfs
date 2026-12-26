//! RFC-derived wire tests for the rows of the session and state audits that no
//! independent test checked (independence pass, round 3). Every expectation is
//! quoted from RFC 8881; where it allows several answers, exactly those are
//! accepted.
use super::principals::who;
use super::volume::{
    ANONYMOUS, BYPASS, Place, close, downgrade, lock_new, open_fh, read, truncate, write,
};
use super::*;
use crate::status::{BAD_SESSION, BAD_STATE, INVAL, ISDIR, LOCKED, OK, ROFS, TOOSMALL};

const OP_DESTROY_SESSION: u32 = 44;
const OP_BIND_CONN_TO_SESSION: u32 = 41;
const WRITE_LT: u32 = 2;
const ACCESS_READ: u32 = 1;
const ACCESS_WRITE: u32 = 2;
const ACCESS_BOTH: u32 = 3;
const DENY_NONE: u32 = 0;
const DENY_READ: u32 = 1;
const DENY_WRITE: u32 = 2;

fn item(f: &Fixture) -> Result<()> {
    fs::write(f.root.join("item"), b"original")?;
    Ok(())
}

// Rows SS12 and SP1.
//= rfc8881.txt#section-18.34.3
//= type=test
//# If SP4_NONE (Section 18.35) state protection is used, any
//# principal, security flavor, or RPCSEC_GSS context MAY be used to
//# invoke the operation.
// 18.34.3 goes on: with SP4_NONE the client need not use
// BIND_CONN_TO_SESSION to associate a connection, and 2.10.8.3
// enforces nothing for SP4_NONE. So a second principal binds the fore channel
// and then, on that associated connection (18.37.3), destroys the session.
#[test]
fn ss12_sp1_under_sp4_none_another_principal_may_bind_and_destroy() -> Result<()> {
    let f = Fixture::new()?;
    let (mut alice, mut bob) = (who("alice"), who("bob"));
    let (_, session) = f.confirmed_as(&mut alice, b"owner")?;
    for direction in [1, 3] {
        let mut arg = Output::default();
        arg.0.extend_from_slice(&session);
        arg.words(&[direction, 0]);
        let (status, _) = f.solo(&mut bob, OP_BIND_CONN_TO_SESSION, &arg)?;
        assert_eq!(status, OK.0, "bind direction {direction}");
    }
    let mut arg = Output::default();
    arg.0.extend_from_slice(&session);
    assert_eq!(f.solo(&mut bob, OP_DESTROY_SESSION, &arg)?.0, OK.0);
    assert_eq!(f.answers(session, 1)?, BAD_SESSION.0);
    Ok(())
}

// Row CS11: whatever ca_maxresponsesize is offered, either CREATE_SESSION is
// refused as too small or the session it creates can carry a reply to the
// smallest request there is, a SEQUENCE alone.
//= rfc8881.txt#section-18.36.3
//= type=test
//# However, if the client selects a value for ca_maxresponsesize such that
//# a replier on a channel could never send a response, the server
//# SHOULD return NFS4ERR_TOOSMALL in the CREATE_SESSION reply.
#[test]
fn cs11_every_response_size_offer_is_toosmall_or_carries_a_reply() -> Result<()> {
    let f = Fixture::new()?;
    let mut created = 0;
    for offered in (0..=400).step_by(4).chain([8192]) {
        let mut arg = Output::default();
        arg.quad(1);
        arg.opaque(&random::<8>()?)?;
        arg.words(&[0, 0, 0]);
        let mut reply = Output::default();
        f.export.exchange(&arg.0, &mut reply)?;
        let client = Input(&reply.0).quad()?;
        let mut arg = Output::default();
        arg.quad(client);
        arg.words(&[1, 0]);
        for _ in 0..2 {
            arg.words(&[0, 8192, offered, offered, 16, 1, 0]);
        }
        arg.words(&[0, 0]);
        let mut reply = Output::default();
        let outcome = f
            .export
            .create_session(&arg.0, &mut reply, &mut Bindings::default());
        match outcome {
            Err(e) if e == TOOSMALL => {
                assert_ne!(offered, 8192, "8 KiB carries any session reply");
                continue;
            }
            other => other?,
        }
        created += 1;
        let session: [u8; 16] = Input(&reply.0).fixed()?;
        assert_eq!(f.answers(session, 1)?, OK.0, "offered {offered}");
    }
    assert!(created > 0);
    Ok(())
}

// Row DS9. A request naming a destroyed session is for an unknown session; a
// retry of one that ran before the destroy may get the error or its reply.
//= rfc8881.txt#section-18.37.3
//= type=test
//# *  Because the session and its reply cache are destroyed, a client
//# that retries the request may receive an error in reply to the
//# retry, even though the original request was successful.
#[test]
fn ds9_a_destroyed_session_is_badsession() -> Result<()> {
    let f = Fixture::new()?;
    let mut alice = who("alice");
    let (_, session) = f.confirmed_as(&mut alice, b"owner")?;
    assert_eq!(f.answers(session, 1)?, OK.0);
    assert_eq!(f.destroy_session_as(&mut alice, session)?, OK.0);
    assert_eq!(f.answers(session, 2)?, BAD_SESSION.0, "a new request");
    let retry = f.answers(session, 1)?;
    assert!(retry == BAD_SESSION.0 || retry == OK.0, "retry: {retry}");
    assert_eq!(
        f.destroy_session_as(&mut alice, session)?,
        BAD_SESSION.0,
        "destroyed twice"
    );
    Ok(())
}

// sr_status_flags of a SEQUENCE alone.
fn status_flags(f: &Fixture, session: [u8; 16], serial: u32) -> Result<u32> {
    let out = f.dispatch(&f.steps(session, serial, &[])?)?;
    let mut x = Input(&out.0);
    x.take(28)?;
    assert_eq!(x.word()?, OK.0);
    x.opaque(1024)?;
    // count, opcode, status, sessionid, sequence, slot, highest, target
    x.take(12 + 16 + 16)?;
    Ok(x.word()?)
}

// Rows SQ18 and SQ21. This server holds no GSS callback context for an
// AUTH_SYS client, has revoked nothing, never migrates a file system and has
// no pNFS devices, so none of the bits that report those may be set:
// CB_GSS_CONTEXTS_EXPIRING/EXPIRED (0x2, 0x4), the four state-revoked bits
// (0x8 to 0x40), LEASE_MOVED (0x80), BACKCHANNEL_FAULT (0x400),
// DEVID_CHANGED (0x800) and DEVID_DELETED (0x1000).
//= rfc8881.txt#section-18.46.3
//= type=test
//# When set, indicates that all GSS contexts or RPCSEC_GSS handles
//# assigned to the session's backchannel will expire within a period
//# equal to the lease time.  This bit remains set on all SEQUENCE
//# replies until at least one of the following are true:
#[test]
fn sq18_sq21_a_healthy_session_reports_no_condition_that_cannot_exist() -> Result<()> {
    const ABSENT: u32 = 0x1CFE;
    let f = Fixture::new()?;
    let (session, client) = f.fresh_session(256)?;
    let before = status_flags(&f, session, 1)?;
    assert_eq!(before & ABSENT, 0, "before RECLAIM_COMPLETE: {before:#x}");
    f.export.reclaim_completed(client)?;
    let after = status_flags(&f, session, 2)?;
    assert_eq!(after & ABSENT, 0, "after RECLAIM_COMPLETE: {after:#x}");
    Ok(())
}

// Rows ST-S03, ST-C10 and ST-D09: an open stateid used with the pseudo-root or
// the export root as the current filehandle. The filehandle is not the
// stateid's (8.2.4), so BAD_STATEID; where the operation's valid errors
// (15.2) also name an error for a directory or a read-only file system, that
// is allowed too. The refusals leave the open as it was.
//= rfc8881.txt#section-8.2.4
//= type=test
//# *  If the selected table entry does not match the current
//# filehandle, return NFS4ERR_BAD_STATEID.
#[test]
fn st_s03_c10_d09_a_stateid_with_a_directory_filehandle_is_refused() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let mut p = f.caller(true)?;
    let opened = f.on(&mut p, b"item", &open_fh(ACCESS_BOTH, DENY_NONE, b"o")?)?;
    assert_eq!(opened.status, OK.0);
    let id = opened.stateid()?;
    let cases = [
        ("CLOSE", close(id), vec![BAD_STATE.0]),
        (
            "OPEN_DOWNGRADE",
            downgrade(id, ACCESS_BOTH, DENY_NONE),
            vec![BAD_STATE.0, ROFS.0],
        ),
        ("READ", read(id, 0, 1), vec![BAD_STATE.0, ISDIR.0]),
        (
            "WRITE",
            write(id, 0, 0, b"z")?,
            vec![BAD_STATE.0, ISDIR.0, ROFS.0],
        ),
    ];
    for place in [Place::Pseudo, Place::Root] {
        for (name, op, allowed) in &cases {
            let got = f.at(&mut p, place, op)?.status;
            assert!(allowed.contains(&got), "{name}: {got}");
        }
    }
    assert_eq!(f.on(&mut p, b"item", &close(id))?.status, OK.0);
    Ok(())
}

// Rows ST-S14 and ST-H08. READ with the all-ones bypass stateid MAY be granted
// despite a deny mode; WRITE and SETATTR with it are treated as anonymous, so
// an open denying writes refuses them (LOCKED).
#[test]
fn st_s14_h08_bypass_may_read_past_a_deny_but_never_write() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut holder, mut other) = (f.caller(true)?, f.caller(true)?);
    let free = f.on(&mut other, b"item", &read(BYPASS, 0, 4))?.status;
    assert_eq!(free, OK.0, "nothing is denied");
    let held = f.on(
        &mut holder,
        b"item",
        &open_fh(ACCESS_BOTH, DENY_READ | DENY_WRITE, b"o")?,
    )?;
    assert_eq!(held.status, OK.0);
    //= rfc8881.txt#section-8.2.3
    //= type=test
    //# When used in
    //# READ, the server MAY grant access, even if access would normally
    //# be denied to READ operations.
    let got = f.on(&mut other, b"item", &read(BYPASS, 0, 4))?.status;
    assert!(got == OK.0 || got == LOCKED.0, "bypass READ: {got}");
    let got = f.on(&mut other, b"item", &read(ANONYMOUS, 0, 4))?.status;
    assert_eq!(got, LOCKED.0, "anonymous READ");
    //= rfc8881.txt#section-8.2.3
    //= type=test
    //# *  When "other" and "seqid" are both all ones, the stateid is a
    //# special READ bypass stateid.  When this value is used in WRITE or
    //# SETATTR, it is treated like the anonymous value.  When used in
    //# READ, the server MAY grant access, even if access would normally
    //# be denied to READ operations.  This stateid MUST NOT be used on
    for (name, op) in [
        ("WRITE", write(BYPASS, 0, 0, b"zz")?),
        ("SETATTR", truncate(BYPASS, 0)?),
    ] {
        let got = f.on(&mut other, b"item", &op)?.status;
        assert_eq!(got, LOCKED.0, "bypass {name}");
    }
    assert_eq!(fs::read(f.root.join("item"))?, b"original");
    Ok(())
}

// Row ST-S28: the client's choice among its stateids is a rule for the client;
// the server takes either the open or the lock stateid while both are held.
//= rfc8881.txt#section-8.2.5
//= type=test
//# The server however should not try to enforce these ordering rules and
//# should use whatever information is available to properly process I/O
//# requests.  In particular, when a client has a delegation for a given
//# file, it SHOULD take note of this fact in processing a request, even
//# if it is sent with a special stateid.
#[test]
fn st_s28_io_is_accepted_with_the_open_stateid_while_a_lock_stateid_is_held() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let mut p = f.caller(true)?;
    let open = f.on(&mut p, b"item", &open_fh(ACCESS_BOTH, DENY_NONE, b"o")?)?;
    assert_eq!(open.status, OK.0);
    let open = open.stateid()?;
    let lock = f.on(
        &mut p,
        b"item",
        &lock_new(open, b"locker", WRITE_LT, 0, 0, 4)?,
    )?;
    assert_eq!(lock.status, OK.0);
    for (name, id) in [("open", open), ("lock", lock.stateid()?)] {
        let got = f.on(&mut p, b"item", &read(id, 0, 4))?.status;
        assert_eq!(got, OK.0, "READ with the {name} stateid");
        let got = f.on(&mut p, b"item", &write(id, 0, 0, b"zz")?)?.status;
        assert_eq!(got, OK.0, "WRITE with the {name} stateid");
    }
    Ok(())
}

// Rows ST-D03 and ST-D04: an access or deny value that no subset of the
// owner's OPENs on the file adds up to is INVAL. The owner holds (READ, NONE)
// and (READ, deny WRITE). Downgrades that take access and deny from different
// OPENs are not tried: the two bullets can be read separately or together.
//= rfc8881.txt#section-18.18.3
//= type=test
//# * The bits in share_deny SHOULD equal the union of the share_deny
//# bits specified for some subset of the OPENs in effect for the
//# current open-owner on the current file.
#[test]
fn st_d03_d04_downgrade_only_to_bits_some_open_asked_for() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let mut p = f.caller(true)?;
    let mut id = [0; 4];
    for deny in [DENY_NONE, DENY_WRITE] {
        let reply = f.on(&mut p, b"item", &open_fh(ACCESS_READ, deny, b"o")?)?;
        assert_eq!(reply.status, OK.0, "OPEN deny {deny}");
        id = reply.stateid()?;
    }
    for (access, deny) in [
        (ACCESS_WRITE, DENY_NONE),
        (ACCESS_BOTH, DENY_WRITE),
        (ACCESS_READ, DENY_READ),
        (ACCESS_READ, DENY_READ | DENY_WRITE),
    ] {
        let got = f.on(&mut p, b"item", &downgrade(id, access, deny))?.status;
        assert_eq!(got, INVAL.0, "access {access} deny {deny}");
    }
    let got = f.on(&mut p, b"item", &downgrade(id, ACCESS_READ, DENY_NONE))?;
    assert_eq!(got.status, OK.0, "the first OPEN alone");
    Ok(())
}

// Row ST-O21. The text says a client sends one of the five want values and
// names no error for another one, so the server may refuse it (INVAL) or take
// it as no preference; a bit outside both the want field and the access field
// is not a valid access value.
//= rfc8881.txt#section-18.16.3
//= type=test
//# Otherwise, the client is neither indicating a desire nor a non-desire
//# for a delegation, and the server MAY or MAY not return a delegation
//# in the OPEN response.
#[test]
fn st_o21_an_unnamed_want_value_is_inval_or_no_preference() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    for want in [0x600, 0x700, 0xF00] {
        let mut p = f.caller(true)?;
        let open = open_fh(ACCESS_READ | want, DENY_NONE, b"o")?;
        let got = f.on(&mut p, b"item", &open)?.status;
        assert!(got == OK.0 || got == INVAL.0, "want {want:#x}: {got}");
    }
    let mut p = f.caller(true)?;
    let open = open_fh(ACCESS_READ | 0x40000, DENY_NONE, b"o")?;
    assert_eq!(f.on(&mut p, b"item", &open)?.status, INVAL.0);
    Ok(())
}
