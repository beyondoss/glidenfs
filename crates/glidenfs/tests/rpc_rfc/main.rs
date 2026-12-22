//! Independent RFC tests over a real TCP connection to the in-process server
//! (tests-lin2c lane): RPC authentication errors (RFC 5531) and the OPEN
//! result flags (RFC 8881 §18.16). Every expectation comes from the RFC text
//! quoted at the test, written before the server code was read.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![allow(
    missing_docs,
    dead_code,
    clippy::indexing_slicing,
    reason = "test client over the shared wire helpers"
)]

#[path = "../properties/wire.rs"]
mod wire;

use wire::{Client, Conn, Dec, Enc, Res, fail, nfs};

/// RFC 5531 §9: reply_stat MSG_DENIED, reject_stat AUTH_ERROR, auth_stat.
const MSG_DENIED: u32 = 1;
const AUTH_ERROR: u32 = 1;
const AUTH_BADCRED: u32 = 1;
const AUTH_REJECTEDCRED: u32 = 2;
const AUTH_TOOWEAK: u32 = 5;
/// RFC 8881 §18.16.1: result flags of OPEN.
const OPEN4_RESULT_MAY_NOTIFY_LOCK: u32 = 0x20;

// RFC 5531 §9 (Authentication Errors): "AUTH_BADCRED = 1, // bogus
// credentials (seal broken)", "AUTH_REJECTEDCRED = 2, // client should begin
// new session", "AUTH_TOOWEAK = 5, // rejected for security reasons"; a call
// whose credential the server cannot accept is answered MSG_DENIED with
// reject_stat AUTH_ERROR carrying one of those, and the connection still
// serves the next call. A flavor number nobody defined (77) is one the server
// cannot accept.
#[test]
fn rc_20_an_unsupported_credential_flavor_is_denied_with_auth_error() -> Res<()> {
    let mut conn = Conn::open()?;
    for flavor in [77u32, 0x7fff_fff0] {
        let xid = conn.next_xid();
        let mut call = Enc::default();
        call.words(&[xid, 0, 2, 100003, 4, 1, flavor, 0, 0, 0]);
        call.opaque(b"").words(&[0, 0]); // empty tag, minorversion 0, no ops
        conn.send(&call.0)?;
        let reply = conn.recv()?.ok_or("closed instead of a denial")?;
        let mut d = Dec(&reply);
        assert_eq!(d.word()?, xid, "xid");
        assert_eq!(d.word()?, 1, "REPLY");
        assert_eq!(d.word()?, MSG_DENIED, "flavor {flavor}");
        assert_eq!(d.word()?, AUTH_ERROR, "flavor {flavor}");
        let why = d.word()?;
        assert!(
            [AUTH_BADCRED, AUTH_REJECTEDCRED, AUTH_TOOWEAK].contains(&why),
            "auth_stat {why}"
        );
    }
    // The connection survives: NULL (procedure 0) on AUTH_NONE still answers.
    let xid = conn.next_xid();
    let mut null = Enc::default();
    null.words(&[xid, 0, 2, 100003, 4, 0, 0, 0, 0, 0]);
    conn.send(&null.0)?;
    let reply = conn.recv()?.ok_or("closed after the denials")?;
    assert_eq!(Dec(&reply).word()?, xid);
    Ok(())
}

// RFC 8881 §20.11.3: "If the server supports this callback for a given file,
// it MUST set the OPEN4_RESULT_MAY_NOTIFY_LOCK flag when responding to
// successful opens for that file." and §18.16.3: the flag "indicates that the
// server may attempt to use CB_NOTIFY_LOCK". A callback needs a back channel
// (§2.10.3.1: "the server ... uses the callback path"); a client whose
// session has no connection bound for callbacks cannot receive one, so the
// flag is not set for its opens, and the other defined result flags (§18.16.1:
// CONFIRM 2, LOCKTYPE_POSIX 4, PRESERVE_UNLINKED 8, MAY_NOTIFY_LOCK 0x20) are
// the only bits that appear.
#[test]
fn cb_22_open_does_not_promise_cb_notify_lock_to_a_client_without_a_callback_path() -> Res<()> {
    let mut c = Client::new(4)?;
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(&c.dir);
    ops.words(&[nfs::OPEN, 0, 3, 0]).quad(c.clientid);
    ops.opaque(b"cb22-owner");
    ops.words(&[1, 0, 2, 0, 2, 4, 0o600]);
    ops.word(0).opaque(b"f");
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(nfs::OPEN)?;
    d.stateid()?;
    d.take(20)?; // change_info4
    let flags = d.word()?;
    if flags & !(2 | 4 | 8 | OPEN4_RESULT_MAY_NOTIFY_LOCK) != 0 {
        return fail(format!("undefined OPEN result flags {flags:#x}"));
    }
    assert_eq!(
        flags & OPEN4_RESULT_MAY_NOTIFY_LOCK,
        0,
        "MAY_NOTIFY_LOCK promised with no callback path"
    );
    Ok(())
}

/// A call record with a hand-built credential of `flavor` carrying `body`,
/// an AUTH_NONE verifier, and `args` after the header.
fn call_with_cred(xid: u32, proc_: u32, flavor: u32, body: &[u8], args: &[u8]) -> Vec<u8> {
    let mut call = Enc::default();
    call.words(&[xid, 0, 2, 100003, 4, proc_, flavor])
        .opaque(body)
        .words(&[0, 0]);
    call.0.extend_from_slice(args);
    call.0
}

/// One call, the reply record and its (reply_stat, then accept_stat or
/// reject details) words after the xid.
fn answer(conn: &mut Conn, proc_: u32, flavor: u32, body: &[u8], args: &[u8]) -> Res<Vec<u32>> {
    let xid = conn.next_xid();
    conn.send(&call_with_cred(xid, proc_, flavor, body, args))?;
    let reply = conn.recv()?.ok_or("closed instead of a reply")?;
    let mut d = Dec(&reply);
    assert_eq!(d.word()?, xid, "xid");
    assert_eq!(d.word()?, 1, "REPLY");
    let mut words = vec![d.word()?];
    while let Ok(w) = d.word() {
        words.push(w);
    }
    Ok(words)
}

// verify/protocol.md ("Full identity and authorization"): the fixture
// "allows AUTH_NONE only for NULL"; RFC 5531 §9: a credential the server
// cannot accept is "AUTH_BADCRED = 1, // bogus credentials" or
// "AUTH_TOOWEAK = 5, // rejected for security reasons", answered MSG_DENIED
// with AUTH_ERROR. So AUTH_NONE with an empty body on procedure 0 is accepted
// (reply_stat MSG_ACCEPTED 0, verifier AUTH_NONE of length 0, accept_stat
// SUCCESS 0), while AUTH_NONE on COMPOUND (procedure 1), or on NULL with a
// body, is denied.
#[test]
fn rc_21_auth_none_is_accepted_for_an_empty_null_only() -> Res<()> {
    let mut conn = Conn::open()?;
    assert_eq!(
        answer(&mut conn, 0, 0, b"", b"")?,
        [0, 0, 0, 0],
        "NULL on AUTH_NONE"
    );
    let compound = {
        let mut a = Enc::default();
        a.opaque(b"").words(&[1, 0]);
        a.0
    };
    for (what, proc_, body, args) in [
        ("COMPOUND on AUTH_NONE", 1, &b""[..], &compound[..]),
        ("NULL on AUTH_NONE with a body", 0, &[0u8; 4][..], &[][..]),
    ] {
        let words = answer(&mut conn, proc_, 0, body, args)?;
        assert_eq!(&words[..2], [MSG_DENIED, AUTH_ERROR], "{what}");
        assert!(
            [AUTH_BADCRED, AUTH_REJECTEDCRED, AUTH_TOOWEAK].contains(&words[2]),
            "{what}: auth_stat {}",
            words[2]
        );
    }
    Ok(())
}

// RFC 5531 Appendix A (authsys_parms): "unsigned int gids<16>;", at most
// sixteen supplemental groups, and §8.2 repeats that bound. A credential with
// sixteen is valid and its NULL call succeeds; one with seventeen cannot be
// decoded, so the call is not accepted as SUCCESS.
#[test]
fn rc_22_auth_sys_takes_sixteen_gids_and_refuses_seventeen() -> Res<()> {
    let mut conn = Conn::open()?;
    for (count, ok) in [(16u32, true), (17, false)] {
        let mut cred = Enc::default();
        cred.word(0).opaque(b"m").words(&[1000, 1000, count]);
        for gid in 0..count {
            cred.word(gid);
        }
        let xid = conn.next_xid();
        conn.send(&call_with_cred(xid, 0, 1, &cred.0, b""))?;
        // reply: xid, REPLY, MSG_ACCEPTED, verifier flavor, length, accept_stat.
        let success = conn.recv()?.is_some_and(|r| {
            r.get(..24) == Some(&[xid, 1, 0, 0, 0, 0].map(u32::to_be_bytes).concat()[..])
        });
        assert_eq!(success, ok, "AUTH_SYS with {count} gids");
    }
    Ok(())
}

// RFC 5531 §10.1 / Appendix A: the verifier accompanying an AUTH_NONE or
// AUTH_SYS credential "should have AUTH_NONE flavor value"; a verifier of any
// other flavor cannot be checked by a server that implements no such flavor,
// and §9 names the refusal: "AUTH_BADVERF = 3, /* bad verifier (seal broken) */"
// (or AUTH_TOOWEAK "rejected for security reasons"), answered MSG_DENIED with
// AUTH_ERROR. A NULL call whose verifier is AUTH_DH (3) with an empty body is
// denied; the same call with an AUTH_NONE verifier is accepted.
#[test]
fn rc_23_a_verifier_that_is_not_auth_none_is_denied() -> Res<()> {
    const AUTH_DH: u32 = 3;
    const AUTH_BADVERF: u32 = 3;
    let mut conn = Conn::open()?;
    for (verifier, accepted) in [(0, true), (AUTH_DH, false)] {
        let xid = conn.next_xid();
        let mut call = Enc::default();
        call.words(&[xid, 0, 2, 100_003, 4, 0, 0])
            .opaque(b"")
            .words(&[verifier, 0]);
        conn.send(&call.0)?;
        let reply = conn.recv()?.ok_or("closed instead of a reply")?;
        let mut d = Dec(&reply);
        assert_eq!((d.word()?, d.word()?), (xid, 1), "xid and REPLY");
        let stat = d.word()?;
        if accepted {
            assert_eq!(stat, 0, "verifier AUTH_NONE");
        } else {
            assert_eq!(stat, MSG_DENIED, "verifier {verifier}");
            assert_eq!(d.word()?, AUTH_ERROR);
            let why = d.word()?;
            assert!(
                [AUTH_BADVERF, AUTH_TOOWEAK].contains(&why),
                "auth_stat {why}"
            );
        }
    }
    Ok(())
}
