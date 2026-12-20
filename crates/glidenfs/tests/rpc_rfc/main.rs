//! Independent RFC tests over a real TCP connection to the in-process server
//! (tests-lin2c lane): RPC authentication errors (RFC 5531) and the OPEN
//! result flags (RFC 8881 §18.16). Every expectation comes from the RFC text
//! quoted at the test, written before the server code was read.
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
