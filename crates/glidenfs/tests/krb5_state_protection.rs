//! SP4_MACH_CRED over a real Kerberos listener and a real RPCSEC_GSS client
//! (RFC 8881 18.35.3, 18.37.3; rows CL10 and SP2). Run under
//! `verify/kerberos.sh`; without the realm the listener never starts and the
//! tests fail. Bob, the second member of the grant, is a child process with
//! his own credential cache.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "krb5i")]

mod support;

use std::{
    io::{Error, Result},
    sync::atomic::Ordering,
    time::Duration,
};
use support::{
    BOTH, Controlled, STOP, Signed, eventually, free_port, fresh_root, serial, start_granting,
};

const EXCHANGE_ID: u32 = 42;
const CREATE_SESSION: u32 = 43;
const DESTROY_SESSION: u32 = 44;
const BIND_CONN_TO_SESSION: u32 = 41;
const DELEGPURGE: u32 = 7;
const OPEN: u32 = 18;
const PUTROOTFH: u32 = 24;
const SEQUENCE: u32 = 53;
const SEQ_FALSE_RETRY: u32 = 10076;
const SP4_NONE: u32 = 0;
const SP4_MACH_CRED: u32 = 1;
const BAD_SESSION: u32 = 10052;
const WRONG_CRED: u32 = 10082;
const CONN_NOT_BOUND_TO_SESSION: u32 = 10055;
const CDFC4_FORE_OR_BOTH: u32 = 3;

/// A two-word bitmap4 holding operations `ops` (all below 64), with its length.
fn bitmap(ops: &[u32]) -> [u32; 3] {
    let word = |n| {
        ops.iter()
            .filter(|&op| op / 32 == n)
            .fold(0, |bits, op| bits | 1 << (op % 32))
    };
    [2, word(0), word(1)]
}

/// EXCHANGE_ID for `owner` (RFC 8881 18.35.1) with `protect` as spa_how and
/// the operation sets of an SP4_MACH_CRED offer.
fn exchange_args(owner: &[u8], protect: u32, enforce: &[u32]) -> Vec<u32> {
    let mut args = vec![0, 1, u32::try_from(owner.len()).unwrap_or(0)];
    let mut padded = owner.to_vec();
    padded.resize(owner.len().next_multiple_of(4), 0);
    args.extend(
        padded
            .chunks_exact(4)
            .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes)),
    );
    args.extend([0, protect]);
    if protect == SP4_MACH_CRED {
        args.extend(bitmap(enforce));
        args.extend(bitmap(&[]));
    }
    args.push(0); // no implementation id
    args
}

fn create_args(client: [u32; 2], sequence: u32) -> Vec<u32> {
    let mut args = client.to_vec();
    args.extend([sequence, 0]);
    for _ in 0..2 {
        // ca_maxoperations 3: SEQUENCE and two more.
        args.extend([0, 8192, 8192, 1024, 3, 4, 0]);
    }
    args.extend([0, 1, 0]); // no callback program, one AUTH_NONE parameter
    args
}

/// What `client` established for `owner`: the EXCHANGE_ID result after the
/// status, and the session id CREATE_SESSION returned.
fn establish(
    client: &mut Signed,
    seq: u32,
    owner: &[u8],
    protect: u32,
    enforce: &[u32],
) -> Result<(Vec<u32>, [u32; 4])> {
    let (status, result) =
        client.compound_one(seq, EXCHANGE_ID, &exchange_args(owner, protect, enforce))?;
    assert_eq!(status, 0, "EXCHANGE_ID with spa_how {protect}");
    let (&hi, &lo, &sequence) = match result.as_slice() {
        [hi, lo, sequence, ..] => (hi, lo, sequence),
        _ => return Err(Error::other("short EXCHANGE_ID result")),
    };
    let (status, created) =
        client.compound_one(seq + 1, CREATE_SESSION, &create_args([hi, lo], sequence))?;
    assert_eq!(status, 0, "CREATE_SESSION");
    match created.as_slice() {
        [a, b, c, d, ..] => Ok((result, [*a, *b, *c, *d])),
        _ => Err(Error::other("short CREATE_SESSION result")),
    }
}

/// The child half of the next test: as the principal in its credential cache,
/// bind to and destroy the session of another principal, and print both statuses.
#[test]
fn child_binds_and_destroys_another_principals_session() -> Result<()> {
    let (Ok(port), Ok(session)) = (
        std::env::var("GLIDENFS_CHILD_PORT"),
        std::env::var("GLIDENFS_CHILD_SESSION"),
    ) else {
        return Ok(()); // run alone, nothing to do: the parent test starts this one
    };
    let id: Vec<u32> = session
        .split(',')
        .map(|w| w.parse().map_err(Error::other))
        .collect::<Result<_>>()?;
    let mut bob = Signed::connect(port.parse().map_err(Error::other)?)?;
    let mut bind = id.clone();
    bind.extend([CDFC4_FORE_OR_BOTH, 0]);
    let (bound, _) = bob.compound_one(3, BIND_CONN_TO_SESSION, &bind)?;
    let (destroyed, _) = bob.compound_one(4, DESTROY_SESSION, &id)?;
    println!("RESULT bind={bound} destroy={destroyed}");
    Ok(())
}

/// Bob, as a child process, binds to and destroys alice's session.
fn bob_acts_on(port: u16, session: [u32; 4]) -> Result<(u32, u32)> {
    let ccache =
        std::env::var("GLIDENFS_BOB_CCACHE").map_err(|e| Error::other(format!("bob: {e}")))?;
    let ids: Vec<String> = session.iter().map(u32::to_string).collect();
    let out = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "child_binds_and_destroys_another_principals_session",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("KRB5CCNAME", ccache)
        .env("GLIDENFS_CHILD_PORT", port.to_string())
        .env("GLIDENFS_CHILD_SESSION", ids.join(","))
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .find_map(|l| l.split_once("RESULT ").map(|(_, r)| r))
        .ok_or_else(|| Error::other(format!("no result from bob: {text}")))?;
    let field = |name: &str| -> Result<u32> {
        line.split(' ')
            .find_map(|f| f.strip_prefix(name))
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| Error::other(format!("no {name} in {line}")))
    };
    Ok((field("bind=")?, field("destroy=")?))
}

/// RFC 8881 18.35.3: "The server MUST note the principal the EXCHANGE_ID
/// operation was sent with, and the GSS mechanism used. These notes
/// collectively comprise the machine credential", and the EXCHANGE_ID row of
/// 15.2 has no NFS4ERR_NOTSUPP, so the offer on an integrity export succeeds.
/// The result `spo_must_enforce` "MUST include the operations the client
/// requested from that set" { EXCHANGE_ID, CREATE_SESSION, DELEGPURGE,
/// DESTROY_SESSION, BIND_CONN_TO_SESSION, DESTROY_CLIENTID }; it "MAY be
/// different" for others, and this server enforces none of the others.
/// 18.37.3: "if SP4_MACH_CRED state protection was specified when the client
/// ID was created, the RPCSEC_GSS principal that created the session MUST be
/// the one that destroys the session". 18.35.3 and 2.10.5: where
/// BIND_CONN_TO_SESSION is enforced, another principal's connection is not
/// bound. A client that chose SP4_NONE has no such restriction ("any
/// principal ... MAY be used", 18.34.3), the control that shows the difference.
#[test]
fn a_machine_credential_offer_is_accepted_noted_and_enforced() -> Result<()> {
    let _turn = serial();
    let port = free_port()?;
    let server = start_granting("krb5-machine-cred", &[port], BOTH)?;
    let work = || -> Result<()> {
        let mut alice = eventually(port, Duration::from_secs(10))?;
        // (owner, spa_how, requested must_enforce, bob's BIND, bob's DESTROY)
        type Case = (&'static [u8], u32, &'static [u32], u32, u32);
        let cases: [Case; 3] = [
            // OPEN is outside the set and is not promised in the result.
            (
                b"enforce-bind",
                SP4_MACH_CRED,
                &[BIND_CONN_TO_SESSION, OPEN],
                BAD_SESSION,
                CONN_NOT_BOUND_TO_SESSION,
            ),
            (
                b"enforce-destroy",
                SP4_MACH_CRED,
                // DELEGPURGE (operation 7) is in the first bitmap word, DESTROY_SESSION in the second.
                &[DELEGPURGE, DESTROY_SESSION],
                0,
                WRONG_CRED,
            ),
            (b"none", SP4_NONE, &[], 0, 0),
        ];
        for (n, (owner, protect, enforce, bind, destroy)) in cases.into_iter().enumerate() {
            let seq = 3 + 2 * u32::try_from(n).map_err(Error::other)?;
            let (result, session) = establish(&mut alice, seq, owner, protect, enforce)?;
            // Skip clientid, sequenceid and eir_flags: the state protection follows.
            let protection = result.get(4..).unwrap_or_default();
            if protect == SP4_MACH_CRED {
                let promised: Vec<u32> = enforce.iter().copied().filter(|&op| op != OPEN).collect();
                let mut want = vec![SP4_MACH_CRED];
                want.extend(bitmap(&promised));
                want.extend([0]); // an empty spo_must_allow
                assert_eq!(protection.get(..want.len()), Some(&want[..]), "{owner:?}");
            } else {
                assert_eq!(protection.first(), Some(&SP4_NONE), "{owner:?}");
            }
            let (got_bind, got_destroy) = bob_acts_on(port, session)?;
            assert_eq!((got_bind, got_destroy), (bind, destroy), "{owner:?}");
            // The machine credential is not locked out of its own session.
            if destroy != 0 {
                let id = session.to_vec();
                let (status, _) = alice.compound_one(seq + 10, DESTROY_SESSION, &id)?;
                assert_eq!(
                    status, 0,
                    "{owner:?}: the principal that created it destroys it"
                );
            }
        }
        Ok(())
    };
    let result = work();
    STOP.store(true, Ordering::Release);
    server
        .join()
        .map_err(|_| Error::other("server thread panicked"))??;
    result
}

/// SEQUENCE (slot 0, ID 1, caching) then PUTROOTFH on `session`: the request
/// both principals send in the next test, word for word.
fn slot_request(session: &[u32]) -> Vec<u32> {
    let mut ops = vec![SEQUENCE];
    ops.extend(session);
    ops.extend([1, 0, 0, 1, PUTROOTFH]);
    ops
}

/// The child half of the next test: as the principal in its credential cache,
/// retry the request alice's session cached, and print the status.
#[test]
fn child_retries_another_principals_request() -> Result<()> {
    let (Ok(port), Ok(session)) = (
        std::env::var("GLIDENFS_CHILD_PORT"),
        std::env::var("GLIDENFS_CHILD_SESSION"),
    ) else {
        return Ok(()); // run alone, nothing to do: the parent test starts this one
    };
    let id: Vec<u32> = session
        .split(',')
        .map(|w| w.parse().map_err(Error::other))
        .collect::<Result<_>>()?;
    let mut bob = Signed::connect(port.parse().map_err(Error::other)?)?;
    let (status, results) = bob.compound_ops(3, 2, &slot_request(&id))?;
    println!("RESULT status={status} results={results:?}");
    Ok(())
}

/// RFC 8881 2.10.6.1.3.1 (row SL22, SL23): "If the replier determines the
/// users are different between the original request and a retry, then the
/// replier MUST return NFS4ERR_SEQ_FALSE_RETRY." Alice runs slot 0, ID 1 on
/// a session that chose SP4_NONE, so bob may use it (18.34.3: "any principal
/// ... MAY be used"). Bob, a child process with his own credential cache,
/// sends the identical request. He gets the error from SEQUENCE, not a word of
/// alice's cached reply, and alice's own retry still returns it.
#[test]
fn a_retry_by_another_principal_is_a_false_retry() -> Result<()> {
    let _turn = serial();
    let port = free_port()?;
    let server = start_granting("krb5-false-retry", &[port], BOTH)?;
    let work = || -> Result<()> {
        let mut alice = eventually(port, Duration::from_secs(10))?;
        let (_, session) = establish(&mut alice, 3, b"false-retry", SP4_NONE, &[])?;
        let ops = slot_request(&session);
        let (status, original) = alice.compound_ops(5, 2, &ops)?;
        assert_eq!(status, 0, "alice's request");
        let ccache =
            std::env::var("GLIDENFS_BOB_CCACHE").map_err(|e| Error::other(format!("bob: {e}")))?;
        let ids: Vec<String> = session.iter().map(u32::to_string).collect();
        let out = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "child_retries_another_principals_request",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("KRB5CCNAME", ccache)
            .env("GLIDENFS_CHILD_PORT", port.to_string())
            .env("GLIDENFS_CHILD_SESSION", ids.join(","))
            .output()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text
            .lines()
            .find_map(|l| l.split_once("RESULT ").map(|(_, r)| r))
            .ok_or_else(|| Error::other(format!("no result from bob: {text}")))?;
        let want = format!("status={SEQ_FALSE_RETRY} results=[1, {SEQUENCE}, {SEQ_FALSE_RETRY}]");
        assert_eq!(line, want, "bob's retry of alice's request");
        let (status, again) = alice.compound_ops(6, 2, &ops)?;
        assert_eq!((status, again), (0, original), "alice's own retry");
        Ok(())
    };
    let result = work();
    STOP.store(true, Ordering::Release);
    server
        .join()
        .map_err(|_| Error::other("server thread panicked"))??;
    result
}

const WRONGSEC: u32 = 10016;

// RFC 8881 section 2.6.3.1.1.1 and 15.1.6: an operation that sets the current
// filehandle under a security service the export does not accept fails with
// NFS4ERR_WRONGSEC; under an accepted one it does not. `--krb5-services` names
// the accepted set (RFC 2203 section 5: krb5i is integrity). The context is
// made either way: the service is judged per call. PUTROOTFH follows a
// SEQUENCE that the established session admits, and GETFH follows it.
#[test]
fn a_service_the_listener_does_not_accept_gets_wrongsec_on_the_filehandle() -> Result<()> {
    for (list, refused) in [("krb5p", true), ("krb5i", false)] {
        let port = free_port()?;
        let _server = Controlled::start_with(
            &["--krb5-services", list],
            &[(port, fresh_root("wrongsec")?)],
        )?;
        let mut client = eventually(port, Duration::from_secs(10))?;
        let (_, session) = establish(&mut client, 3, b"wrongsec-owner", SP4_NONE, &[])?;
        let mut ops = vec![SEQUENCE];
        ops.extend(session);
        // 10 is GETFH. A put with nothing after it is never refused (RFC 8881
        // §2.6.3.1.1.6); before any other operation it is (§2.6.3.1.1.7).
        ops.extend([1, 0, 0, 0, PUTROOTFH, 10]);
        let (status, rest) = client.compound_ops(5, 3, &ops)?;
        // Results: count, then SEQUENCE (op, status, nine result words), then
        // PUTROOTFH (op, status).
        let putrootfh = rest.get(12..14);
        assert_eq!(rest.get(1), Some(&SEQUENCE), "{list}: {rest:?}");
        assert_eq!(
            putrootfh.and_then(|r| r.get(1)) == Some(&WRONGSEC),
            refused,
            "PUTROOTFH under krb5i on a {list} listener: compound {status}, {rest:?}"
        );
    }
    Ok(())
}
