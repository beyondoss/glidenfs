//! The grace period across a real restart (RFC 8881 §8.4.2.1, §8.4.3,
//! §18.51.3), as clients see it: G-05, G-06, G-10, G-11, G-21, G-23, G-27.
//! Each server is started with recovery, so what a client held before a
//! restart decides what it may reclaim after it.
use crate::{
    ops::{Out, exec, granted, lock_new},
    renew, rfc,
    server::{SHORT_LEASE, Server, Turn, Who},
    stay_alive,
    wire::{Client, Dec, Enc, How, Res, StateId, fail, nfs},
};
use std::time::{Duration, Instant};

const WRITE_LT: u32 = 2;
const READ: u32 = 1;
const WRITE: u32 = 2;
pub(crate) const BOTH: u32 = 3;
pub(crate) const DENY_NONE: u32 = 0;
const DENY_WRITE: u32 = 2;
const OPEN_CLAIM_FH: u32 = 4;
const OPEN_CLAIM_PREVIOUS: u32 = 1;

pub(crate) const A: Who = Who {
    owner: b"grace-a",
    verifier: 1,
};
const B: Who = Who {
    owner: b"grace-b",
    verifier: 2,
};

/// An OPEN by `c` of the file `fh`: the status and, when it worked, the
/// stateid. `claim` is the open_claim_type4 (§18.16.1); a reclaim sends
/// CLAIM_PREVIOUS with no delegation.
fn open_claim(
    c: &mut Client,
    fh: &[u8],
    claim: u32,
    (access, deny): (u32, u32),
    owner: &[u8],
) -> Res<(u32, Option<StateId>)> {
    let mut a = Enc::default();
    a.words(&[0, access, deny]).quad(c.clientid).opaque(owner);
    a.word(0).word(claim); // OPEN4_NOCREATE, then the claim
    if claim == OPEN_CLAIM_PREVIOUS {
        a.word(0); // OPEN_DELEGATE_NONE
    }
    let (status, body) = exec(c, fh, nfs::OPEN, &a)?;
    let id = (status == nfs::OK)
        .then(|| Dec(&body).stateid())
        .transpose()?;
    Ok((status, id))
}

/// An OPEN of `fh` by its handle (CLAIM_FH): the status and the stateid.
pub(crate) fn open_claim_fh(
    c: &mut Client,
    fh: &[u8],
    share: (u32, u32),
    owner: &[u8],
) -> Res<(u32, Option<StateId>)> {
    open_claim(c, fh, OPEN_CLAIM_FH, share, owner)
}

/// A reclaim OPEN, as a returning client sends it.
pub(crate) fn reclaim(
    c: &mut Client,
    fh: &[u8],
    share: (u32, u32),
    owner: &[u8],
) -> Res<(u32, Option<StateId>)> {
    open_claim(c, fh, OPEN_CLAIM_PREVIOUS, share, owner)
}

/// An ordinary OPEN, which the server may refuse while a grace period runs.
pub(crate) fn open_now(c: &mut Client, fh: &[u8], share: (u32, u32), owner: &[u8]) -> Res<u32> {
    Ok(open_claim(c, fh, OPEN_CLAIM_FH, share, owner)?.0)
}

/// The client's global RECLAIM_COMPLETE (§18.51): its status.
pub(crate) fn reclaim_complete(c: &mut Client) -> Res<u32> {
    let mut ops = Enc::default();
    ops.words(&[nfs::RECLAIM_COMPLETE, 0]);
    let done = c.run(&ops, 1)?;
    Dec(&done.rest).op(nfs::RECLAIM_COMPLETE)
}

/// The first server instance: client `who` creates a file and so holds its
/// first state, which is what makes it eligible to reclaim later.
fn publish(server: &Server, who: Who, name: &[u8]) -> Res<Vec<u8>> {
    let mut c = server.known(who)?;
    Ok(c.open(BOTH, DENY_NONE, b"o", How::Create(name))?.fh)
}

/// `a` and `b` renew until `span` has passed.
fn both_stay_alive(a: &mut Client, b: &mut Client, span: Duration) -> Res<()> {
    let end = Instant::now() + span;
    while Instant::now() < end {
        renew(a)?;
        renew(b)?;
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

/// Poll until `b`'s ordinary OPEN is no longer refused with GRACE: the
/// grace period is over for it. Fails when it is not over after `within`.
fn until_grace_ends(a: &mut Client, b: &mut Client, fh: &[u8], within: Duration) -> Res<Instant> {
    let end = Instant::now() + within;
    loop {
        match open_now(b, fh, (READ, DENY_NONE), b"b-open")? {
            nfs::OK => return Ok(Instant::now()),
            rfc::GRACE if Instant::now() < end => {
                both_stay_alive(a, b, Duration::from_millis(250))?;
            }
            other => return fail(format!("OPEN during the grace period answered {other}")),
        }
    }
}

/// Instance two of the history "A had state, B did not": A returns and stays
/// silent, B is a new client, and the grace period runs to its end. B's
/// OPEN then succeeds, so the server has granted new state.
fn grace_ends_with_a_silent(server: &Server, fh: &[u8]) -> Res<(Client, Client)> {
    let mut a = server.returning(A)?;
    let mut b = server.returning(B)?;
    assert_eq!(reclaim_complete(&mut b)?, nfs::OK);
    until_grace_ends(&mut a, &mut b, fh, 4 * SHORT_LEASE)?;
    Ok((a, b))
}

// RFC 8881 §8.4.3, first edge condition: "1. Client A acquires a lock. 2.
// Client A and server experience mutual network partition, such that client A
// is unable to renew its lease. 3. A's lease expires. 4. The server acquires
// a conflicting lock for B. 5. The server restarts. 6. Client A reclaims its
// lock" and the requirement: "the server must reject a reclaim from client A
// with NFS4ERR_NO_GRACE". B holds the lock A held; B's own reclaim stays good.
#[test]
fn g_05_a_client_whose_lease_expired_cannot_reclaim_after_b_took_its_place() -> Res<()> {
    let _turn = Turn::short_lease();
    let server = Server::single("wirefx-g05", true)?;
    let mut a = server.known(A)?;
    let file = a.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
    granted(lock_new(&mut a, &file.fh, file.id, (WRITE_LT, 0, 10), b"a"))?;
    let mut b = server.known(B)?;
    let (status, open) = open_claim(&mut b, &file.fh, OPEN_CLAIM_FH, (BOTH, DENY_NONE), b"b")?;
    assert_eq!(status, nfs::OK);
    let open = open.ok_or("no stateid")?;
    let want = (WRITE_LT, 5, 2);
    let early = lock_new(&mut b, &file.fh, open, want, b"lb")?;
    assert!(matches!(early, Out::Denied { .. }), "{early:?}");
    // A is partitioned: it renews nothing while its lease runs out. B's
    // conflicting lock is then granted.
    stay_alive(&mut b, 2 * SHORT_LEASE)?;
    let end = Instant::now() + 3 * SHORT_LEASE;
    loop {
        match lock_new(&mut b, &file.fh, open, want, b"lb")? {
            Out::Granted(_) => break,
            Out::Status(nfs::DELAY) if Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(250));
            }
            other => return fail(format!("B's conflicting lock: {other:?}")),
        }
    }
    drop((a, b));
    let server = server.restart()?;
    let mut a = server.returning(A)?;
    let mut b = server.returning(B)?;
    // A reclaims first, the order that favours it. Whatever is said of its
    // OPEN, it must not get its lock back (§8.4.3).
    let (status, open) = reclaim(&mut a, &file.fh, (BOTH, DENY_NONE), b"o")?;
    if let Some(open) = open {
        let lock = lock_reclaim(&mut a, &file.fh, open, (WRITE_LT, 0, 10), b"a")?;
        assert_eq!(lock, Out::Status(rfc::NO_GRACE), "A got its lock back");
    } else {
        assert_eq!(status, rfc::NO_GRACE, "A's OPEN reclaim");
    }
    let (status, open) = reclaim(&mut b, &file.fh, (BOTH, DENY_NONE), b"b")?;
    assert_eq!(status, nfs::OK, "B lost its own reclaim");
    let open = open.ok_or("no stateid")?;
    let lock = lock_reclaim(&mut b, &file.fh, open, want, b"lb")?;
    assert!(matches!(lock, Out::Granted(_)), "B's lock: {lock:?}");
    Ok(())
}

/// A reclaim LOCK (§18.10.1: `reclaim` true) by a new lock-owner through the
/// reclaimed OPEN `open`.
pub(crate) fn lock_reclaim(
    c: &mut Client,
    fh: &[u8],
    open: StateId,
    span: (u32, u64, u64),
    owner: &[u8],
) -> Res<Out> {
    let mut a = Enc::default();
    a.words(&[span.0, 1]).quad(span.1).quad(span.2);
    a.word(1)
        .word(0)
        .stateid(open)
        .word(0)
        .quad(c.clientid)
        .opaque(owner);
    let (status, body) = exec(c, fh, nfs::LOCK, &a)?;
    Ok(match status {
        nfs::OK => Out::Granted(Dec(&body).stateid()?),
        other => Out::Status(other),
    })
}

// RFC 8881 §8.4.3, second edge condition: A "had not completed its reclaims
// at the time at which the grace period ended"; then B locks, the server
// restarts, and A reclaims. The same requirement: NFS4ERR_NO_GRACE. B, whose
// state was granted after the period ended, may reclaim it.
#[test]
fn g_06_a_client_that_had_not_finished_reclaiming_when_grace_ended_cannot_reclaim_later() -> Res<()>
{
    let _turn = Turn::short_lease();
    let server = Server::single("wirefx-g06", true)?;
    let fh = publish(&server, A, b"f")?;
    let server = server.restart()?;
    // The grace period ends with A silent; B then locks.
    let held = grace_ends_with_a_silent(&server, &fh)?;
    drop(held);
    let server = server.restart()?;
    let mut a = server.returning(A)?;
    let mut b = server.returning(B)?;
    assert_eq!(
        reclaim(&mut a, &fh, (BOTH, DENY_NONE), b"o")?.0,
        rfc::NO_GRACE
    );
    assert_eq!(
        reclaim(&mut b, &fh, (READ, DENY_NONE), b"b-open")?.0,
        nfs::OK
    );
    Ok(())
}

// RFC 8881 §18.51.3: "If non-reclaim locking operations are done before the
// RECLAIM_COMPLETE, an NFS4ERR_GRACE error will be returned." and §8.4.2.1:
// "NFS4ERR_GRACE must always be returned to clients attempting a non-reclaim
// lock request before doing their own global RECLAIM_COMPLETE". A client with
// a reclaimed open that locks afresh before its RECLAIM_COMPLETE gets GRACE;
// after it, GRACE is still allowed "until the server is ready to terminate its
// grace period" (§18.51.3), and no other error is.
#[test]
fn g_10_a_non_reclaim_lock_before_reclaim_complete_is_grace() -> Res<()> {
    let _turn = Turn::short_lease();
    let server = Server::single("wirefx-g10", true)?;
    let fh = publish(&server, A, b"f")?;
    let server = server.restart()?;
    let mut a = server.returning(A)?;
    let (status, open) = reclaim(&mut a, &fh, (BOTH, DENY_NONE), b"o")?;
    assert_eq!(status, nfs::OK);
    let open = open.ok_or("no stateid")?;
    let fresh = (WRITE_LT, 0, 5);
    let early = lock_new(&mut a, &fh, open, fresh, b"l1")?;
    assert_eq!(early, Out::Status(rfc::GRACE), "before RECLAIM_COMPLETE");
    assert_eq!(reclaim_complete(&mut a)?, nfs::OK);
    // Afterwards GRACE is the only refusal allowed, and only for a while.
    let end = Instant::now() + 4 * SHORT_LEASE;
    loop {
        match lock_new(&mut a, &fh, open, fresh, b"l1")? {
            Out::Granted(_) => return Ok(()),
            Out::Status(rfc::GRACE) if Instant::now() < end => {
                renew(&mut a)?;
                std::thread::sleep(Duration::from_millis(250));
            }
            other => return fail(format!("after RECLAIM_COMPLETE: {other:?}")),
        }
    }
}

// RFC 8881 §8.4.2.1.1: "the server MUST NOT grant the reclaim if an
// equivalent non-reclaim request would not be granted ... due to access
// control or access conflict". Client one reclaims an OPEN that denies write
// to others; client two's reclaim of an OPEN for write is one a non-reclaim
// OPEN could not get (§18.16.4: share_deny conflicts return
// NFS4ERR_SHARE_DENIED), so it is refused, with SHARE_DENIED or
// RECLAIM_CONFLICT (§15.1.9.5). A read-only reclaim does not conflict.
#[test]
fn g_11_a_reclaim_open_that_conflicts_on_share_deny_is_not_granted() -> Res<()> {
    let _turn = Turn::short_lease();
    let server = Server::single("wirefx-g11", true)?;
    let fh = publish(&server, A, b"f")?;
    let mut second = server.known(B)?;
    assert_eq!(
        open_now(&mut second, &fh, (READ, DENY_NONE), b"o")?,
        nfs::OK
    );
    drop(second);
    let server = server.restart()?;
    let mut first = server.returning(A)?;
    let mut second = server.returning(B)?;
    assert_eq!(
        reclaim(&mut first, &fh, (READ, DENY_WRITE), b"o")?.0,
        nfs::OK
    );
    let got = reclaim(&mut second, &fh, (WRITE, DENY_NONE), b"o")?.0;
    assert!(
        got == rfc::SHARE_DENIED || got == rfc::RECLAIM_CONFLICT,
        "{got}"
    );
    assert_eq!(
        reclaim(&mut second, &fh, (READ, DENY_NONE), b"o")?.0,
        nfs::OK
    );
    Ok(())
}

// RFC 8881 §18.51.3: "Whenever a client establishes a new client ID and
// before it does the first non-reclaim operation that obtains a lock, it MUST
// send a RECLAIM_COMPLETE ... If non-reclaim locking operations are done
// before the RECLAIM_COMPLETE, an NFS4ERR_GRACE error will be returned." and
// "Once the client sends RECLAIM_COMPLETE, the server will not allow the
// client to do subsequent reclaims ... NFS4ERR_NO_GRACE." A client that
// replaces a completed one is a new client ID, so it must complete again.
#[test]
fn g_21_a_replacement_client_must_send_its_own_reclaim_complete() -> Res<()> {
    let _turn = Turn::real_lease();
    let server = Server::single("wirefx-g21", true)?;
    let mut first = server.known(A)?;
    let file = first.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
    // The same owner with a new verifier: a new client ID that replaces it.
    let again = Who { verifier: 2, ..A };
    let mut next = server.returning(again)?;
    assert_ne!(next.clientid, first.clientid);
    let early = open_now(&mut next, &file.fh, (READ, DENY_NONE), b"n")?;
    assert_eq!(early, rfc::GRACE, "an OPEN before its own RECLAIM_COMPLETE");
    assert_eq!(reclaim_complete(&mut next)?, nfs::OK);
    assert_eq!(reclaim_complete(&mut next)?, rfc::COMPLETE_ALREADY);
    let late = reclaim(&mut next, &file.fh, (READ, DENY_NONE), b"n")?.0;
    assert_eq!(late, rfc::NO_GRACE, "a reclaim after RECLAIM_COMPLETE");
    Ok(())
}

// RFC 8881 §8.4.2.1: "A reclaim-type locking request outside the server's
// grace period can only succeed if the server can guarantee that no
// conflicting lock or I/O request has been granted since restart." After the
// period ended with A unfinished and B granted a lock, no such guarantee
// exists for A, so A's reclaim is NFS4ERR_NO_GRACE (§15.1.9.3).
#[test]
fn g_23_a_reclaim_after_the_deadline_and_a_new_grant_is_no_grace() -> Res<()> {
    let _turn = Turn::short_lease();
    let server = Server::single("wirefx-g23", true)?;
    let fh = publish(&server, A, b"f")?;
    let server = server.restart()?;
    let (mut a, _b) = grace_ends_with_a_silent(&server, &fh)?;
    let got = reclaim(&mut a, &fh, (BOTH, DENY_NONE), b"o")?.0;
    assert_eq!(got, rfc::NO_GRACE);
    Ok(())
}

// RFC 8881 §8.4.2.1: "the server must establish ... a grace period at least
// as long as the lease period for the previous server instantiation", the
// server "SHOULD NOT terminate the grace period before a time equal to the
// lease period", and the period "may last until all clients that are known to
// possibly have had locks have done a global RECLAIM_COMPLETE". Extending it
// for progress is the server's choice, but it must end: however long A keeps
// reclaiming without RECLAIM_COMPLETE, the period is over for A and everyone
// else a few leases later.
#[test]
fn g_27_grace_lasts_a_lease_and_ends_however_much_progress_is_made() -> Res<()> {
    let _turn = Turn::short_lease();
    let server = Server::single("wirefx-g27", true)?;
    let fh = publish(&server, A, b"f")?;
    let begun = Instant::now();
    let server = server.restart()?;
    let mut a = server.returning(A)?;
    let mut b = server.returning(B)?;
    assert_eq!(reclaim_complete(&mut b)?, nfs::OK);
    for _ in 0..8 {
        assert_eq!(reclaim(&mut a, &fh, (BOTH, DENY_NONE), b"o")?.0, nfs::OK);
    }
    // Within the first lease B is still told to wait.
    let early = open_now(&mut b, &fh, (READ, DENY_NONE), b"b-open")?;
    assert!(
        begun.elapsed() < SHORT_LEASE,
        "the test itself was too slow"
    );
    assert_eq!(early, rfc::GRACE, "grace ended before one lease");
    // A keeps making progress; the period still ends.
    let end = Instant::now() + 6 * SHORT_LEASE;
    let over = loop {
        reclaim(&mut a, &fh, (BOTH, DENY_NONE), b"o")?;
        match open_now(&mut b, &fh, (READ, DENY_NONE), b"b-open")? {
            nfs::OK => break Instant::now(),
            rfc::GRACE if Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(250));
            }
            other => return fail(format!("OPEN during the grace period: {other}")),
        }
    };
    assert!(over - begun >= SHORT_LEASE, "grace ended before one lease");
    let late = reclaim(&mut a, &fh, (BOTH, DENY_NONE), b"o")?.0;
    assert_eq!(late, rfc::NO_GRACE);
    Ok(())
}
