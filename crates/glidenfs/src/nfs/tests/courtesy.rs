//! Courtesy clients through the COMPOUND dispatcher (RFC 8881 §§8.3, 8.4.3,
//! 18.46.3). Every expectation below comes from the quoted RFC text.
use super::*;
use crate::{
    session::ClientId,
    status::{BAD_SESSION, DENIED, EXPIRED, SHARE_DENIED},
    volume::Shares,
};
use std::time::{Duration, Instant};

/// SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED (RFC 8881 §18.46.3).
const SOME_STATE_REVOKED: u32 = 0x10;
/// A lapse of more than the 90 s lease.
const PAUSED: Duration = Duration::from_secs(100);
const WRITE_LT: u32 = 2;
const READ_ACCESS: u32 = 1;
const WRITE_ACCESS: u32 = 2;
const BOTH_ACCESS: u32 = 3;
const DENY_NONE: u32 = 0;
const DENY_WRITE: u32 = 2;
const TEST_STATEID: u32 = 55;
const FREE_STATEID: u32 = 45;
const LOCK: u32 = 12;
const LOCKU: u32 = 14;
const CLOSE: u32 = 4;

type Stateid = [u32; 4];

struct Peer {
    session: [u8; 16],
    client: ClientId,
    serial: u32,
}

impl Fixture {
    fn peer(&self) -> Result<Peer> {
        let (session, client) = self.fresh_session(256)?;
        self.export.volume.complete(client)?;
        Ok(Peer {
            session,
            client,
            serial: 0,
        })
    }

    fn with_courtesy_cap(cap: usize) -> Result<Self> {
        let root = std::env::temp_dir().join(format!(
            "glidenfs-courtesy-{:x}",
            u64::from_be_bytes(random()?)
        ));
        fs::create_dir(&root)?;
        let export = Export {
            sessions: Sessions::new()?,
            volume: Volume::with_shares(&root, Shares::solo().with_courtesy_cap(cap))?,
        };
        Ok(Self { root, export })
    }

    /// The client last renewed `by` before `Self::clock()`, so by then its
    /// lease has lapsed if `by` exceeds the lease.
    fn pause(&self, peer: &Peer, by: Duration) -> Result<()> {
        let at = Self::clock() - by;
        self.export
            .sessions
            .swap_renewal_for_test(peer.session, at)?;
        Ok(())
    }

    /// The periodic lease scan at `now`.
    fn scan(&self, now: Instant) -> Result<()> {
        self.export.sessions.expire(&self.export.volume, now)
    }

    /// The time of the scan: an hour on, so that every lease made so far has
    /// lapsed and every renewal `pause` sets lies after the server started.
    fn clock() -> Instant {
        Instant::now() + Duration::from_secs(3600)
    }

    /// One COMPOUND on `peer`'s session: the compound status and the reply
    /// after SEQUENCE, plus the SEQUENCE status flags.
    fn call(&self, peer: &mut Peer, ops: &[&[u32]], files: &[&[u8]]) -> Result<Reply> {
        peer.serial += 1;
        let mut x = self.steps(peer.session, peer.serial, ops)?;
        for tail in files {
            x.0.extend_from_slice(tail);
        }
        // SEQUENCE, the listed operations and one operation per tail.
        let count = 1 + ops.len() + files.len();
        x.patch(8, u32::try_from(count).map_err(|_| BAD_XDR)?)?;
        let mut out = Output::default();
        out.words(&[0, 1, 1, 0, 0, 0, 0]);
        compound(
            &mut Input(&x.0),
            &mut out,
            &self.export,
            &mut Call::new(x.0.len() + 64, &mut Bindings::default()),
        )?;
        let mut r = Input(&out.0);
        r.take(28)?;
        let status = r.word()?;
        r.opaque(1024)?;
        r.word()?; // result count
        r.word()?; // SEQUENCE
        let sequence = r.word()?;
        // Session id, sequence id, slot, highest slot and target slot.
        let flags = if sequence == 0 {
            r.take(16 + 16)?;
            r.word()?
        } else {
            0
        };
        Ok(Reply {
            status,
            flags,
            rest: r.0.to_vec(),
        })
    }

    fn sequence_only(&self, peer: &mut Peer) -> Result<Reply> {
        self.call(peer, &[], &[])
    }
}

struct Reply {
    status: u32,
    flags: u32,
    rest: Vec<u8>,
}

impl Reply {
    fn words(&self) -> Vec<u32> {
        self.rest
            .chunks_exact(4)
            .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes))
            .collect()
    }
    fn stateid_after(&self, skip: usize) -> Result<Stateid> {
        let w = self.words();
        w.get(skip..skip + 4)
            .and_then(|at| at.try_into().ok())
            .ok_or(BAD_XDR)
    }
}

const FH_ITEM: [&[u32]; 3] = [PUTROOTFH, LOOKUP_V000, LOOKUP_ITEM];

/// OPEN "item" under /v000 with the given share modes, as `owner`.
fn open_item(
    f: &Fixture,
    peer: &mut Peer,
    owner: &[u8],
    access: u32,
    deny: u32,
    create: bool,
) -> Result<Reply> {
    let mut tail = Output::default();
    tail.words(&[18, 0, access, deny]);
    tail.quad(peer.client.0);
    tail.opaque(owner)?;
    tail.words(if create { CREATE_NULL } else { &[0, 0] });
    tail.opaque(b"item")?;
    f.call(peer, &[PUTROOTFH, LOOKUP_V000], &[&tail.0])
}

fn open_stateid(reply: &Reply) -> Result<Stateid> {
    // PUTROOTFH, LOOKUP, then the OPEN status and stateid.
    reply.stateid_after(6)
}

fn with_item(ops: &[&[u32]]) -> Vec<Vec<u32>> {
    FH_ITEM.iter().chain(ops).map(|op| op.to_vec()).collect()
}

fn run(f: &Fixture, peer: &mut Peer, ops: &[Vec<u32>]) -> Result<Reply> {
    let refs: Vec<&[u32]> = ops.iter().map(Vec::as_slice).collect();
    f.call(peer, &refs, &[])
}

/// LOCK on "item" by a new lock-owner `name` over [offset, offset+length).
fn lock_item(
    f: &Fixture,
    peer: &mut Peer,
    open: &Stateid,
    name: &[u8],
    (offset, length): (u64, u64),
) -> Result<Reply> {
    let mut tail = Output::default();
    tail.words(&[LOCK, WRITE_LT, 0]);
    tail.quad(offset);
    tail.quad(length);
    tail.words(&[1, 0]);
    tail.words(open);
    tail.word(0);
    tail.quad(peer.client.0);
    tail.opaque(name)?;
    f.call(peer, &FH_ITEM, &[&tail.0])
}

fn lock_stateid(reply: &Reply) -> Result<Stateid> {
    // Three filehandle operations, then the LOCK status and stateid.
    reply.stateid_after(8)
}

fn unlock_item(f: &Fixture, peer: &mut Peer, lock: &Stateid) -> Result<Reply> {
    let mut op = vec![LOCKU, WRITE_LT, 0];
    op.extend_from_slice(lock);
    op.extend_from_slice(&[0, 0, 0, 10]);
    run(f, peer, &with_item(&[op.as_slice()]))
}

fn close_open(f: &Fixture, peer: &mut Peer, open: &Stateid) -> Result<Reply> {
    let mut op = vec![CLOSE, 0];
    op.extend_from_slice(open);
    run(f, peer, &with_item(&[op.as_slice()]))
}

fn test_and_free(f: &Fixture, peer: &mut Peer, id: &Stateid) -> Result<(u32, u32)> {
    let mut test = vec![TEST_STATEID, 1];
    test.extend_from_slice(id);
    let tested = f.call(peer, &[&test], &[])?;
    let mut free = vec![FREE_STATEID];
    free.extend_from_slice(id);
    let freed = f.call(peer, &[&free], &[])?;
    Ok((tested.words().get(3).copied().ok_or(BAD_XDR)?, freed.status))
}

fn first_lock(f: &Fixture, owner: &mut Peer, name: &[u8]) -> Result<(Stateid, Stateid)> {
    let opened = open_item(f, owner, b"owner", BOTH_ACCESS, DENY_NONE, true)?;
    assert_eq!(opened.status, 0);
    let open = open_stateid(&opened)?;
    let locked = lock_item(f, owner, &open, name, (0, 10))?;
    assert_eq!(locked.status, 0);
    Ok((open, lock_stateid(&locked)?))
}

/// §8.3: "If the client ID's lease has expired when the server receives a
/// SEQUENCE operation, the server MAY renew the lease; this depends on
/// whether any state was revoked as a result of the client's failure to
/// renew the lease before expiration." Nothing was revoked here, so the
/// client resumes with every open and lock it held (§8.4.3: the server "may
/// allow the lock state to remain for a considerable period").
#[test]
fn a_client_paused_past_its_lease_resumes_with_its_opens_and_locks() -> Result<()> {
    let f = Fixture::new()?;
    let mut a = f.peer()?;
    let (open, lock) = first_lock(&f, &mut a, b"a-lock")?;
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock())?;
    let resumed = f.sequence_only(&mut a)?;
    assert_eq!(resumed.status, 0);
    assert_eq!(resumed.flags & SOME_STATE_REVOKED, 0);
    // The lease is current again, so a conflicting lock is refused (§8.3:
    // "requests for conflicting locks will not be granted").
    let mut b = f.peer()?;
    let opened = open_item(&f, &mut b, b"b", BOTH_ACCESS, DENY_NONE, false)?;
    let blocked = lock_item(&f, &mut b, &open_stateid(&opened)?, b"b-lock", (5, 10))?;
    assert_eq!(blocked.status, DENIED.0);
    // The lock and the open still work.
    assert_eq!(unlock_item(&f, &mut a, &lock)?.status, 0);
    assert_eq!(close_open(&f, &mut a, &open)?.status, 0);
    Ok(())
}

/// §8.4.3: "locks associated with an expired lease do not prevent such a
/// conflicting lock from being granted but MUST be revoked as necessary".
/// "...it must revoke all locks associated with a given stateid, even if the
/// conflict is with only a subset". Then "the status returned by the
/// SEQUENCE operation will indicate a partial loss of locking state
/// (SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED). In addition, operations ... with
/// the now invalid stateids will fail with the server returning the error
/// NFS4ERR_EXPIRED", and the client "acknowledge[s] the revocation ... by
/// doing a FREE_STATEID operation on each of the invalidated stateids".
/// §18.46.3: the bit "remains set on all SEQUENCE replies until the loss of
/// all such locks has been acknowledged by use of FREE_STATEID".
#[test]
fn a_lock_conflicting_with_a_paused_client_is_granted_and_the_loss_is_reported() -> Result<()> {
    let f = Fixture::new()?;
    let mut a = f.peer()?;
    let (open, lock) = first_lock(&f, &mut a, b"a-lock")?;
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock())?;
    let mut b = f.peer()?;
    let opened = open_item(&f, &mut b, b"b", BOTH_ACCESS, DENY_NONE, false)?;
    assert_eq!(opened.status, 0);
    let granted = lock_item(&f, &mut b, &open_stateid(&opened)?, b"b-lock", (5, 10))?;
    assert_eq!(granted.status, 0, "the paused client must not block B");
    // A returns: SEQUENCE succeeds and says some state was revoked.
    let seen = f.sequence_only(&mut a)?;
    assert_eq!(seen.status, 0);
    assert_eq!(seen.flags & SOME_STATE_REVOKED, SOME_STATE_REVOKED);
    // Only the conflicting lock state was revoked; the open remains valid.
    assert_eq!(unlock_item(&f, &mut a, &lock)?.status, EXPIRED.0);
    let (tested, freed) = test_and_free(&f, &mut a, &lock)?;
    assert_eq!((tested, freed), (EXPIRED.0, 0));
    assert_eq!(f.sequence_only(&mut a)?.flags & SOME_STATE_REVOKED, 0);
    assert_eq!(close_open(&f, &mut a, &open)?.status, 0);
    Ok(())
}

/// §8.4.3 as above, for a share reservation. §9.7: an OPEN whose access
/// conflicts with a held deny mode is NFS4ERR_SHARE_DENIED while that holder
/// is live; an expired holder "[does] not prevent" it.
#[test]
fn an_open_conflicting_with_a_paused_clients_share_deny_is_granted() -> Result<()> {
    let f = Fixture::new()?;
    let mut a = f.peer()?;
    let held = open_item(&f, &mut a, b"owner", READ_ACCESS, DENY_WRITE, true)?;
    assert_eq!(held.status, 0);
    let open = open_stateid(&held)?;
    let mut b = f.peer()?;
    let refused = open_item(&f, &mut b, b"b", WRITE_ACCESS, DENY_NONE, false)?;
    assert_eq!(
        refused.status, SHARE_DENIED.0,
        "control: A's lease is current"
    );
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock())?;
    // B held nothing, so its own lapse discarded it: a new client asks.
    let mut b = f.peer()?;
    let granted = open_item(&f, &mut b, b"b", WRITE_ACCESS, DENY_NONE, false)?;
    assert_eq!(granted.status, 0, "the paused client must not block B");
    let seen = f.sequence_only(&mut a)?;
    assert_eq!(seen.status, 0);
    assert_eq!(seen.flags & SOME_STATE_REVOKED, SOME_STATE_REVOKED);
    assert_eq!(close_open(&f, &mut a, &open)?.status, EXPIRED.0);
    let (tested, freed) = test_and_free(&f, &mut a, &open)?;
    assert_eq!((tested, freed), (EXPIRED.0, 0));
    assert_eq!(f.sequence_only(&mut a)?.flags & SOME_STATE_REVOKED, 0);
    Ok(())
}

/// §8.4.3 lets the server keep expired state only "for a considerable
/// period"; this server bounds the number of courtesy clients (three
/// clients, room for two) and expires the one that lapsed first, so a
/// later client is never refused room by an older one. An expired client's
/// session is gone: BADSESSION (§8.4.3, first alternative).
#[test]
fn courtesy_clients_beyond_the_cap_are_expired_oldest_first() -> Result<()> {
    let f = Fixture::with_courtesy_cap(2)?;
    let mut peers = Vec::new();
    for (i, ago) in [300, 250, 200].into_iter().enumerate() {
        let mut p = f.peer()?;
        let opened = open_item(&f, &mut p, b"owner", READ_ACCESS, DENY_NONE, i == 0)?;
        assert_eq!(opened.status, 0);
        f.pause(&p, Duration::from_secs(ago))?;
        peers.push(p);
    }
    f.scan(Fixture::clock())?;
    let [oldest, middle, newest] = &mut peers[..] else {
        return Err(BAD_XDR);
    };
    assert!(!f.export.volume.has_state(oldest.client)?);
    assert_eq!(f.sequence_only(oldest)?.status, BAD_SESSION.0);
    assert_eq!(f.sequence_only(middle)?.status, 0);
    assert_eq!(f.sequence_only(newest)?.status, 0);
    Ok(())
}

/// §8.4.3: the server may keep expired state "for a considerable period",
/// not forever. A client paused for 24 hours past its lapse is expired; one
/// paused for less keeps its state.
#[test]
fn a_courtesy_client_is_expired_after_the_hold_time() -> Result<()> {
    let f = Fixture::new()?;
    let mut a = f.peer()?;
    let opened = open_item(&f, &mut a, b"owner", READ_ACCESS, DENY_NONE, true)?;
    assert_eq!(opened.status, 0);
    f.pause(&a, PAUSED)?;
    let now = Fixture::clock();
    f.scan(now)?;
    assert!(
        f.export.volume.has_state(a.client)?,
        "kept as a courtesy client"
    );
    f.scan(now + Duration::from_secs(23 * 3600))?;
    assert!(
        f.export.volume.has_state(a.client)?,
        "still inside the hold time"
    );
    f.scan(now + Duration::from_secs(25 * 3600))?;
    assert!(!f.export.volume.has_state(a.client)?, "past the hold time");
    Ok(())
}
