//! Courtesy clients through the COMPOUND dispatcher (RFC 8881 §§8.3, 8.4.3,
//! 18.46.3). Every expectation below comes from the quoted RFC text.
use super::*;
use crate::{
    ids::ClientId,
    status::{BAD_SESSION, DENIED, EXPIRED, LOCKED, SHARE_DENIED},
};

/// SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED (RFC 8881 §18.46.3).
const SOME_STATE_REVOKED: u32 = 0x10;
/// A lapse of more than the 90 s lease.
const PAUSED: u64 = 100;
const READ_LT: u32 = 1;
const WRITE_LT: u32 = 2;
const READ_ACCESS: u32 = 1;
const WRITE_ACCESS: u32 = 2;
const BOTH_ACCESS: u32 = 3;
const DENY_NONE: u32 = 0;
const DENY_READ: u32 = 1;
const DENY_WRITE: u32 = 2;
const READ: u32 = 25;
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
    /// State's clock stands at 0 until `scan` moves it.
    fn frozen() -> Result<Self> {
        let f = Self::new()?;
        f.export.core.freeze_for_test();
        Ok(f)
    }

    fn peer(&self) -> Result<Peer> {
        let (session, client) = self.fresh_session(256)?;
        let mut peer = Peer {
            session,
            client,
            serial: 0,
        };
        // RECLAIM_COMPLETE (§18.51.3), global.
        assert_eq!(self.call(&mut peer, &[&[58, 0]], &[])?.status, 0);
        Ok(peer)
    }

    fn with_courtesy_cap(cap: usize) -> Result<Self> {
        let root = std::env::temp_dir().join(format!(
            "glidenfs-courtesy-{:x}",
            u64::from_be_bytes(random()?)
        ));
        fs::create_dir(&root)?;
        let export = crate::testing::export_with_courtesy_cap(Volume::new(&root)?, cap)?;
        export.core.freeze_for_test();
        Ok(Self {
            root,
            export,
            disk: None,
        })
    }

    /// The client last renewed `by` seconds before `Self::clock()`, so by
    /// then its lease has lapsed if `by` exceeds the lease.
    fn pause(&self, peer: &Peer, by: u64) -> Result<()> {
        self.export.set_renewed(peer.session, Self::clock() - by)
    }

    /// The periodic lease scan at second `now`.
    fn scan(&self, now: u64) {
        self.export.core.run_to_for_test(now);
    }

    /// The time of the scan: an hour on, so that every lease made so far has
    /// lapsed and every renewal `pause` sets lies after the server started.
    fn clock() -> u64 {
        3600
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
    open_file(f, peer, b"item", owner, (access, deny), create)
}

/// OPEN of `name` under /v000 with the given (access, deny) share modes.
fn open_file(
    f: &Fixture,
    peer: &mut Peer,
    name: &[u8],
    owner: &[u8],
    (access, deny): (u32, u32),
    create: bool,
) -> Result<Reply> {
    let mut tail = Output::default();
    tail.words(&[18, 0, access, deny]);
    tail.quad(peer.client.0);
    tail.opaque(owner)?;
    tail.words(if create { CREATE_NULL } else { &[0, 0] });
    tail.opaque(name)?;
    f.call(peer, &[PUTROOTFH, LOOKUP_V000], &[&tail.0])
}

/// The operations that make `name` under /v000 the current file.
fn at_file(name: &[u8]) -> Result<Vec<Vec<u32>>> {
    let mut lookup = Output::default();
    lookup.word(15);
    lookup.opaque(name)?;
    let words = lookup
        .0
        .chunks_exact(4)
        .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes))
        .collect();
    Ok(vec![PUTROOTFH.to_vec(), LOOKUP_V000.to_vec(), words])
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
    lock_file(f, peer, b"item", open, (WRITE_LT, name), (offset, length))
}

/// LOCK of type `kind` on `file` by a new lock-owner `name`.
fn lock_file(
    f: &Fixture,
    peer: &mut Peer,
    file: &[u8],
    open: &Stateid,
    (kind, name): (u32, &[u8]),
    (offset, length): (u64, u64),
) -> Result<Reply> {
    let mut tail = Output::default();
    tail.words(&[LOCK, kind, 0]);
    tail.quad(offset);
    tail.quad(length);
    tail.words(&[1, 0]);
    tail.words(open);
    tail.word(0);
    tail.quad(peer.client.0);
    tail.opaque(name)?;
    let at = at_file(file)?;
    let refs: Vec<&[u32]> = at.iter().map(Vec::as_slice).collect();
    f.call(peer, &refs, &[&tail.0])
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
    let f = Fixture::frozen()?;
    let mut a = f.peer()?;
    let (open, lock) = first_lock(&f, &mut a, b"a-lock")?;
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock());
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
///
/// §8.4.3 also lets the server "free all of the client's locks once there is
/// a conflict", so it may take more than the conflicting lock: it takes the
/// open the lock stands under. The Linux client frees a revoked open stateid,
/// and no lock stateid once it saw the flag, so freeing the open alone clears
/// the bit; §8.2.4 ends the lock stateids with their open.
#[test]
fn a_lock_conflicting_with_a_paused_client_is_granted_and_the_loss_is_reported() -> Result<()> {
    let f = Fixture::frozen()?;
    let mut a = f.peer()?;
    let (open, lock) = first_lock(&f, &mut a, b"a-lock")?;
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock());
    let mut b = f.peer()?;
    let opened = open_item(&f, &mut b, b"b", BOTH_ACCESS, DENY_NONE, false)?;
    assert_eq!(opened.status, 0);
    let granted = lock_item(&f, &mut b, &open_stateid(&opened)?, b"b-lock", (5, 10))?;
    assert_eq!(granted.status, 0, "the paused client must not block B");
    // A returns: SEQUENCE succeeds and says some state was revoked.
    let seen = f.sequence_only(&mut a)?;
    assert_eq!(seen.status, 0);
    assert_eq!(seen.flags & SOME_STATE_REVOKED, SOME_STATE_REVOKED);
    assert_eq!(unlock_item(&f, &mut a, &lock)?.status, EXPIRED.0);
    // The open is freed, and nothing else: the loss is acknowledged whole.
    let (tested, freed) = test_and_free(&f, &mut a, &open)?;
    assert_eq!((tested, freed), (EXPIRED.0, 0));
    assert_eq!(f.sequence_only(&mut a)?.flags & SOME_STATE_REVOKED, 0);
    assert_eq!(unlock_item(&f, &mut a, &lock)?.status, BAD_STATEID);
    Ok(())
}

/// §8.4.3 as above, for a share reservation. §9.7: an OPEN whose access
/// conflicts with a held deny mode is NFS4ERR_SHARE_DENIED while that holder
/// is live; an expired holder "[does] not prevent" it.
#[test]
fn an_open_conflicting_with_a_paused_clients_share_deny_is_granted() -> Result<()> {
    let f = Fixture::frozen()?;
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
    f.scan(Fixture::clock());
    // B held nothing, so its own lapse discarded it: a new client asks.
    let mut b = f.peer()?;
    let granted = open_item(&f, &mut b, b"b", WRITE_ACCESS, DENY_NONE, false)?;
    assert_eq!(granted.status, 0, "the paused client must not block B");
    // A scan that finds A with nothing left but the news of its loss keeps the
    // client: it must be able to learn what it lost (§18.46.3).
    f.scan(Fixture::clock());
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
        f.pause(&p, ago)?;
        peers.push(p);
    }
    f.scan(Fixture::clock());
    let [oldest, middle, newest] = &mut peers[..] else {
        return Err(BAD_XDR);
    };
    assert!(!f.export.has_state(oldest.client));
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
    let f = Fixture::frozen()?;
    let mut a = f.peer()?;
    let opened = open_item(&f, &mut a, b"owner", READ_ACCESS, DENY_NONE, true)?;
    assert_eq!(opened.status, 0);
    f.pause(&a, PAUSED)?;
    let now = Fixture::clock();
    f.scan(now);
    assert!(f.export.has_state(a.client), "kept as a courtesy client");
    // The hold ends a day after the lease lapsed (give or take the seconds it
    // is counted in): no sooner, and no later, which would hold it longer.
    let lapsed = now - PAUSED + u64::from(crate::lease::LEASE_SECONDS);
    let hold = 24 * 3600;
    f.scan(lapsed + hold - 3);
    assert!(f.export.has_state(a.client), "still inside the hold time");
    f.scan(lapsed + hold + 3);
    assert!(!f.export.has_state(a.client), "past the hold time");
    // The expired client is gone from the courtesy table too, not only from
    // the state tables, and its room is free for the next one.
    assert!(
        !f.export.holds_courtesy(a.client),
        "still a courtesy client"
    );
    Ok(())
}

/// §8.3 and §8.4.3: a courtesy client whose SEQUENCE succeeds has its lease
/// again, and when that lapses too it is a courtesy client once more: a
/// conflicting lock is granted over it and the loss is reported, as the first
/// time.
#[test]
fn a_client_that_resumed_and_lapses_again_is_a_courtesy_client_again() -> Result<()> {
    let f = Fixture::frozen()?;
    let mut a = f.peer()?;
    first_lock(&f, &mut a, b"a-lock")?;
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock());
    let resumed = f.sequence_only(&mut a)?;
    assert_eq!((resumed.status, resumed.flags & SOME_STATE_REVOKED), (0, 0));
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock());
    let mut b = f.peer()?;
    let opened = open_item(&f, &mut b, b"b", BOTH_ACCESS, DENY_NONE, false)?;
    let granted = lock_item(&f, &mut b, &open_stateid(&opened)?, b"b-lock", (5, 10))?;
    assert_eq!(granted.status, 0, "the second lapse must not block B");
    let seen = f.sequence_only(&mut a)?;
    assert_eq!(seen.flags & SOME_STATE_REVOKED, SOME_STATE_REVOKED);
    Ok(())
}

/// §18.46.3: SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED "remains set on all
/// SEQUENCE replies until the loss of all such locks has been acknowledged by
/// use of FREE_STATEID". The loss is each client's own: one client freeing its
/// revoked lock does not clear the bit of another client that has not.
#[test]
fn one_clients_acknowledgement_does_not_hide_another_clients_loss() -> Result<()> {
    let f = Fixture::frozen()?;
    let mut clients = Vec::new();
    for (i, at) in [0u64, 100].into_iter().enumerate() {
        let mut p = f.peer()?;
        let owner = format!("o{i}");
        let opened = open_item(&f, &mut p, owner.as_bytes(), BOTH_ACCESS, DENY_NONE, i == 0)?;
        let open = open_stateid(&opened)?;
        let name = format!("l{i}");
        lock_stateid(&lock_item(&f, &mut p, &open, name.as_bytes(), (at, 10))?)?;
        f.pause(&p, PAUSED)?;
        clients.push((p, open));
    }
    f.scan(Fixture::clock());
    let mut b = f.peer()?;
    let opened = open_item(&f, &mut b, b"b", BOTH_ACCESS, DENY_NONE, false)?;
    let taken = lock_item(&f, &mut b, &open_stateid(&opened)?, b"b-lock", (0, 200))?;
    assert_eq!(taken.status, 0, "both paused clients are revoked");
    let [(first, first_open), (second, _)] = &mut clients[..] else {
        return Err(BAD_XDR);
    };
    for p in [&mut *first, &mut *second] {
        let seen = f.sequence_only(p)?;
        assert_eq!(seen.flags & SOME_STATE_REVOKED, SOME_STATE_REVOKED);
    }
    assert_eq!(test_and_free(&f, first, first_open)?, (EXPIRED.0, 0));
    assert_eq!(f.sequence_only(first)?.flags & SOME_STATE_REVOKED, 0);
    assert_eq!(
        f.sequence_only(second)?.flags & SOME_STATE_REVOKED,
        SOME_STATE_REVOKED,
        "the other client has not acknowledged"
    );
    Ok(())
}

/// READ of 16 bytes at 0 on "item" with the anonymous stateid.
fn anonymous_read(f: &Fixture, peer: &mut Peer) -> Result<Reply> {
    let op = [READ, 0, 0, 0, 0, 0, 0, 16];
    run(f, peer, &with_item(&[op.as_slice()]))
}

/// §9.1.2: an anonymous READ is refused (NFS4ERR_LOCKED) while "a conflicting
/// share reservation" is held, and §8.4.3: state of an expired lease does "not
/// prevent" a conflicting request, "but MUST be revoked as necessary". So
/// while A's lease is current its deny-READ open refuses B's anonymous READ;
/// once A has lapsed the READ is served and only that conflicting open is
/// revoked (A is told so); a deny-WRITE open conflicts with no READ, so a
/// lapsed holder of one keeps it.
#[test]
fn an_anonymous_read_revokes_only_the_lapsed_opens_that_deny_read() -> Result<()> {
    for (deny, revoked) in [(DENY_READ, true), (DENY_WRITE, false)] {
        let f = Fixture::frozen()?;
        let mut a = f.peer()?;
        let held = open_item(&f, &mut a, b"owner", READ_ACCESS, deny, true)?;
        let open = open_stateid(&held)?;
        let mut b = f.peer()?;
        let live = anonymous_read(&f, &mut b)?.status;
        assert_eq!(live == LOCKED.0, revoked, "deny {deny}, A's lease current");
        f.pause(&a, PAUSED)?;
        f.scan(Fixture::clock());
        let mut b = f.peer()?;
        assert_eq!(
            anonymous_read(&f, &mut b)?.status,
            0,
            "deny {deny}, A lapsed"
        );
        let seen = f.sequence_only(&mut a)?;
        assert_eq!(
            seen.flags & SOME_STATE_REVOKED != 0,
            revoked,
            "deny {deny}: A's loss"
        );
        let closed = close_open(&f, &mut a, &open)?.status;
        assert_eq!(
            closed == EXPIRED.0,
            revoked,
            "deny {deny}: CLOSE says {closed}"
        );
    }
    Ok(())
}

/// The same revocation on an export with a recovery book: the READ that
/// revokes a lapsed deny-READ open must hold the book to forfeit the lapsed
/// client's reclaim authority (§8.4.3), and is then served, not told to retry.
#[test]
fn an_anonymous_read_on_a_recovering_export_revokes_the_lapsed_deny_read_open() -> Result<()> {
    let mut f = Fixture::frozen()?;
    let book = f.root.clone();
    f.export.recover_from(&book)?;
    let mut a = f.peer()?;
    open_item(&f, &mut a, b"owner", READ_ACCESS, DENY_READ, true)?;
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock());
    let mut b = f.peer()?;
    assert_eq!(anonymous_read(&f, &mut b)?.status, 0, "A lapsed");
    let seen = f.sequence_only(&mut a)?;
    assert_eq!(seen.flags & SOME_STATE_REVOKED, SOME_STATE_REVOKED);
    Ok(())
}

/// §8.4.3: a courtesy client is kept "for a considerable period" only, and
/// §18.46.3: a loss is reported until freed. When one courtesy client's hold
/// runs out and it is expired, another courtesy client, lapsed later, keeps
/// its place and still has the news of its revoked lock in every SEQUENCE.
#[test]
fn expiring_one_courtesy_client_leaves_another_and_its_reported_loss() -> Result<()> {
    let f = Fixture::frozen()?;
    let mut kept = f.peer()?;
    let (open, _) = first_lock(&f, &mut kept, b"kept-lock")?;
    let mut old = f.peer()?;
    let opened = open_item(&f, &mut old, b"old", READ_ACCESS, DENY_NONE, false)?;
    assert_eq!(opened.status, 0);
    f.pause(&old, 3500)?;
    f.pause(&kept, PAUSED)?;
    let now = Fixture::clock();
    f.scan(now);
    let mut b = f.peer()?;
    let opened = open_item(&f, &mut b, b"b", BOTH_ACCESS, DENY_NONE, false)?;
    let granted = lock_item(&f, &mut b, &open_stateid(&opened)?, b"b-lock", (5, 10))?;
    assert_eq!(granted.status, 0, "the paused client must not block B");
    // Past the first client's 24 hours, inside the second's.
    f.scan(now + 24 * 3600 - 1500);
    assert!(!f.export.holds_courtesy(old.client), "expired");
    assert!(f.export.holds_courtesy(kept.client), "kept");
    let seen = f.sequence_only(&mut kept)?;
    assert_eq!(seen.status, 0);
    assert_eq!(seen.flags & SOME_STATE_REVOKED, SOME_STATE_REVOKED);
    assert_eq!(test_and_free(&f, &mut kept, &open)?, (EXPIRED.0, 0));
    Ok(())
}

/// §8.4.3 and §8.3: when leases lapse, a client with no state is expired and
/// a client that holds state is kept as a courtesy client. A lock held by
/// another client does not make a stateless one stateful.
#[test]
fn a_lapsed_client_is_kept_only_for_state_it_holds_itself() -> Result<()> {
    let f = Fixture::frozen()?;
    let mut holder = f.peer()?;
    first_lock(&f, &mut holder, b"holder-lock")?;
    let mut idle = f.peer()?;
    f.pause(&holder, PAUSED)?;
    f.pause(&idle, PAUSED)?;
    f.scan(Fixture::clock());
    assert_eq!(f.sequence_only(&mut idle)?.status, BAD_SESSION.0);
    assert_eq!(f.sequence_only(&mut holder)?.status, 0);
    Ok(())
}

/// §8.4.3: "locks associated with an expired lease do not prevent such a
/// conflicting lock from being granted but MUST be revoked as necessary".
/// A lock that conflicts with nothing the lapsed client holds takes nothing
/// from it: a different byte range, a different file, two read locks. One
/// that does conflict (a write lock against a read lock, a read against a
/// write, two writes) revokes it, and the client is told on its return.
#[test]
fn a_lock_revokes_a_lapsed_holder_only_where_it_conflicts() -> Result<()> {
    struct Case {
        name: &'static str,
        held: u32,
        file: &'static [u8],
        range: (u64, u64),
        kind: u32,
        revoked: bool,
    }
    let case = |name, held, file, range, kind, revoked| Case {
        name,
        held,
        file,
        range,
        kind,
        revoked,
    };
    let cases = [
        case(
            "another byte range",
            WRITE_LT,
            &b"item"[..],
            (100, 10),
            WRITE_LT,
            false,
        ),
        case(
            "another file",
            WRITE_LT,
            &b"item2"[..],
            (0, 10),
            WRITE_LT,
            false,
        ),
        case(
            "two read locks",
            READ_LT,
            &b"item"[..],
            (0, 10),
            READ_LT,
            false,
        ),
        case(
            "write over read",
            READ_LT,
            &b"item"[..],
            (0, 10),
            WRITE_LT,
            true,
        ),
        case(
            "read over write",
            WRITE_LT,
            &b"item"[..],
            (0, 10),
            READ_LT,
            true,
        ),
        case(
            "two write locks",
            WRITE_LT,
            &b"item"[..],
            (0, 10),
            WRITE_LT,
            true,
        ),
    ];
    for Case {
        name: case,
        held,
        file,
        range,
        kind,
        revoked,
    } in cases
    {
        let f = Fixture::frozen()?;
        let mut a = f.peer()?;
        let opened = open_item(&f, &mut a, b"owner", BOTH_ACCESS, DENY_NONE, true)?;
        assert_eq!(opened.status, 0, "{case}");
        let open = open_stateid(&opened)?;
        let locked = lock_file(&f, &mut a, b"item", &open, (held, b"a-lock"), (0, 10))?;
        assert_eq!(locked.status, 0, "{case}: A's lock");
        let lock = lock_stateid(&locked)?;
        f.pause(&a, PAUSED)?;
        f.scan(Fixture::clock());
        let mut b = f.peer()?;
        let create = file != b"item";
        let opened = open_file(&f, &mut b, file, b"b", (BOTH_ACCESS, DENY_NONE), create)?;
        assert_eq!(opened.status, 0, "{case}: B's open");
        let granted = lock_file(
            &f,
            &mut b,
            file,
            &open_stateid(&opened)?,
            (kind, b"b-lock"),
            range,
        )?;
        assert_eq!(granted.status, 0, "{case}: B's lock");
        let seen = f.sequence_only(&mut a)?;
        assert_eq!(seen.status, 0, "{case}");
        assert_eq!(
            seen.flags & SOME_STATE_REVOKED != 0,
            revoked,
            "{case}: A's loss"
        );
        if revoked {
            let freed = test_and_free(&f, &mut a, &lock)?;
            assert_eq!(freed, (EXPIRED.0, 0), "{case}: A's lock stateid");
        } else {
            let unlocked = unlock_item(&f, &mut a, &lock)?;
            assert_eq!(unlocked.status, 0, "{case}: A keeps its lock");
        }
    }
    Ok(())
}

/// §8.4.3: a server that revokes a lapsed client's open for a conflicting
/// share also loses the locks held under it, and the client "acknowledge[s]
/// the revocation ... by doing a FREE_STATEID operation on each of the
/// invalidated stateids": the lock stateid is revoked (NFS4ERR_EXPIRED)
/// beside the open's, not unknown.
#[test]
fn revoking_a_lapsed_clients_open_revokes_the_lock_stateids_under_it() -> Result<()> {
    let f = Fixture::frozen()?;
    let mut a = f.peer()?;
    let opened = open_item(&f, &mut a, b"owner", BOTH_ACCESS, DENY_WRITE, true)?;
    assert_eq!(opened.status, 0);
    let open = open_stateid(&opened)?;
    let locked = lock_item(&f, &mut a, &open, b"a-lock", (0, 10))?;
    assert_eq!(locked.status, 0);
    let lock = lock_stateid(&locked)?;
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock());
    let mut b = f.peer()?;
    let granted = open_item(&f, &mut b, b"b", WRITE_ACCESS, DENY_NONE, false)?;
    assert_eq!(granted.status, 0, "the paused client must not block B");
    let seen = f.sequence_only(&mut a)?;
    assert_eq!(seen.flags & SOME_STATE_REVOKED, SOME_STATE_REVOKED);
    assert_eq!(test_and_free(&f, &mut a, &lock)?, (EXPIRED.0, 0), "lock");
    assert_eq!(test_and_free(&f, &mut a, &open)?, (EXPIRED.0, 0), "open");
    assert_eq!(f.sequence_only(&mut a)?.flags & SOME_STATE_REVOKED, 0);
    Ok(())
}

/// PUTFH of `fh`, as the words of an operation.
fn put_handle(fh: &[u8]) -> Result<Vec<u32>> {
    let mut put = Output::default();
    put.word(22);
    put.opaque(fh)?;
    Ok(put
        .0
        .chunks_exact(4)
        .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes))
        .collect())
}

/// OPEN of the current file (CLAIM_FH) by the handle `fh`, as `owner`.
fn open_by_handle(
    f: &Fixture,
    peer: &mut Peer,
    fh: &[u8],
    owner: &[u8],
    (access, deny): (u32, u32),
) -> Result<Reply> {
    let mut tail = Output::default();
    tail.words(&[18, 0, access, deny]);
    tail.quad(peer.client.0);
    tail.opaque(owner)?;
    // OPEN4_NOCREATE, CLAIM_FH.
    tail.words(&[0, 4]);
    f.call(peer, &[&put_handle(fh)?], &[&tail.0])
}

// RFC 8881 §18.25.3: removing a file that is open leaves the file in place
// for the openers, and §4.2.2: a filehandle stays valid while the object it
// names exists. §8.4.3: "locks associated with an expired lease do not
// prevent such a conflicting lock from being granted but MUST be revoked as
// necessary". A paused client's deny-read open of a removed file yields to
// a conflicting open by handle, which is granted; the file is still open by a
// third client, whose handle stays valid.
#[test]
fn revoking_a_courtesy_open_of_a_removed_file_leaves_its_other_openers_the_handle() -> Result<()> {
    let f = Fixture::frozen()?;
    let (mut a, mut c) = (f.peer()?, f.peer()?);
    let opened = open_item(&f, &mut a, b"a", READ_ACCESS, DENY_READ, true)?;
    assert_eq!(opened.status, 0, "A's open");
    let shared = open_item(&f, &mut c, b"c", WRITE_ACCESS, DENY_NONE, false)?;
    assert_eq!(shared.status, 0, "C's open");
    let got = run(&f, &mut c, &with_item(&[&[10]]))?;
    // PUTROOTFH, LOOKUP and LOOKUP results, then GETFH's.
    let fh = Input(got.rest.get(32..).ok_or(BAD_XDR)?)
        .opaque(128)?
        .to_vec();
    let mut remove = Output::default();
    remove.word(28);
    remove.opaque(b"item")?;
    let removed = f.call(&mut c, &[PUTROOTFH, LOOKUP_V000], &[&remove.0])?;
    assert_eq!(removed.status, 0, "REMOVE of an open file");
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock());
    let mut b = f.peer()?;
    let by_handle = open_by_handle(&f, &mut b, &fh, b"b", (READ_ACCESS, DENY_NONE))?;
    assert_eq!(by_handle.status, 0, "the paused client must not block B");
    let kept = f.call(&mut c, &[&put_handle(&fh)?, &[10]], &[])?;
    assert_eq!(kept.status, 0, "C still has the file open");
    Ok(())
}

// RFC 8881 §18.25.4: "The server SHOULD NOT delete the file's directory entry
// if the file was opened with OPEN4_SHARE_DENY_WRITE or
// OPEN4_SHARE_DENY_BOTH." The refusal is NFS4ERR_FILE_OPEN (§15.1.4.5). A
// holder under an expired lease does not stand in the way (§8.4.3).
#[test]
fn remove_of_a_file_opened_with_deny_write_is_refused_while_its_holder_is_leased() -> Result<()> {
    let f = Fixture::frozen()?;
    let (mut a, mut c) = (f.peer()?, f.peer()?);
    let opened = open_item(&f, &mut a, b"a", READ_ACCESS, DENY_WRITE, true)?;
    assert_eq!(opened.status, 0, "A's open");
    let mut remove = Output::default();
    remove.word(28);
    remove.opaque(b"item")?;
    let refused = f.call(&mut c, &[PUTROOTFH, LOOKUP_V000], &[&remove.0])?;
    assert_eq!(refused.status, crate::status::FILE_OPEN.0);
    assert!(f.root.join("item").try_exists()?, "the entry stays");
    f.pause(&a, PAUSED)?;
    // C holds nothing, so only its lease keeps its session.
    f.pause(&c, 1)?;
    f.scan(Fixture::clock());
    let removed = f.call(&mut c, &[PUTROOTFH, LOOKUP_V000], &[&remove.0])?;
    assert_eq!(removed.status, 0, "A lapsed");
    assert!(!f.root.join("item").try_exists()?);
    Ok(())
}

/// Longer than any step of the two requests takes when nothing blocks them.
const STEP: std::time::Duration = std::time::Duration::from_secs(2);
/// How long both requests may take before they count as deadlocked.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);
const SETATTR: u32 = 34;
const OPEN_OP: u32 = 18;
const CLAIM_FH: u32 = 4;
const GETFH: u32 = 10;
const PUTFH: u32 = 22;
const FATTR_SIZE: u32 = 1 << 4;

/// Audit F1. A recovery server, one courtesy client. RFC 8881 §18.30.3: a
/// size SETATTR may use the anonymous stateid; §18.16.3: CLAIM_FH opens the
/// current filehandle. Both are ordinary requests on one file, so both MUST
/// be answered. Each is held where it holds its first lock until the other
/// holds its own; a server that takes the two locks in opposite orders then
/// never answers either.
#[test]
fn a_size_setattr_and_an_open_of_one_file_both_finish_with_a_courtesy_client() -> Result<()> {
    let mut fixture = Fixture::frozen()?;
    let root = fixture.root.clone();
    fixture.export.recover_from(&root)?;
    let f = std::sync::Arc::new(fixture);
    fs::write(root.join("item"), b"contents")?;
    let mut paused = f.peer()?;
    let held = open_file(
        &f,
        &mut paused,
        b"other",
        b"held",
        (READ_ACCESS, DENY_NONE),
        true,
    )?;
    assert_eq!(held.status, 0);
    f.pause(&paused, PAUSED)?;
    f.scan(Fixture::clock());
    let mut truncator = f.peer()?;
    let mut opener = f.peer()?;

    let (at_lock, lock_taken) = std::sync::mpsc::channel();
    let (at_grant, grant_taken) = std::sync::mpsc::channel();
    let (done, outcome) = std::sync::mpsc::channel();
    let (server, finished) = (f.clone(), done.clone());
    std::thread::spawn(move || {
        let _armed = crate::seam::arm_under_setattr_lock(move || {
            let _ = at_lock.send(());
            let _ = grant_taken.recv_timeout(STEP);
        });
        let setattr = [SETATTR, 0, 0, 0, 0, 1, FATTR_SIZE, 8, 0, 3];
        let ops = at_file(b"item").map(|mut ops| {
            ops.push(setattr.to_vec());
            ops
        });
        let status = ops.and_then(|ops| run(&server, &mut truncator, &ops));
        let _ = finished.send(("SETATTR", status.map(|reply| reply.status)));
    });
    let server = f.clone();
    std::thread::spawn(move || {
        let _armed = crate::seam::arm_after_open_grant(move || {
            let _ = at_grant.send(());
            let _ = lock_taken.recv_timeout(STEP);
        });
        let mut open = Output::default();
        open.words(&[OPEN_OP, 0, BOTH_ACCESS, DENY_NONE]);
        open.quad(opener.client.0);
        let status = open
            .opaque(b"by-handle")
            .map_err(Status::from)
            .and_then(|()| {
                open.words(&[0, CLAIM_FH]);
                let at = at_file(b"item")?;
                let refs: Vec<&[u32]> = at.iter().map(Vec::as_slice).collect();
                server.call(&mut opener, &refs, &[&open.0])
            });
        let _ = done.send(("OPEN", status.map(|reply| reply.status)));
    });
    for _ in 0..2 {
        let received = outcome.recv_timeout(DEADLINE);
        assert!(
            received.is_ok(),
            "SETATTR and OPEN deadlocked: {received:?}"
        );
        let (request, status) = received.map_err(|_| BAD_XDR)?;
        assert_eq!(status?, 0, "{request}");
    }
    assert_eq!(fs::read(root.join("item"))?, b"con");
    Ok(())
}

/// §8.4.3: once a conflicting request has taken a lapsed client's state,
/// "operations ... with the now invalid stateids will fail with the server
/// returning the error NFS4ERR_EXPIRED". A holder that comes back while the
/// server is still recording that it may no longer reclaim is served: nothing
/// has been taken yet, so its CLOSE succeeds. One that comes back after is
/// told EXPIRED. Neither is told the stateid never existed (BAD_STATEID).
#[test]
fn a_close_that_meets_the_revocation_of_its_open_is_told_it_expired() -> Result<()> {
    for (during_the_record, expected) in [(true, 0), (false, EXPIRED.0)] {
        assert_eq!(
            close_against_revocation(during_the_record)?,
            [expected],
            "during the record: {during_the_record}"
        );
    }
    Ok(())
}

/// What a lapsed holder's CLOSE is answered, sent while a rival's conflicting
/// OPEN writes the recovery record, or after it.
fn close_against_revocation(during_the_record: bool) -> Result<Vec<u32>> {
    let mut fixture = Fixture::frozen()?;
    let root = fixture.root.clone();
    // The recovery book is where the lapsed client's right to reclaim is
    // given up before its state is taken: the server is between the two
    // while it writes.
    fixture.export.recover_from(&root)?;
    let f = std::sync::Arc::new(fixture);
    let mut holder = f.peer()?;
    let held = open_item(&f, &mut holder, b"holder", READ_ACCESS, DENY_WRITE, true)?;
    assert_eq!(held.status, 0);
    let open = open_stateid(&held)?;
    // CLOSE goes by handle: a LOOKUP would wait on the directory instead.
    let found = run(&f, &mut holder, &with_item(&[&[GETFH]]))?;
    assert_eq!(found.status, 0);
    // PUTROOTFH and two LOOKUPs, then GETFH and its handle.
    let mut close = vec![PUTFH];
    close.extend_from_slice(found.words().get(8..).ok_or(BAD_XDR)?);
    let mut last = vec![CLOSE, 0];
    last.extend_from_slice(&open);
    let close = [close, last];
    f.pause(&holder, PAUSED)?;
    f.scan(Fixture::clock());
    let mut rival = f.peer()?;
    let holder = std::sync::Arc::new(std::sync::Mutex::new(holder));
    let answers = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let send = {
        let (f, holder, answers) = (f.clone(), holder.clone(), answers.clone());
        move || -> Result<()> {
            let mut holder = crate::sync::lock(&holder)?;
            let status = run(&f, &mut holder, &close)?.status;
            crate::sync::lock(&answers)?.push(status);
            Ok(())
        }
    };
    let _armed = during_the_record.then(|| {
        let mut during = Some(send.clone());
        crate::seam::arm_site(move |at| {
            if matches!(at, crate::seam::Site::StageBefore)
                && let Some(send) = during.take()
            {
                // It is answered while the record is still being written.
                let _ = std::thread::spawn(send).join();
            }
        })
    });
    let granted = open_item(&f, &mut rival, b"rival", WRITE_ACCESS, DENY_NONE, false)?;
    assert_eq!(granted.status, 0, "the lapsed holder must not block");
    if !during_the_record {
        send()?;
    }
    let seen = crate::sync::lock(&answers)?.clone();
    Ok(seen)
}

/// §18.38.3: "When a stateid is freed that had been associated with revoked
/// locks, by sending the FREE_STATEID operation, the client acknowledges the
/// loss of those locks.  This allows the server, once all such revoked state
/// is acknowledged, to allow that client again to reclaim locks". §8.4.2: the
/// record says the lease expired "and there has been no acknowledgment, via
/// FREE_STATEID, of such revocation", so after a restart the reclaim is
/// NFS4ERR_NO_GRACE.
#[test]
fn a_revoked_client_that_freed_nothing_cannot_reclaim_after_a_restart() -> Result<()> {
    for opens_again in [false, true] {
        let mut before = Fixture::new()?;
        let book = before.root.clone();
        before.export.recover_from(&book)?;
        before.export.core.freeze_for_test();
        let peer = |f: &Fixture, owner: &[u8]| -> Result<Peer> {
            let (session, client) = f.owned_session(owner, 256, 8192, 256)?;
            let mut peer = Peer {
                session,
                client,
                serial: 0,
            };
            assert_eq!(f.call(&mut peer, &[&[58, 0]], &[])?.status, 0);
            Ok(peer)
        };
        let mut a = peer(&before, b"alice")?;
        first_lock(&before, &mut a, b"a-lock")?;
        before.pause(&a, PAUSED)?;
        before.scan(Fixture::clock());
        let mut b = peer(&before, b"bob")?;
        let opened = open_item(&before, &mut b, b"b", BOTH_ACCESS, DENY_NONE, false)?;
        let granted = lock_item(&before, &mut b, &open_stateid(&opened)?, b"b-lock", (5, 10))?;
        assert_eq!(granted.status, 0, "B takes what A's lapsed lease held");
        let seen = before.sequence_only(&mut a)?;
        assert_eq!(seen.flags & SOME_STATE_REVOKED, SOME_STATE_REVOKED);
        if opens_again {
            // A acknowledges nothing and takes unrelated new state.
            let other = open_file(&before, &mut a, b"other", b"owner", (BOTH_ACCESS, 0), true)?;
            assert_eq!(other.status, 0);
        }

        let mut after = Fixture::new()?;
        fs::write(after.root.join("item"), b"")?;
        after.export.recover_from(&book)?;
        let (session, client) = after.owned_session(b"alice", 256, 8192, 256)?;
        let mut a = Peer {
            session,
            client,
            serial: 0,
        };
        let mut reclaim = Output::default();
        reclaim.words(&[18, 0, BOTH_ACCESS, DENY_NONE]);
        reclaim.quad(a.client.0);
        reclaim.opaque(b"owner")?;
        reclaim.words(PREVIOUS);
        let reply = after.call(&mut a, &FH_ITEM, &[&reclaim.0])?;
        assert_eq!(
            reply.status,
            crate::status::NO_GRACE.0,
            "opens_again={opens_again}"
        );
        drop(before);
    }
    Ok(())
}
