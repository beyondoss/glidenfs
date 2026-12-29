//! Courtesy clients through the COMPOUND dispatcher (RFC 8881 §§8.3, 8.4.3,
//! 18.46.3). Every expectation below comes from the quoted RFC text.
use super::*;
use crate::{
    ids::ClientId,
    status::{BAD_SESSION, DELAY, DENIED, LOCKED, SHARE_DENIED, STALE_CLIENT},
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
const WRITE_OP: u32 = 38;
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
            export: export.into(),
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
/// conflicting lock from being granted", and the server "may free all locks
/// held for the client": the whole client goes, sessions and client ID.
///
/// The requests are the ones a Linux 6.1 client was captured sending when it
/// came back: with its client ID kept, it opened the file again and resent,
/// under the new open stateid, the WRITE it had made under its lock, so the
/// program never learned that the lock was lost. None of them may be served.
#[test]
fn a_write_under_a_taken_lock_cannot_come_back_under_a_new_open() -> Result<()> {
    let f = Fixture::frozen()?;
    let mut a = f.peer()?;
    let (open, lock) = first_lock(&f, &mut a, b"a-lock")?;
    let got = run(&f, &mut a, &with_item(&[&[GETFH]]))?;
    // PUTROOTFH, LOOKUP and LOOKUP results, then GETFH's.
    let fh = Input(got.rest.get(32..).ok_or(BAD_XDR)?)
        .opaque(128)?
        .to_vec();
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock());
    let mut b = f.peer()?;
    let opened = open_item(&f, &mut b, b"b", BOTH_ACCESS, DENY_NONE, false)?;
    assert_eq!(opened.status, 0);
    let granted = lock_item(&f, &mut b, &open_stateid(&opened)?, b"b-lock", (5, 10))?;
    assert_eq!(granted.status, 0, "the paused client must not block B");
    let before = fs::read(f.root.join("item"))?;

    let write = |f: &Fixture, a: &mut Peer, under: &Stateid| -> Result<u32> {
        // WRITE at 0, FILE_SYNC4, four bytes.
        let mut op = vec![WRITE_OP];
        op.extend_from_slice(under);
        op.extend_from_slice(&[0, 0, 2, 4, u32::from_be_bytes(*b"lost")]);
        Ok(run(f, a, &with_item(&[op.as_slice()]))?.status)
    };
    let reopened = open_by_handle(&f, &mut a, &fh, b"owner", (BOTH_ACCESS, DENY_NONE))?;
    let under_lock = write(&f, &mut a, &lock)?;
    // PUTFH's result, then OPEN's status and stateid.
    let new_open = match reopened.status {
        0 => reopened.stateid_after(4)?,
        _ => open,
    };
    let resent = write(&f, &mut a, &new_open)?;
    assert_eq!(
        (reopened.status, under_lock, resent),
        (BAD_SESSION.0, BAD_SESSION.0, BAD_SESSION.0),
        "OPEN, WRITE under the lock, WRITE under the new open"
    );
    assert_eq!(
        fs::read(f.root.join("item"))?,
        before,
        "nothing was written"
    );
    // The client ID went too: A starts again with EXCHANGE_ID.
    assert_eq!(
        f.create_session(a.client, 2, 256).map(drop),
        Err(STALE_CLIENT)
    );
    Ok(())
}

/// §8.4.3 as above, for a share reservation. §9.7: an OPEN whose access
/// conflicts with a held deny mode is NFS4ERR_SHARE_DENIED while that holder
/// is live; an expired holder "[does] not prevent" it. All the holder had
/// goes: an open of another file that conflicted with nothing too.
#[test]
fn an_open_conflicting_with_a_paused_clients_share_deny_is_granted() -> Result<()> {
    let f = Fixture::frozen()?;
    let mut a = f.peer()?;
    let held = open_item(&f, &mut a, b"owner", READ_ACCESS, DENY_WRITE, true)?;
    assert_eq!(held.status, 0);
    let other = open_file(&f, &mut a, b"item2", b"other", (BOTH_ACCESS, 0), true)?;
    assert_eq!(other.status, 0);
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
    assert!(!f.export.has_state(a.client), "nothing of A is left");
    assert_eq!(f.sequence_only(&mut a)?.status, BAD_SESSION.0);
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
/// conflicting lock is granted over it, as the first time.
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
    assert_eq!(f.sequence_only(&mut a)?.status, BAD_SESSION.0);
    Ok(())
}

/// §8.4.3: no expired client's lock prevents a conflicting one, however many
/// stand in its way: every one of them is ended before it is granted.
#[test]
fn a_lock_over_two_paused_clients_ends_both() -> Result<()> {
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
        clients.push(p);
    }
    f.scan(Fixture::clock());
    let mut b = f.peer()?;
    let opened = open_item(&f, &mut b, b"b", BOTH_ACCESS, DENY_NONE, false)?;
    let taken = lock_item(&f, &mut b, &open_stateid(&opened)?, b"b-lock", (0, 200))?;
    assert_eq!(taken.status, 0);
    for mut p in clients {
        assert_eq!(f.sequence_only(&mut p)?.status, BAD_SESSION.0);
    }
    Ok(())
}

/// READ of 16 bytes at 0 on "item" with the anonymous stateid.
fn anonymous_read(f: &Fixture, peer: &mut Peer) -> Result<Reply> {
    let op = [READ, 0, 0, 0, 0, 0, 0, 16];
    run(f, peer, &with_item(&[op.as_slice()]))
}

/// §9.1.2: an anonymous READ is refused (NFS4ERR_LOCKED) while "a conflicting
/// share reservation" is held, and §8.4.3: state of an expired lease does "not
/// prevent" a conflicting request. So while A's lease is current its
/// deny-READ open refuses B's anonymous READ; once A has lapsed the READ is
/// served and A is ended; a deny-WRITE open conflicts with no READ, so a
/// lapsed holder of one keeps it.
#[test]
fn an_anonymous_read_ends_only_a_lapsed_client_that_denies_read() -> Result<()> {
    for (deny, ended) in [(DENY_READ, true), (DENY_WRITE, false)] {
        let f = Fixture::frozen()?;
        let mut a = f.peer()?;
        let held = open_item(&f, &mut a, b"owner", READ_ACCESS, deny, true)?;
        let open = open_stateid(&held)?;
        let mut b = f.peer()?;
        let live = anonymous_read(&f, &mut b)?.status;
        assert_eq!(live == LOCKED.0, ended, "deny {deny}, A's lease current");
        f.pause(&a, PAUSED)?;
        f.scan(Fixture::clock());
        let mut b = f.peer()?;
        assert_eq!(
            anonymous_read(&f, &mut b)?.status,
            0,
            "deny {deny}, A lapsed"
        );
        let closed = close_open(&f, &mut a, &open)?.status;
        assert_eq!(
            closed,
            if ended { BAD_SESSION.0 } else { 0 },
            "deny {deny}: A's CLOSE"
        );
    }
    Ok(())
}

/// The same on an export with a recovery book: the READ waits for the lapsed
/// client's record to leave the disk (§8.4.3) and is then served, not told to
/// retry.
#[test]
fn an_anonymous_read_on_a_recovering_export_ends_the_lapsed_deny_read_client() -> Result<()> {
    let mut f = Fixture::frozen()?;
    let book = f.root.clone();
    f.export_mut()?.recover_from(&book)?;
    let mut a = f.peer()?;
    open_item(&f, &mut a, b"owner", READ_ACCESS, DENY_READ, true)?;
    f.pause(&a, PAUSED)?;
    f.scan(Fixture::clock());
    let mut b = f.peer()?;
    assert_eq!(anonymous_read(&f, &mut b)?.status, 0, "A lapsed");
    assert_eq!(f.sequence_only(&mut a)?.status, BAD_SESSION.0);
    Ok(())
}

/// §8.4.3: a courtesy client is kept "for a considerable period" only. When
/// one courtesy client's hold runs out and it is expired, another, lapsed
/// later, keeps its place and resumes with its lock.
#[test]
fn expiring_one_courtesy_client_leaves_another_and_its_lock() -> Result<()> {
    let f = Fixture::frozen()?;
    let mut kept = f.peer()?;
    let (_, lock) = first_lock(&f, &mut kept, b"kept-lock")?;
    let mut old = f.peer()?;
    let opened = open_item(&f, &mut old, b"old", READ_ACCESS, DENY_NONE, false)?;
    assert_eq!(opened.status, 0);
    f.pause(&old, 3500)?;
    f.pause(&kept, PAUSED)?;
    let now = Fixture::clock();
    f.scan(now);
    // Past the first client's 24 hours, inside the second's.
    f.scan(now + 24 * 3600 - 1500);
    assert!(!f.export.holds_courtesy(old.client), "expired");
    assert!(f.export.holds_courtesy(kept.client), "kept");
    assert_eq!(unlock_item(&f, &mut kept, &lock)?.status, 0);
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
/// conflicting lock from being granted".
/// A lock that conflicts with nothing the lapsed client holds takes nothing
/// from it: a different byte range, a different file, two read locks. One
/// that does conflict (a write lock against a read lock, a read against a
/// write, two writes) ends the client.
#[test]
fn a_lock_ends_a_lapsed_holder_only_where_it_conflicts() -> Result<()> {
    struct Case {
        name: &'static str,
        held: u32,
        file: &'static [u8],
        range: (u64, u64),
        kind: u32,
        ended: bool,
    }
    let case = |name, held, file, range, kind, ended| Case {
        name,
        held,
        file,
        range,
        kind,
        ended,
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
        ended,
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
        let unlocked = unlock_item(&f, &mut a, &lock)?;
        let expected = if ended { BAD_SESSION.0 } else { 0 };
        assert_eq!(unlocked.status, expected, "{case}: A's LOCKU");
    }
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
// prevent such a conflicting lock from being granted". A paused client's deny-read open of a removed file yields to
// a conflicting open by handle, which is granted; the file is still open by a
// third client, whose handle stays valid.
#[test]
fn ending_a_courtesy_client_leaves_a_removed_files_other_openers_the_handle() -> Result<()> {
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
    fixture.export_mut()?.recover_from(&root)?;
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

/// A holder that comes back before its end is under way, here while the rival's
/// own record is written, keeps what it has. One that comes back while the
/// server deletes its record is told to wait (NFS4ERR_DELAY, §15.1.1.3): it
/// must not resume with state that is going. One that comes back after finds
/// its session gone. None is told the stateid never existed (BAD_STATEID).
#[test]
fn a_close_that_meets_the_end_of_its_client_is_never_told_the_open_is_unknown() -> Result<()> {
    // The rival's open writes two records: its own, then the loser's deletion.
    for (during_write, expected) in [(Some(0), 0), (Some(1), DELAY.0), (None, BAD_SESSION.0)] {
        assert_eq!(
            close_against_end(during_write)?,
            [expected],
            "during record write {during_write:?}"
        );
    }
    Ok(())
}

/// What a lapsed holder's CLOSE is answered, sent during that record write of a
/// rival's conflicting OPEN, or with `None` after the OPEN.
fn close_against_end(during_write: Option<usize>) -> Result<Vec<u32>> {
    let mut fixture = Fixture::frozen()?;
    let root = fixture.root.clone();
    // The lapsed client's record leaves the recovery book before its state
    // is taken: the server is between the two while it writes.
    fixture.export_mut()?.recover_from(&root)?;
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
    let _armed = during_write.map(|mut ahead| {
        let mut during = Some(send.clone());
        crate::seam::arm_site(move |at| {
            if !matches!(at, crate::seam::Site::StageBefore) {
                return;
            }
            if ahead > 0 {
                ahead -= 1;
            } else if let Some(send) = during.take() {
                // It is answered while the record is still being written.
                let _ = std::thread::spawn(send).join();
            }
        })
    });
    let granted = open_item(&f, &mut rival, b"rival", WRITE_ACCESS, DENY_NONE, false)?;
    assert_eq!(granted.status, 0, "the lapsed holder must not block");
    if during_write.is_none() {
        send()?;
    }
    let seen = crate::sync::lock(&answers)?.clone();
    Ok(seen)
}

/// §8.4.3 edge condition 1: once another is granted what a lapsed client
/// held, "the server must reject a reclaim from client A with
/// NFS4ERR_NO_GRACE" after a restart: its record left the disk first.
#[test]
fn a_client_ended_by_a_conflict_cannot_reclaim_after_a_restart() -> Result<()> {
    let mut before = Fixture::new()?;
    let book = before.root.clone();
    before.export_mut()?.recover_from(&book)?;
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

    let mut after = Fixture::new()?;
    fs::write(after.root.join("item"), b"")?;
    after.export_mut()?.recover_from(&book)?;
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
    assert_eq!(reply.status, crate::status::NO_GRACE.0);
    drop(before);
    Ok(())
}
