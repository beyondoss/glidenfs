//! What the server keeps about owners, and what walking its grants costs.
#![allow(clippy::panic, reason = "a wrong reply fails the test")]
use glidenfs_kernels::ownership::{
    Boot, GrantId, LEASE, Millis, NodeId, OwnerId, Position, Principal,
    room::{Disk, LEAST, SHARE, Takes, listing, promised, takes},
    server::{
        CLIENT_GRANTS, Cooled, Event, Grant, MAX_CHAINS, MAX_COOLED, MAX_GRANTS, MAX_LOGS,
        MAX_WAITERS, Reason, Reply, Server, moves_below, step,
    },
};
use std::time::{Duration, Instant};

/// A volume that keeps room for any number of grants.
const PLENTY: Disk = Disk {
    blocks: u64::MAX,
    inodes: u64::MAX,
};

fn owner(n: u64) -> OwnerId {
    OwnerId(u128::from(n))
}

fn chain(node: &[u64]) -> Vec<NodeId> {
    node.iter().copied().map(NodeId).collect()
}

fn run(server: Server, event: Event, now: Millis) -> (Server, Reply) {
    let (server, out) = step(server, event, now);
    (server, out.reply)
}

fn ask(server: Server, who: u64, node: &[u64], now: Millis) -> (Server, Reply) {
    let event = Event::Grant {
        owner: owner(who),
        principal: Principal(who),
        boot: Boot(1),
        chain: chain(node),
        busy: Vec::new(),
        held: Vec::new(),
        moving: Vec::new(),
        taking: Vec::new(),
        revoked: false,
        stale: false,
        free: PLENTY,
    };
    run(server, event, now)
}

fn access(server: Server, who: u64, node: &[u64], now: Millis) -> (Server, Reply) {
    let event = Event::Access {
        who: owner(who),
        touched: vec![chain(node)],
        moves: false,
        stale: false,
    };
    run(server, event, now)
}

fn new() -> Server {
    Server::new(LEASE)
}

/// An owner is over with a grant recalled, a waiter's turn and a sleep
/// announced: nothing about it stays.
#[test]
fn nothing_is_kept_about_an_ended_owner() {
    let (server, _) = ask(new(), 1, &[1], Millis(0));
    let (server, _) = ask(server, 2, &[2], Millis(0));
    // Owner 1 waits for owner 2, and is asked to give its own back.
    let (server, _) = access(server, 1, &[2], Millis(0));
    let (server, _) = access(server, 2, &[1], Millis(0));
    let (server, _) = run(
        server,
        Event::WillSleep {
            owner: owner(1),
            boot: Boot(1),
        },
        Millis(0),
    );
    let (server, _) = run(server, Event::OwnerEnded { owner: owner(1) }, Millis(0));
    // The platform's word ends the sleep.
    let (server, _) = run(server, Event::Woke { owner: owner(1) }, Millis(0));
    assert!(server.grants.iter().all(|g| g.owner != owner(1)));
    assert!(server.logs.iter().all(|l| l.owner != owner(1)));
    assert!(server.waiters.iter().all(|w| w.who != owner(1)));
    assert!(server.sleeping.is_empty());
    assert!(
        server
            .recalled
            .iter()
            .all(|r| server.grants.iter().any(|g| g.number == *r))
    );
}

/// A sleep ends with the boot that announced it: nobody says WOKE for a mount
/// that booted again. The same boot heard again is still asleep.
#[test]
fn a_hello_from_a_later_boot_ends_the_sleep() {
    let sleeper = owner(1);
    let slept = Event::WillSleep {
        owner: sleeper,
        boot: Boot(1),
    };
    let hello = |boot| Event::Hello {
        owner: sleeper,
        principal: Principal(1),
        boot: Boot(boot),
    };
    // It holds nothing, so the server has no log to tell a newer boot by.
    let (server, _) = run(new(), slept, Millis(0));
    let (server, _) = run(server, hello(1), Millis(0));
    let (server, reply) = ask(server, 1, &[1], Millis(0));
    assert_eq!(reply, Reply::Refused(Reason::Sleeping));
    let (server, _) = run(server, hello(2), Millis(0));
    assert!(server.sleeping.is_empty());
    let (_, reply) = ask(server, 1, &[1], Millis(0));
    assert!(matches!(reply, Reply::Granted { .. }), "{reply:?}");
}

/// A client told to wait that never asks again does not keep a node from
/// being owned for ever.
#[test]
fn a_waiter_that_stops_asking_is_forgotten() {
    let (server, _) = ask(new(), 1, &[1], Millis(0));
    let (server, reply) = access(server, 2, &[1], Millis(0));
    assert_eq!(reply, Reply::Wait);
    let (server, _) = run(server, Event::OwnerEnded { owner: owner(1) }, Millis(0));
    let (server, _) = run(server, Event::Tick, LEASE);
    assert!(server.waiters.is_empty(), "{:?}", server.waiters);
    assert!(server.cooled.is_empty());
    let (_, reply) = ask(server, 3, &[1], LEASE);
    assert!(matches!(reply, Reply::Granted { .. }), "{reply:?}");
}

#[test]
fn grants_are_bounded_and_the_walk_over_them_is_timed() {
    // Folders eight deep that differ only at the end: the longest compare.
    let folder = |n: u64| [1, 2, 3, 4, 5, 6, 7, n];
    let mut server = new();
    for n in 0..MAX_GRANTS as u64 {
        server.grants.push(Grant {
            number: GrantId(n + 1),
            owner: owner(n),
            principal: Principal(n),
            node: chain(&folder(n)),
        });
    }
    let (mut server, reply) = ask(server, 9_999_999, &folder(u64::MAX), Millis(0));
    assert_eq!(reply, Reply::Refused(Reason::MaxGrants));
    let rounds = 10_000;
    let started = Instant::now();
    for _ in 0..rounds {
        let (next, reply) = access(server, 9_999_999, &folder(u64::MAX), Millis(0));
        assert_eq!(reply, Reply::Admit);
        server = next;
    }
    let each = started.elapsed() / rounds;
    println!("one access over {MAX_GRANTS} grants: {each:?}");
    // It runs under the export's one lock. Measured 6.5 us in release; the
    // bound allows a slow machine and an unoptimised build.
    assert!(each < Duration::from_micros(500), "{each:?}");
}

/// Under however many owner ids, one client is lent its share and no more;
/// another is lent beside it, and the first again once it gives one back.
#[test]
fn a_client_is_lent_its_share_and_no_more() {
    let ask = |server, owner_id: u64, client: u64, folder: u64| {
        let event = Event::Grant {
            owner: owner(owner_id),
            principal: Principal(client),
            boot: Boot(1),
            chain: chain(&[1, folder]),
            busy: Vec::new(),
            held: Vec::new(),
            moving: Vec::new(),
            taking: Vec::new(),
            revoked: false,
            stale: false,
            free: PLENTY,
        };
        run(server, event, Millis(0))
    };
    let mut server = new();
    // The root is contended, so that each folder is lent by itself.
    server.cooled.push(Cooled {
        node: chain(&[1]),
        whole: false,
        until: Millis(u64::MAX),
    });
    let share = CLIENT_GRANTS as u64;
    let mut first = None;
    for n in 0..share {
        let (next, reply) = ask(server, n, 1, n);
        let Reply::Granted { number, .. } = reply else {
            panic!("grant {n}: {reply:?}");
        };
        first.get_or_insert(number);
        server = next;
    }
    let (server, reply) = ask(server, share, 1, share);
    assert_eq!(reply, Reply::Refused(Reason::Share));
    let (server, reply) = ask(server, share + 1, 2, share + 1);
    assert!(matches!(reply, Reply::Granted { .. }), "{reply:?}");
    let Some(number) = first else {
        panic!("nothing was lent");
    };
    let release = Event::Release {
        owner: owner(0),
        number,
    };
    let (server, _) = run(server, release, Millis(0));
    let (_, reply) = ask(server, share, 1, share);
    assert!(matches!(reply, Reply::Granted { .. }), "{reply:?}");
}

/// F18: one client touching file after file under a grant adds rows only up to
/// the bound, and is told to wait all the same.
#[test]
fn waiters_are_bounded() {
    let (mut server, _) = ask(new(), 1, &[1], Millis(0));
    for n in 0..MAX_WAITERS as u64 + 10 {
        let (next, reply) = access(server, 2, &[1, n], Millis(0));
        assert_eq!(reply, Reply::Wait);
        server = next;
    }
    assert_eq!(server.waiters.len(), MAX_WAITERS);
}

/// F17: a request that is let through leaves the client's other waits alone.
#[test]
fn an_admitted_request_keeps_the_others_place() {
    let (server, _) = ask(new(), 1, &[1], Millis(0));
    let (server, _) = access(server, 2, &[1], Millis(0));
    let (server, reply) = access(server, 2, &[9], Millis(0));
    assert_eq!(reply, Reply::Admit);
    assert_eq!(server.waiters.len(), 1, "{:?}", server.waiters);
}

/// What is kept for the grants is never more than the volume has free: each
/// grant has its own, a second one of the same owner too, a smaller one where
/// less is left and none where that is next to nothing. A change that ran
/// leaves that much less kept.
#[test]
fn room_is_promised_once() {
    let ask = |server, who, node: &[u64], free| {
        let event = Event::Grant {
            owner: owner(who),
            principal: Principal(who),
            boot: Boot(1),
            chain: chain(node),
            busy: vec![chain(&[1, 9])],
            held: Vec::new(),
            moving: Vec::new(),
            taking: Vec::new(),
            revoked: false,
            stale: false,
            free,
        };
        run(server, event, Millis(0))
    };
    let free = |shares: u64, more: u64| Disk {
        blocks: shares * SHARE.blocks + more,
        inodes: PLENTY.inodes,
    };
    let kept = |server: &Server| promised(&server.grants, &server.rooms, None).blocks;
    // Half of what is free and not kept is offered.
    let (server, reply) = ask(new(), 1, &[1, 2], free(2, 0));
    let Reply::Granted { number, room, .. } = reply else {
        panic!("{reply:?}");
    };
    assert_eq!(room, SHARE);
    // A second grant needs room of its own.
    let (_, reply) = ask(server.clone(), 2, &[1, 3], free(1, 2 * LEAST.blocks - 1));
    assert_eq!(reply, Reply::Refused(Reason::NoRoom));
    let (two, reply) = ask(server.clone(), 2, &[1, 3], free(1, 2 * LEAST.blocks));
    assert!(
        matches!(reply, Reply::Granted { room, .. } if room.blocks == LEAST.blocks),
        "{reply:?}"
    );
    assert_eq!(kept(&two), SHARE.blocks + LEAST.blocks);
    let took = takes(Takes::Write {
        offset: 1,
        len: 4096,
    });
    assert_eq!(took.blocks, 3, "two blocks and one of the extent tree");
    let server = ran(server, number, 1, Some((number, took)));
    assert_eq!(kept(&server), SHARE.blocks - took.blocks);
}

/// Change `seq` of owner 1, under grant `number`, is told to run and does.
fn ran(server: Server, number: GrantId, seq: u64, took: Option<(GrantId, Disk)>) -> Server {
    let change = Event::Change {
        owner: owner(1),
        boot: Boot(1),
        number,
        seq: Position(seq),
        took: took.map_or_else(Disk::default, |(_, took)| took),
    };
    let (server, reply) = run(server, change, Millis(0));
    assert_eq!(reply, Reply::Apply { seq: Position(seq) });
    let finished = Event::Finished {
        owner: owner(1),
        seq: Position(seq),
        errno: None,
        took,
    };
    run(server, finished, Millis(0)).0
}

/// Audit 10 M1: a server that restarts runs every change past the saved
/// position again, so its mark lists their room as not yet taken; a save takes
/// it, and no earlier.
#[test]
fn a_restart_is_given_the_room_of_every_change_not_saved() {
    let (server, reply) = ask(Server::new(LEASE), 1, &[1], Millis(0));
    let Reply::Granted { number, room, .. } = reply else {
        panic!("{reply:?}");
    };
    let took = Disk {
        blocks: 3,
        inodes: 1,
    };
    let server = ran(server, number, 1, Some((number, took)));
    let server = ran(server, number, 2, Some((number, took)));
    let at = |server: &Server, upto| {
        let rows = listing(
            &server.grants,
            &server.rooms,
            &server.taken,
            owner(1),
            Position(upto),
        );
        rows.first().map(|row| row.left.blocks)
    };
    assert_eq!(at(&server, 0), Some(room.blocks));
    let sync = |server, upto| {
        let asked = Event::Sync {
            owner: owner(1),
            upto: Position(upto),
        };
        run(server, asked, Millis(0))
    };
    let done = |server, upto| {
        let done = Event::SyncDone {
            owner: owner(1),
            upto: Position(upto),
        };
        run(server, done, Millis(0)).0
    };
    let (server, reply) = sync(server, 1);
    assert!(
        matches!(reply, Reply::Flush { upto, .. } if upto == Position(2)),
        "{reply:?}"
    );
    // Asked for and not done: neither change is saved.
    assert_eq!(at(&server, 0), Some(room.blocks));
    // What runs beside the flush is not what it saves.
    let server = ran(server, number, 3, Some((number, took)));
    assert_eq!(at(&server, 0), Some(room.blocks));
    assert_eq!(at(&server, 2), Some(room.blocks - 6));
    let server = done(server, 2);
    assert_eq!(at(&server, 2), Some(room.blocks - 6));
    let (server, _) = sync(server, 3);
    let server = done(server, 3);
    assert_eq!(at(&server, 3), Some(room.blocks - 9), "all is saved");
}

/// Audit 11 N1: a holder is not trusted to SYNC. What the server keeps to
/// restart its changes is a row for the grant, however many they are.
#[test]
fn a_holder_that_never_syncs_is_remembered_in_one_row_a_grant() {
    let (server, reply) = ask(Server::new(LEASE), 1, &[1], Millis(0));
    let Reply::Granted { number, room, .. } = reply else {
        panic!("{reply:?}");
    };
    let took = Disk {
        blocks: 0,
        inodes: 1,
    };
    let server = (1..=1_000).fold(server, |server, seq| {
        ran(server, number, seq, Some((number, took)))
    });
    assert_eq!(server.taken.len(), 1);
    let rows = listing(
        &server.grants,
        &server.rooms,
        &server.taken,
        owner(1),
        Position(0),
    );
    assert_eq!(rows.first().map(|row| row.left.inodes), Some(room.inodes));
}

/// Audit 11 L11-1: a change past what is left to its grant is not to run, so
/// that it takes nothing kept for another.
#[test]
fn a_change_past_its_grants_room_is_refused() {
    let (server, reply) = ask(Server::new(LEASE), 1, &[1], Millis(0));
    let Reply::Granted { number, room, .. } = reply else {
        panic!("{reply:?}");
    };
    let change = |took| Event::Change {
        owner: owner(1),
        boot: Boot(1),
        number,
        seq: Position(1),
        took,
    };
    let (_, reply) = run(server.clone(), change(room), Millis(0));
    assert_eq!(reply, Reply::Apply { seq: Position(1) }, "all of it");
    for past in [
        Disk {
            blocks: room.blocks + 1,
            ..room
        },
        Disk {
            inodes: room.inodes + 1,
            ..room
        },
    ] {
        let (_, reply) = run(server.clone(), change(past), Millis(0));
        assert_eq!(reply, Reply::NoRoom { seq: Position(1) });
    }
}

/// Audit 10 M-1: a restarted server says so to every HELLO until a change of
/// the log is told to run.
#[test]
fn a_restarted_server_says_so_until_a_change_runs() {
    let (server, reply) = ask(Server::new(LEASE), 1, &[1], Millis(0));
    let Reply::Granted { number, .. } = reply else {
        panic!("{reply:?}");
    };
    let restarted = |server: Server| {
        let hello = Event::Hello {
            owner: owner(1),
            principal: Principal(1),
            boot: Boot(1),
        };
        let (server, reply) = run(server, hello, Millis(0));
        let Reply::Greeted { restarted, .. } = reply else {
            panic!("{reply:?}");
        };
        (server, restarted)
    };
    let (server, said) = restarted(server);
    assert!(!said);
    let (server, _) = run(server, Event::Restarted, Millis(0));
    let (server, said) = restarted(server);
    assert!(said);
    let (server, said) = restarted(server);
    assert!(said, "and again");
    // Its change is refused until its names are looked up, and again once
    // they are dropped; whoever is refused is told to send them (audit 12
    // A12-1, N-2).
    let change = || Event::Change {
        owner: owner(1),
        boot: Boot(1),
        number,
        seq: Position(1),
        took: Disk::default(),
    };
    let (server, reply) = run(server, change(), Millis(0));
    assert_eq!(reply, Reply::NamesWanted);
    let (server, _) = run(server, Event::Named { owner: owner(1) }, Millis(0));
    let (server, said) = restarted(server);
    assert!(said, "until a change runs");
    let (server, _) = run(server, Event::Dropped { owner: owner(1) }, Millis(0));
    let (server, reply) = run(server, change(), Millis(0));
    assert_eq!(reply, Reply::NamesWanted);
    let (server, said) = restarted(server);
    assert!(said);
    let (server, _) = run(server, Event::Named { owner: owner(1) }, Millis(0));
    let server = ran(server, number, 1, None);
    let (server, said) = restarted(server);
    assert!(!said);
    // Dropped part way through, with changes run.
    let (server, _) = run(server, Event::Dropped { owner: owner(1) }, Millis(0));
    assert!(restarted(server).1);
}

/// On a short volume one client's grants keep at most half of what is free,
/// so another is still lent with room.
#[test]
fn one_client_keeps_at_most_half_of_what_is_free() {
    let ask = |server, who: u64, client: u64, node: u64| {
        let event = Event::Grant {
            owner: owner(who),
            principal: Principal(client),
            boot: Boot(1),
            chain: chain(&[1, node]),
            busy: vec![chain(&[1, 99])],
            held: Vec::new(),
            moving: Vec::new(),
            taking: Vec::new(),
            revoked: false,
            stale: false,
            free: Disk {
                blocks: 2 * SHARE.blocks,
                inodes: PLENTY.inodes,
            },
        };
        run(server, event, Millis(0))
    };
    let (server, reply) = ask(new(), 1, 1, 2);
    assert!(matches!(reply, Reply::Granted { .. }), "{reply:?}");
    // Its half is kept: under however many owner ids.
    let (server, reply) = ask(server, 2, 1, 3);
    assert_eq!(reply, Reply::Refused(Reason::Share));
    let (_, reply) = ask(server, 3, 2, 3);
    assert!(
        matches!(reply, Reply::Granted { room, .. } if room.blocks == SHARE.blocks / 2),
        "{reply:?}"
    );
}

/// No GRANT makes a table larger than one that is read back: not more logs,
/// and not more folders in the grants' chains.
#[test]
fn a_grant_past_the_tables_limits_is_refused() {
    let mut server = new();
    for n in 0..MAX_LOGS as u64 {
        let (next, reply) = ask(server, n, &[n], Millis(0));
        let Reply::Granted { number, .. } = reply else {
            panic!("{n}: {reply:?}");
        };
        let release = Event::Release {
            owner: owner(n),
            number,
        };
        server = run(next, release, Millis(0)).0;
    }
    assert_eq!(server.logs.len(), MAX_LOGS);
    let (server, reply) = ask(server, 1_000_000, &[1_000_000], Millis(0));
    assert_eq!(reply, Reply::Refused(Reason::MaxGrants));
    // An owner that has its row still borrows.
    let (_, reply) = ask(server, 7, &[7], Millis(0));
    assert!(matches!(reply, Reply::Granted { .. }), "{reply:?}");

    let mut server = new();
    server.grants.push(Grant {
        number: GrantId(1),
        owner: owner(1),
        principal: Principal(1),
        node: chain(&vec![1; MAX_CHAINS - 1]),
    });
    server.last = GrantId(1);
    let (server, reply) = ask(server, 2, &[2, 3], Millis(0));
    assert_eq!(reply, Reply::Refused(Reason::MaxGrants));
    let (_, reply) = ask(server, 2, &[2], Millis(0));
    assert!(matches!(reply, Reply::Granted { .. }), "{reply:?}");
}

/// F5: an owner whose change failed keeps nothing anyone must wait for.
#[test]
fn a_failed_owner_is_not_waited_for() {
    let (server, reply) = ask(new(), 1, &[1], Millis(0));
    let Reply::Granted { number, .. } = reply else {
        panic!("{reply:?}");
    };
    let change = Event::Change {
        owner: owner(1),
        boot: Boot(1),
        number,
        seq: Position(1),
        took: Disk::default(),
    };
    let (server, _) = run(server, change, Millis(0));
    let failed = Event::Finished {
        owner: owner(1),
        seq: Position(1),
        errno: Some(5),
        took: None,
    };
    let (server, _) = run(server, failed, Millis(0));
    let (_, reply) = access(server, 2, &[1], Millis(0));
    assert_eq!(reply, Reply::Admit);
}

/// How deep owner 1 is lent on the chain to `node`.
fn lent(server: &Server, node: &[u64]) -> Option<usize> {
    match ask(server.clone(), 1, node, Millis(0)).1 {
        Reply::Granted { depth, .. } => Some(depth),
        Reply::Refused(_) => None,
        other => panic!("{other:?}"),
    }
}

/// Owner 1 gives back the root it was lent, after `touched` of others.
fn taken_back(touched: impl IntoIterator<Item = Vec<u64>>) -> Server {
    let (mut server, reply) = ask(new(), 1, &[0], Millis(0));
    let Reply::Granted { number, .. } = reply else {
        panic!("{reply:?}");
    };
    for node in touched {
        let (next, reply) = access(server, 2, &node, Millis(0));
        assert_eq!(reply, Reply::Wait);
        assert!(next.cooled.len() <= MAX_COOLED);
        server = next;
    }
    let release = Event::Release {
        owner: owner(1),
        number,
    };
    let (server, _) = run(server, release, Millis(0));
    assert!(server.grants.is_empty());
    server
}

/// After a take back only the touched place and the folders above it stay
/// unlent: what is beside and below it is lent at the next ask.
#[test]
fn only_the_touched_place_is_kept_from_the_holder() {
    let server = taken_back([vec![0, 1, 2]]);
    // The one who waited is gone: only what it contended is left to say.
    let (server, _) = run(server, Event::Gone { who: owner(2) }, Millis(0));
    for above in [&[0][..], &[0, 1], &[0, 1, 2]] {
        assert_eq!(lent(&server, above), None, "{above:?}");
    }
    assert_eq!(lent(&server, &[0, 3]), Some(2));
    assert_eq!(lent(&server, &[0, 1, 4]), Some(3));
    assert_eq!(lent(&server, &[0, 1, 2, 9]), Some(4));
}

/// A client that touches more places than the list holds grows nothing and
/// frees none of them.
#[test]
fn a_full_list_of_places_forgets_none() {
    let places: Vec<Vec<u64>> = (0..3 * MAX_COOLED as u64)
        .map(|n| vec![0, 7, 100 + n])
        .collect();
    let server = taken_back(places.clone());
    let (server, _) = run(server, Event::Gone { who: owner(2) }, Millis(0));
    for place in &places {
        assert_eq!(lent(&server, place), None, "{place:?}");
    }
    assert_eq!(lent(&server, &[0]), None);
    assert_eq!(lent(&server, &[0, 3]), Some(2));
}

/// A REMOVE or RENAME of something whose folder is not known leaves its own
/// sender's grant alone unless it is a folder, which may hold what is lent.
#[test]
fn a_name_that_is_not_a_folders_takes_nothing_of_its_senders() {
    let (server, _) = ask(new(), 1, &[1], Millis(0));
    for (folder, expected) in [(false, Reply::Admit), (true, Reply::Wait)] {
        let event = Event::Access {
            who: owner(1),
            touched: vec![Vec::new()],
            moves: moves_below(folder),
            stale: false,
        };
        let (next, reply) = run(server.clone(), event, Millis(0));
        assert_eq!(reply, expected, "{folder}");
        assert_eq!(next.recalled.is_empty(), !folder);
    }
}

/// Every refusal names what stands against the folder.
#[test]
fn a_refusal_says_why() {
    let why = |server: &Server, who, node: &[u64]| match ask(server.clone(), who, node, Millis(0)).1
    {
        Reply::Refused(reason) => reason,
        other => panic!("{other:?}"),
    };
    let (held, _) = ask(new(), 1, &[1], Millis(0));
    assert_eq!(why(&held, 1, &[1, 2]), Reason::OverlapOwn);
    assert_eq!(why(&held, 2, &[1, 2]), Reason::OverlapOther);
    let (waited, _) = access(held, 2, &[1], Millis(0));
    let (cooling, _) = run(waited, Event::OwnerEnded { owner: owner(1) }, Millis(0));
    assert_eq!(why(&cooling, 3, &[1]), Reason::Waiter);
    let (cooled, _) = run(cooling, Event::Gone { who: owner(2) }, Millis(0));
    assert_eq!(why(&cooled, 3, &[1]), Reason::Cooled);
    for (busy, held, revoked, reason) in [
        (vec![chain(&[1, 2])], Vec::new(), false, Reason::BusyRunning),
        (Vec::new(), vec![chain(&[1, 2])], false, Reason::BusyHeld),
        (Vec::new(), vec![Vec::new()], false, Reason::BusyUnplaced),
        (Vec::new(), Vec::new(), true, Reason::Revoked),
    ] {
        let event = Event::Grant {
            owner: owner(1),
            principal: Principal(1),
            boot: Boot(1),
            chain: chain(&[1]),
            busy,
            held,
            moving: Vec::new(),
            taking: Vec::new(),
            revoked,
            stale: false,
            free: PLENTY,
        };
        assert_eq!(run(new(), event, Millis(0)).1, Reply::Refused(reason));
    }
}

/// What was read before a name was taken away is read again: nothing is taken
/// back or waited for on its account.
#[test]
fn a_move_read_before_a_name_was_taken_is_read_again() {
    let (server, _) = ask(new(), 1, &[1], Millis(0));
    for moves in [false, true] {
        let event = Event::Access {
            who: owner(2),
            touched: vec![chain(&[1, 2])],
            moves,
            stale: true,
        };
        let (next, reply) = run(server.clone(), event, Millis(0));
        assert_eq!(reply, Reply::Again, "{moves}");
        assert!(
            next.recalled.is_empty() && next.waiters.is_empty(),
            "{moves}"
        );
    }
}

/// While a name in a folder is taken, nothing below that folder is lent,
/// however deep: what the name shows may be on the way there. The folder
/// beside it is.
#[test]
fn nothing_below_a_folder_is_lent_while_a_name_in_it_is_taken() {
    for (asked, lent) in [
        (&[1, 2, 3][..], false),
        (&[1, 2, 3, 4], false),
        (&[1, 5], true),
    ] {
        let event = Event::Grant {
            owner: owner(1),
            principal: Principal(1),
            boot: Boot(1),
            chain: chain(asked),
            busy: Vec::new(),
            held: Vec::new(),
            moving: Vec::new(),
            taking: vec![chain(&[1, 2])],
            revoked: false,
            stale: false,
            free: PLENTY,
        };
        let reply = run(new(), event, Millis(0)).1;
        match lent {
            true => assert!(
                matches!(reply, Reply::Granted { .. }),
                "{asked:?} {reply:?}"
            ),
            false => assert_eq!(reply, Reply::Refused(Reason::Moving), "{asked:?}"),
        }
    }
}

/// Audit 12 L12-2: the clock of a recalled grant does not run against an owner
/// that waits in line for its first slot after a restart, and does once it has
/// had one.
#[test]
fn waiting_in_line_is_not_held_against_an_owner() {
    let overdue_after = |seated: bool| {
        let (server, _) = ask(new(), 1, &[1], Millis(0));
        let (server, _) = run(server, Event::Restarted, Millis(0));
        // It is back: one the grace passed over is ended, not fenced.
        let hello = Event::Hello {
            owner: owner(1),
            principal: Principal(1),
            boot: Boot(1),
        };
        let (server, _) = run(server, hello, Millis(0));
        let (mut server, _) = run(server, Event::GraceOver, Millis(0));
        if seated {
            server = run(server, Event::Claimed { owner: owner(1) }, Millis(0)).0;
        }
        // Somebody asks for its folder twice a lease, for ten leases.
        let fenced = (0..=20).find(|half| {
            let now = Millis(half * LEASE.0 / 2);
            let queued = Event::Queued { owner: owner(1) };
            let waiting = std::mem::replace(&mut server, new());
            let waiting = run(waiting, queued, now).0;
            let access = Event::Access {
                who: owner(9),
                touched: vec![chain(&[1])],
                moves: false,
                stale: false,
            };
            server = run(waiting, access, now).0;
            server.logs.iter().any(|log| log.fenced.is_some())
        });
        // Never fenced means still holding, not gone without a word.
        assert!(fenced.is_some() || !server.grants.is_empty());
        fenced
    };
    assert_eq!(overdue_after(false), None);
    assert_eq!(overdue_after(true), Some(2));
}
