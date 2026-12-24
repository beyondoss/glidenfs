//! What the server keeps about owners, and what walking its grants costs.
#![allow(clippy::panic, reason = "a wrong reply fails the test")]
use glidenfs_kernels::ownership::{
    Boot, GrantId, LEASE, Millis, NodeId, OwnerId, Position, Principal,
    server::{Event, Grant, MAX_GRANTS, MAX_WAITERS, Reply, Server, step},
};
use std::time::{Duration, Instant};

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
        moving: Vec::new(),
        revoked: false,
        room: u64::MAX,
    };
    run(server, event, now)
}

fn access(server: Server, who: u64, node: &[u64], now: Millis) -> (Server, Reply) {
    let event = Event::Access {
        who: owner(who),
        touched: vec![chain(node)],
        moves: false,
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
    let (server, _) = run(server, Event::WillSleep { owner: owner(1) }, Millis(0));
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
            node: chain(&folder(n)),
        });
    }
    let (mut server, reply) = ask(server, 9_999_999, &folder(u64::MAX), Millis(0));
    assert_eq!(reply, Reply::Refused);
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

/// The volume has room for so many holders' unsent changes and no more.
#[test]
fn room_is_promised_once() {
    let ask = |server, who, node: &[u64], room| {
        let event = Event::Grant {
            owner: owner(who),
            principal: Principal(who),
            boot: Boot(1),
            chain: chain(node),
            busy: vec![chain(&[1, 9])],
            moving: Vec::new(),
            revoked: false,
            room,
        };
        run(server, event, Millis(0))
    };
    let (server, reply) = ask(new(), 1, &[1, 2], 1);
    assert!(matches!(reply, Reply::Granted { .. }), "{reply:?}");
    let (server, reply) = ask(server, 2, &[1, 3], 1);
    assert_eq!(reply, Reply::Refused);
    let (_, reply) = ask(server, 2, &[1, 3], 2);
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
    };
    let (server, _) = run(server, change, Millis(0));
    let failed = Event::Finished {
        owner: owner(1),
        seq: Position(1),
        errno: Some(5),
    };
    let (server, _) = run(server, failed, Millis(0));
    let (_, reply) = access(server, 2, &[1], Millis(0));
    assert_eq!(reply, Reply::Admit);
}
