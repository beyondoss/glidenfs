//! What the server keeps about owners, and what walking its grants costs.
use glidenfs_kernels::ownership::{
    LEASE_MS, OwnerId,
    server::{Event, MAX_GRANTS, MAX_WAITERS, Reply, Server, step},
};
use std::time::{Duration, Instant};

fn ask(server: Server, owner: u64, node: &[u64], now: u64) -> (Server, Reply) {
    let event = Event::Grant {
        owner: OwnerId(owner),
        boot: 1,
        node: node.to_vec(),
        busy: Vec::new(),
        revoked: false,
        room: u64::MAX,
    };
    step(server, event, now)
}

fn access(server: Server, who: u64, node: &[u64], now: u64) -> (Server, Reply) {
    let event = Event::Access {
        who: OwnerId(who),
        touched: vec![node.to_vec()],
        moves: false,
    };
    step(server, event, now)
}

/// An owner's lease ends with a grant recalled, a waiter's turn and a sleep
/// announced: nothing about it stays.
#[test]
fn nothing_is_kept_about_an_ended_owner() {
    let (server, _) = ask(Server::new(), 1, &[1], 0);
    let (server, _) = ask(server, 2, &[2], 0);
    // Owner 1 waits for owner 2, and is asked to give its own back.
    let (server, _) = access(server, 1, &[2], 0);
    let (server, _) = access(server, 2, &[1], 0);
    let (server, _) = step(server, Event::WillSleep { owner: OwnerId(1) }, 0);
    let (server, _) = step(server, Event::LeaseEnded { owner: OwnerId(1) }, 0);
    // The platform's word ends the sleep, not the lease.
    let (server, _) = step(server, Event::Woke { owner: OwnerId(1) }, 0);
    assert!(server.grants.iter().all(|g| g.owner != 1));
    assert!(server.logs.iter().all(|l| l.owner != 1));
    assert!(server.waiters.iter().all(|w| w.who != 1));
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
    let (server, _) = ask(Server::new(), 1, &[1], 0);
    let (server, reply) = access(server, 2, &[1], 0);
    assert_eq!(reply, Reply::Wait);
    let (server, _) = step(server, Event::LeaseEnded { owner: OwnerId(1) }, 0);
    let (server, _) = step(server, Event::Tick, LEASE_MS);
    assert!(server.waiters.is_empty(), "{:?}", server.waiters);
    assert!(server.cooled.is_empty());
    let (_, reply) = ask(server, 3, &[1], LEASE_MS);
    assert!(matches!(reply, Reply::Granted { .. }), "{reply:?}");
}

#[test]
fn grants_are_bounded_and_the_walk_over_them_is_timed() {
    // Folders eight deep that differ only at the end: the longest compare.
    let folder = |n: u64| [1, 2, 3, 4, 5, 6, 7, n];
    let mut server = Server::new();
    for n in 0..MAX_GRANTS as u64 {
        let (next, reply) = ask(server, n, &folder(n), 0);
        assert!(matches!(reply, Reply::Granted { .. }), "{n}: {reply:?}");
        server = next;
    }
    let (mut server, reply) = ask(server, 9_999_999, &folder(u64::MAX), 0);
    assert_eq!(reply, Reply::Refused);
    let rounds = 10_000;
    let started = Instant::now();
    for _ in 0..rounds {
        let (next, reply) = access(server, 9_999_999, &folder(u64::MAX), 0);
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
    let (mut server, _) = ask(Server::new(), 1, &[1], 0);
    for n in 0..MAX_WAITERS as u64 + 10 {
        let (next, reply) = access(server, 2, &[1, n], 0);
        assert_eq!(reply, Reply::Wait);
        server = next;
    }
    assert_eq!(server.waiters.len(), MAX_WAITERS);
}

/// F17: a request that is let through leaves the client's other waits alone.
#[test]
fn an_admitted_request_keeps_the_others_place() {
    let (server, _) = ask(Server::new(), 1, &[1], 0);
    let (server, _) = access(server, 2, &[1], 0);
    let (server, reply) = access(server, 2, &[9], 0);
    assert_eq!(reply, Reply::Admit);
    assert_eq!(server.waiters.len(), 1, "{:?}", server.waiters);
}
