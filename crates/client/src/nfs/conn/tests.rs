//! The shared connection against a server that answers as it is told: unit
//! tests, as no real server can be made to reorder, stall or cut on demand.
#![allow(clippy::expect_used, reason = "a step that fails is a failed test")]
use super::super::{Kept, KeptRef, OpenId, OpenState, Opened, Unkept};
#[path = "../../../tests/memory/mod.rs"]
mod memory;
use super::{
    super::{Client, ClientId, Config, Error, Limits, Session, SessionId, Store, Unique},
    Call, Channel,
};
use crate::nfs::rpc::{Cred, Route};
use glidenfs_kernels::opcode::OpCode;
use glidenfs_wire::xdr::{Input, Output};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Barrier, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};

use memory::Memory;

fn listen() -> (TcpListener, Route) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let route = Route {
        server: listener.local_addr().expect("address"),
        privileged_port: false,
        stall: Duration::from_secs(10),
    };
    (listener, route)
}

fn accept(listener: &TcpListener) -> TcpStream {
    listener.accept().expect("accept").0
}

/// No connection waits to be accepted.
fn no_more(listener: &TcpListener) {
    listener.set_nonblocking(true).expect("nonblocking");
    assert!(listener.accept().is_err(), "one connection too many");
}

/// One call as the server reads it: its xid and COMPOUND4args. None once the
/// client is gone.
fn read_call(stream: &mut TcpStream) -> Option<(u32, Vec<u8>)> {
    let mut mark = [0; 4];
    stream.read_exact(&mut mark).ok()?;
    let length = (u32::from_be_bytes(mark) & !(1 << 31)) as usize;
    let mut record = vec![0; length];
    stream.read_exact(&mut record).ok()?;
    let mut x = Input(&record);
    let xid = x.word().expect("xid");
    for _ in 0..6 {
        x.word().expect("call header");
    }
    x.opaque(400).expect("credential");
    x.word().expect("verifier");
    x.word().expect("verifier");
    Some((xid, x.0.to_vec()))
}

fn reply(stream: &mut TcpStream, xid: u32, body: &[u8]) {
    let mut out = Output::default();
    let length = u32::try_from(24 + body.len()).expect("length");
    // Mark, xid, REPLY, accepted, AUTH_NONE verifier, success.
    out.words(&[1 << 31 | length, xid, 1, 0, 0, 0, 0]);
    out.0.extend_from_slice(body);
    // A client that is gone is what some tests look for.
    drop(stream.write_all(&out.0));
}

fn waits(stream: &TcpStream, within: Duration) -> bool {
    let within = Timespec::try_from(within).expect("timeout");
    let mut fds = [PollFd::new(stream, PollFlags::IN)];
    poll(&mut fds, Some(&within)).expect("poll") > 0
}

fn answer(call: Call) -> Vec<u8> {
    call.receive().expect("a reply").body().to_vec()
}

fn send(channel: &Channel, payload: u32) -> Call {
    let cred = Cred::default();
    channel.send(&cred, &payload.to_be_bytes()).expect("sent")
}

#[test]
fn many_threads_get_their_own_replies_out_of_order() {
    let (listener, route) = listen();
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        while let Some(first) = read_call(&mut stream) {
            let mut batch = vec![first];
            while waits(&stream, Duration::from_millis(1)) {
                let Some(next) = read_call(&mut stream) else {
                    break;
                };
                batch.push(next);
            }
            for (xid, args) in batch.iter().rev() {
                reply(&mut stream, *xid, args);
            }
        }
        no_more(&listener);
    });
    let channel = Arc::new(Channel::new(route, Duration::from_secs(20)));
    let callers: Vec<_> = (0..32_u32)
        .map(|caller| {
            let channel = Arc::clone(&channel);
            thread::spawn(move || {
                for n in 0..200 {
                    let payload = caller << 16 | n;
                    let call = send(&channel, payload);
                    assert_eq!(answer(call), payload.to_be_bytes());
                }
            })
        })
        .collect();
    for caller in callers {
        caller.join().expect("caller");
    }
    drop(channel);
    server.join().expect("server");
}

/// Whoever reads leaves as soon as its own reply is here: the others must be
/// woken to go on, one after the other.
#[test]
fn the_reading_passes_on_when_the_reader_leaves() {
    const CALLS: u32 = 16;
    let (listener, route) = listen();
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        let calls: Vec<_> = (0..CALLS).filter_map(|_| read_call(&mut stream)).collect();
        for (xid, args) in calls {
            thread::sleep(Duration::from_millis(10));
            reply(&mut stream, xid, &args);
        }
    });
    // A wake-up that is lost costs the whole patience.
    let channel = Arc::new(Channel::new(route, Duration::from_secs(60)));
    let sent = Arc::new(Barrier::new(CALLS as usize));
    let began = Instant::now();
    let callers: Vec<_> = (0..CALLS)
        .map(|n| {
            let (channel, sent) = (Arc::clone(&channel), Arc::clone(&sent));
            thread::spawn(move || {
                let call = send(&channel, n);
                sent.wait();
                assert_eq!(answer(call), n.to_be_bytes());
            })
        })
        .collect();
    for caller in callers {
        caller.join().expect("caller");
    }
    assert!(began.elapsed() < Duration::from_secs(5), "a lost wake-up");
    server.join().expect("server");
}

#[test]
fn a_slow_call_does_not_fail_the_connection_while_others_are_answered() {
    let (listener, mut route) = listen();
    route.stall = Duration::from_millis(500);
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        let (slow, args) = read_call(&mut stream).expect("the slow call");
        let began = Instant::now();
        while began.elapsed() < Duration::from_millis(1500) {
            let (xid, args) = read_call(&mut stream).expect("a quick call");
            thread::sleep(Duration::from_millis(50));
            reply(&mut stream, xid, &args);
        }
        reply(&mut stream, slow, &args);
        while let Some((xid, args)) = read_call(&mut stream) {
            reply(&mut stream, xid, &args);
        }
        no_more(&listener);
    });
    let channel = Arc::new(Channel::new(route, Duration::from_secs(20)));
    let slow = send(&channel, 0);
    let waiting = thread::spawn(move || answer(slow));
    while !waiting.is_finished() {
        assert_eq!(answer(send(&channel, 1)), 1_u32.to_be_bytes());
    }
    assert_eq!(waiting.join().expect("slow"), 0_u32.to_be_bytes());
    drop(channel);
    server.join().expect("server");
}

/// A server that cannot send stops reading. A sender must read meanwhile, or
/// neither moves until the send gives up.
#[test]
fn a_sender_reads_while_the_server_cannot_take_more() {
    const REPLIES: u32 = 16;
    const LARGE: usize = 8 << 20;
    let (listener, mut route) = listen();
    route.stall = Duration::from_secs(5);
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        let calls: Vec<_> = (0..REPLIES)
            .filter_map(|_| read_call(&mut stream))
            .collect();
        let body = vec![0; 1 << 20];
        for (xid, _) in calls {
            reply(&mut stream, xid, &body);
        }
        let (xid, args) = read_call(&mut stream).expect("the large call");
        reply(
            &mut stream,
            xid,
            args.first_chunk::<4>().expect("four bytes"),
        );
    });
    let channel = Channel::new(route, Duration::from_secs(20));
    let small: Vec<_> = (0..REPLIES).map(|n| send(&channel, n)).collect();
    let large = channel
        .send(&Cred::default(), &vec![7; LARGE])
        .expect("sent while replies wait");
    assert_eq!(answer(large), [7; 4]);
    for call in small {
        assert_eq!(answer(call).len(), 1 << 20);
    }
    server.join().expect("server");
}

/// A reply to SEQUENCE alone: COMPOUND4res with one result (RFC 8881 §18.46).
fn sequenced() -> Vec<u8> {
    let mut out = Output::default();
    // Status, empty tag, one result: SEQUENCE, OK, session ID, sequence,
    // slot, highest slot, target, flags.
    out.words(&[0, 0, 1, 53, 0, 7, 7, 7, 7, 1, 0, 0, 0, 0]);
    out.0
}

/// Calls out on a connection that fails, here because none is answered within
/// the patience, are each sent once more, byte for byte, on one new
/// connection: the time to do so runs from the failure, not from the send.
#[test]
fn every_call_out_is_sent_again_once_after_the_connection_fails() {
    const CALLS: u32 = 8;
    let (listener, route) = listen();
    let server = thread::spawn(move || {
        let mut first = accept(&listener);
        let mut before: Vec<_> = (0..CALLS)
            .filter_map(|_| read_call(&mut first))
            .map(|(_, args)| args)
            .collect();
        let mut second = accept(&listener);
        let mut after = Vec::new();
        while let Some((xid, args)) = read_call(&mut second) {
            reply(&mut second, xid, &sequenced());
            after.push(args);
        }
        before.sort();
        after.sort();
        assert_eq!(before, after);
        no_more(&listener);
    });
    let store = Arc::new(Memory::default());
    store
        .set_session(Session {
            client: ClientId(1),
            id: SessionId([7; 16]),
            slots: CALLS,
            reclaim: crate::nfs::Reclaim::Done,
            limits: Some(Limits {
                lease: Duration::from_secs(90),
                read: 1 << 20,
                write: 1 << 20,
            }),
        })
        .expect("kept");
    let config = Config {
        route,
        owner: b"test".to_vec(),
        verifier: 1,
        slots: CALLS,
        patience: Duration::from_secs(1),
        unanswered: Vec::new(),
    };
    let client = Arc::new(Client::connect(config, store).expect("no wire traffic"));
    let callers: Vec<_> = (0..CALLS)
        .map(|_| {
            let client = Arc::clone(&client);
            thread::spawn(move || client.renew().map(drop))
        })
        .collect();
    for caller in callers {
        caller.join().expect("caller").expect("answered after all");
    }
    assert_eq!(client.counts.connection_errors.load(Ordering::Relaxed), 1);
    drop(client);
    server.join().expect("server");
}

fn words(out: &[u32]) -> Vec<u8> {
    let mut x = Output::default();
    x.words(out);
    x.0
}

/// The reply to one call of a client that the server does not know yet:
/// EXCHANGE_ID, CREATE_SESSION, or a SEQUENCE with what follows it. `args` is
/// COMPOUND4args with an empty tag.
fn met(args: &[u8]) -> Vec<u8> {
    let mut x = Input(args);
    let [_, _, count, first] = [(); 4].map(|()| x.word().expect("head"));
    if first == OpCode::ExchangeId.wire() {
        // Client 2, sequence 1, not confirmed.
        words(&[0, 0, 1, first, 0, 0, 2, 1, 0])
    } else if first == OpCode::CreateSession.wire() {
        let granted = [9, 9, 9, 9, 1, 0, 0, 0, 0, 0, 0, 8];
        [words(&[0, 0, 1, first, 0]), words(&granted)].concat()
    } else if count == 1 {
        sequenced()
    } else {
        let reclaimed = OpCode::ReclaimComplete.wire();
        let ran = [0, 0, 2, 53, 0, 9, 9, 9, 9, 1, 0, 0, 0, 0, reclaimed, 0];
        words(&ran)
    }
}

/// The session a call is made under, if it is made under one.
fn under(args: &[u8]) -> Option<[u8; 16]> {
    let mut x = Input(args);
    let [_, _, _, first] = [(); 4].map(|()| x.word().expect("head"));
    (first == OpCode::Sequence.wire()).then(|| x.fixed().expect("session"))
}

/// Calls out when the machine is copied never go on the original's session
/// again: one that may be made twice is made on the copy's own, any other
/// fails and is counted.
#[test]
fn a_call_out_at_the_copy_is_never_sent_again_on_the_original_session() {
    let (listener, route) = listen();
    let (out, both) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let mut first = accept(&listener);
        for _ in 0..2 {
            read_call(&mut first).expect("a call out");
        }
        out.send(()).expect("told");
        assert!(read_call(&mut first).is_none(), "sent after the copy");
        let mut second = accept(&listener);
        let mut named = 0;
        while let Some((xid, args)) = read_call(&mut second) {
            assert_ne!(under(&args), Some([7; 16]), "on the original's session");
            let remove = words(&[OpCode::Remove.wire()]);
            assert!(!args.windows(4).any(|w| w == remove), "made twice");
            if args.windows(8).any(|w| w == b"the-copy") {
                named += 1;
            }
            reply(&mut second, xid, &met(&args));
        }
        assert_eq!(named, 1, "one EXCHANGE_ID as the copy");
    });
    let store = Arc::new(Memory::default());
    store
        .set_session(Session {
            client: ClientId(1),
            id: SessionId([7; 16]),
            slots: 8,
            reclaim: crate::nfs::Reclaim::Done,
            limits: Some(Limits {
                lease: Duration::from_secs(90),
                read: 1 << 20,
                write: 1 << 20,
            }),
        })
        .expect("kept");
    let config = Config {
        route,
        owner: b"original".to_vec(),
        verifier: 1,
        slots: 8,
        patience: Duration::from_secs(5),
        unanswered: Vec::new(),
    };
    let client = Arc::new(Client::connect(config, store).expect("no wire traffic"));
    let renewed = {
        let client = Arc::clone(&client);
        thread::spawn(move || client.renew().map(drop))
    };
    let removed = {
        let client = Arc::clone(&client);
        thread::spawn(move || {
            let mut request = client.request(Unique(5), &|| ());
            request.remove(&Cred::default(), b"folder", b"name")
        })
    };
    both.recv().expect("both calls out");
    client.copied(b"the-copy".to_vec()).expect("kept");
    renewed.join().expect("renewing").expect("made again");
    let removed = removed.join().expect("removing");
    assert!(matches!(removed, Err(Error::Indeterminate)), "{removed:?}");
    assert_eq!(client.counts.abandoned.load(Ordering::Relaxed), 1);
    drop(client);
    server.join().expect("server");
}
