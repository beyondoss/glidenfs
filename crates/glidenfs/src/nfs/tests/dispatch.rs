//! One connection's requests execute concurrently. Whoever has its reading
//! side admits each request (SEQUENCE takes the slot), so a retry that follows
//! on the same connection already finds it Running; what may wait for the disk
//! runs after the connection is armed again, and no thread ever waits to send
//! or for the peer. Real loopback TCP on the production event loop; a hook
//! (`seam::arm_before_operations`) holds a request mid-flight so the order is
//! exact and nothing sleeps for a race. Rows: verify/audit/concurrency.md.
#![allow(
    clippy::indexing_slicing,
    reason = "reply words at fixed offsets of a reply the test just read"
)]
use super::*;
use crate::{
    ids::ClientId,
    limits::CONNECTION_REPLIES,
    rpc::{
        Loop, ReplyFrame, Served,
        stream::{Memory, ReplyStream, socket::Socket},
    },
    seam::{self, Gate},
    session::test_principal,
};
use glidenfs_kernels::inflight::{CAPS, Caps};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const DELAY: u32 = 10008;
const WAIT: Duration = Duration::from_secs(10);
/// COMPOUND header words of a reply: xid, REPLY, accepted, verifier x2,
/// success; then the COMPOUND status, tag length and result count.
const REPLY_STATUS: usize = 6;
const SEQUENCE_STATUS: usize = 10;

/// A confirmed client with a session of `slots` slots and replies up to
/// `response` bytes.
/// A session ID as the wire carries it.
type SessionId = [u8; 16];

fn session_with(f: &Fixture, slots: u32, response: u32) -> Result<SessionId> {
    session_caching(f, slots, response, 0)
}

/// [`session_with`] whose slots cache replies up to `cached` bytes.
fn session_caching(f: &Fixture, slots: u32, response: u32, cached: u32) -> Result<SessionId> {
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(&random::<8>()?)?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    f.export.exchange(&arg.0, &mut reply)?;
    let client = ClientId(Input(&reply.0).quad()?);
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[1, 0]);
    for _ in 0..2 {
        arg.words(&[0, 8192, response, cached, 16, slots, 0]);
    }
    arg.words(&[0, 0]);
    let mut reply = Output::default();
    f.export
        .create_session(&arg.0, &mut reply, &mut Bindings::default())?;
    let session = Input(&reply.0).fixed()?;
    f.export.reclaim_completed(client)?;
    Ok(session)
}

/// One RPC call record (record mark included): `ops` after SEQUENCE on `slot`
/// at sequence ID `serial`.
fn call(
    f: &Fixture,
    session: SessionId,
    (xid, slot, serial): (u32, u32, u32),
    ops: &[&[u32]],
) -> Result<Vec<u8>> {
    let mut x = f.steps(session, serial, ops)?;
    // sa_slotid and sa_highest_slotid sit after the session and sequence IDs.
    x.patch(36, slot)?;
    x.patch(40, slot)?;
    let mut record = Output::default();
    // AUTH_SYS (stamp, no machine name, uid and gid 1000, no groups), then
    // an AUTH_NONE verifier.
    record.words(&[0, xid, 0, 2, 100003, 4, 1, 1, 20, 0, 0, 1000, 1000, 0, 0, 0]);
    record.0.extend_from_slice(&x.0);
    let mark = 0x8000_0000 | u32::try_from(record.0.len() - 4).map_err(std::io::Error::other)?;
    record.patch(0, mark)?;
    Ok(record.0)
}

/// PUTROOTFH, LOOKUP v000, LOOKUP name: the export's file `name`.
fn file(name: &[u8; 3]) -> [Vec<u32>; 3] {
    [
        vec![24],
        vec![15, 4, 0x7630_3030],
        vec![15, 3, u32::from_be_bytes([name[0], name[1], name[2], 0])],
    ]
}

fn read_reply(stream: &mut TcpStream) -> Result<(u32, Vec<u32>)> {
    let mut mark = [0; 4];
    stream.read_exact(&mut mark)?;
    let len = (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize;
    let mut body = vec![0; len];
    stream.read_exact(&mut body)?;
    let words: Vec<u32> = body
        .chunks_exact(4)
        .map(|w| u32::from_be_bytes([w[0], w[1], w[2], w[3]]))
        .collect();
    Ok((words[0], words))
}

/// An operation that can block, so it runs after the connection is armed:
/// TEST_STATEID of nothing.
const ON_A_WORKER: &[u32] = &[55, 0];

/// Run `body` against `f`'s export on an event loop, with at most `requests`
/// of it in flight.
fn with_loop<T>(f: &Fixture, requests: u32, body: impl FnOnce(&Served) -> Result<T>) -> Result<T> {
    let event_loop = Loop::new()?;
    let served = event_loop.serve(Arc::clone(&f.export), Box::new(|| {}));
    served.set_caps(Caps { requests, ..CAPS });
    let result = body(&served);
    served.close();
    let drained = served.closed_within(WAIT);
    event_loop.shutdown(std::time::Duration::from_secs(60));
    let result = result?;
    assert!(drained, "a connection did not end");
    Ok(result)
}

/// Add `socket` as an admitted peer's connection.
fn add(served: &Served, socket: &Arc<Socket>) -> std::io::Result<()> {
    served.add(
        Arc::clone(socket),
        Some(Arc::new(test_principal())),
        Box::new(()),
    )
}

/// Serve one connection of `f`'s export, run `client` against it, and end the
/// connection.
fn serve<T>(
    f: &Fixture,
    requests: u32,
    client: impl FnOnce(&mut TcpStream, &TcpStream, &Served) -> Result<T>,
) -> Result<T> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut stream = TcpStream::connect(listener.local_addr()?)?;
    let (peer, _) = listener.accept()?;
    peer.set_nodelay(true)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(WAIT))?;
    let socket = Arc::new(Socket::new(peer.try_clone()?, false));
    with_loop(f, requests, |served| {
        add(served, &socket)?;
        let _close = Close(stream.try_clone()?);
        client(&mut stream, &peer, served)
    })
}

struct Close(TcpStream);
impl Drop for Close {
    fn drop(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

/// RFC 8881 §2.10.6.1 ("RPC requests can be executed by the replier in any
/// order"): two requests on different slots of one connection both make
/// progress. The first is held inside its operations until the second's reply
/// has arrived; a connection that ran one request at a time never sends it.
#[test]
fn two_slots_of_one_connection_execute_at_once_and_answer_in_completion_order() -> Result<()> {
    let f = Fixture::new()?;
    let session = session_with(&f, 4, 8192)?;
    let gate = Arc::new(Gate::default());
    let _hold = {
        let gate = Arc::clone(&gate);
        seam::arm_before_operations(crate::testing::AsSession::id(session), move |slot, _| {
            if slot == 0 {
                gate.wait(WAIT);
            }
            Box::new(())
        })
    };
    let _release = gate.opens_on_drop();
    serve(&f, 4, |client, _, _| {
        let mut wire = call(&f, session, (1, 0, 1), &[ON_A_WORKER])?;
        wire.extend(call(&f, session, (2, 1, 1), &[ON_A_WORKER])?);
        client.write_all(&wire)?;
        let (xid, second) = read_reply(client)?;
        assert_eq!(
            xid, 2,
            "the held request cannot have answered first: {second:08x?}"
        );
        assert_eq!((second[REPLY_STATUS], second[SEQUENCE_STATUS]), (0, 0));
        gate.open();
        let (xid, first) = read_reply(client)?;
        assert_eq!(xid, 1);
        assert_eq!((first[REPLY_STATUS], first[SEQUENCE_STATUS]), (0, 0));
        Ok(())
    })
}

/// RFC 8881 §2.10.6.2: "A retry might be sent while the original request is
/// still in progress on the replier. The replier SHOULD deal with the issue
/// by returning NFS4ERR_DELAY as the reply to SEQUENCE". The retry follows the
/// original on the same connection while the original's operations are held:
/// the reader has already taken the slot, so the retry is DELAY, and the
/// operations ran once.
#[test]
fn a_retry_behind_its_original_on_one_connection_is_delayed_not_run_twice() -> Result<()> {
    let f = Fixture::new()?;
    let session = session_with(&f, 4, 8192)?;
    let gate = Arc::new(Gate::default());
    let runs = Arc::new(AtomicUsize::new(0));
    let _hold = {
        let (gate, runs) = (Arc::clone(&gate), Arc::clone(&runs));
        seam::arm_before_operations(crate::testing::AsSession::id(session), move |_, _| {
            runs.fetch_add(1, Ordering::SeqCst);
            gate.wait(WAIT);
            Box::new(())
        })
    };
    let _release = gate.opens_on_drop();
    serve(&f, 4, |client, _, _| {
        let mut wire = call(&f, session, (1, 0, 1), &[ON_A_WORKER])?;
        wire.extend(call(&f, session, (2, 0, 1), &[ON_A_WORKER])?);
        client.write_all(&wire)?;
        let (xid, retry) = read_reply(client)?;
        assert_eq!((xid, retry[SEQUENCE_STATUS]), (2, DELAY));
        gate.open();
        let (xid, original) = read_reply(client)?;
        assert_eq!((xid, original[SEQUENCE_STATUS]), (1, 0));
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        Ok(())
    })
}

/// A connection-bound operation (DESTROY_SESSION reads and changes this
/// connection's bindings, RFC 8881 §18.37.3) does not wait behind a request that is held in flight on
/// another slot. It also meets that request: "If there are outstanding
/// requests... the replier MAY return NFS4ERR_DELAY", so the session, which the
/// held request keeps alive, is not destroyed.
#[test]
fn a_connection_operation_runs_beside_a_held_request() -> Result<()> {
    let f = Fixture::new()?;
    let session = session_with(&f, 4, 8192)?;
    let gate = Arc::new(Gate::default());
    let slots = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _hold = {
        let (gate, slots) = (Arc::clone(&gate), Arc::clone(&slots));
        seam::arm_before_operations(crate::testing::AsSession::id(session), move |slot, _| {
            if let Ok(mut seen) = slots.lock() {
                seen.push(slot);
            }
            if slot == 0 {
                gate.wait(WAIT);
            }
            Box::new(())
        })
    };
    let _release = gate.opens_on_drop();
    serve(&f, 4, |client, _, _| {
        let mut destroy = vec![44];
        destroy.extend(
            session
                .chunks_exact(4)
                .map(|w| u32::from_be_bytes([w[0], w[1], w[2], w[3]])),
        );
        let mut wire = call(&f, session, (1, 0, 1), &[ON_A_WORKER])?;
        wire.extend(call(&f, session, (2, 1, 1), &[&destroy])?);
        client.write_all(&wire)?;
        let (xid, destroyed) = read_reply(client)?;
        assert_eq!((xid, destroyed[REPLY_STATUS]), (2, DELAY));
        gate.open();
        assert_eq!(read_reply(client)?.0, 1);
        let mut ran = slots.lock().map(|seen| seen.clone()).unwrap_or_default();
        ran.sort_unstable();
        assert_eq!(ran, [0, 1]);
        Ok(())
    })
}

/// A volume never has more requests in flight than its cap, what is over it
/// waits and is answered, and a connection under the cap does overlap: two
/// requests are held until both are inside their operations (a connection
/// that ran them one by one never gets there and the wait times out).
#[test]
fn executing_requests_are_bounded_by_the_volumes_cap() -> Result<()> {
    const CAP: u32 = 3;
    let f = Fixture::new()?;
    let session = session_with(&f, 12, 8192)?;
    let (running, widest, arrived) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(Gate::default()),
    );
    let met = Arc::new(AtomicBool::new(false));
    let _hold = {
        let (running, widest, arrived, met) = (
            Arc::clone(&running),
            Arc::clone(&widest),
            Arc::clone(&arrived),
            Arc::clone(&met),
        );
        seam::arm_before_operations(crate::testing::AsSession::id(session), move |slot, _| {
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            widest.fetch_max(now, Ordering::SeqCst);
            if slot < 2 {
                // Both of the first two requests must be in here at once.
                if now >= 2 {
                    arrived.open();
                }
                if arrived.wait(WAIT) {
                    met.store(true, Ordering::SeqCst);
                }
            } else {
                std::thread::sleep(Duration::from_millis(20));
            }
            Box::new(Leave(Arc::clone(&running)))
        })
    };
    serve(&f, CAP, |client, _, served| {
        let mut wire = Vec::new();
        for slot in 0..12 {
            wire.extend(call(&f, session, (slot + 1, slot, 1), &[ON_A_WORKER])?);
        }
        client.write_all(&wire)?;
        for _ in 0..12 {
            let (_, reply) = read_reply(client)?;
            assert_eq!((reply[REPLY_STATUS], reply[SEQUENCE_STATUS]), (0, 0));
        }
        assert!(served.busy() <= CAP as usize);
        Ok(())
    })?;
    assert!(met.load(Ordering::SeqCst), "two requests never overlapped");
    assert!(widest.load(Ordering::SeqCst) <= CAP as usize);
    Ok(())
}

struct Leave(Arc<AtomicUsize>);
impl Drop for Leave {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Threads are the loop's, not the connections': a thousand idle connections
/// hold none, and the one that speaks is answered.
#[test]
fn idle_connections_hold_no_thread() -> Result<()> {
    const IDLE_CONNECTIONS: usize = 400;
    let f = Fixture::new()?;
    let session = session_with(&f, 4, 8192)?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    with_loop(&f, CAPS.requests, |served| {
        let mut clients = Vec::new();
        for _ in 0..IDLE_CONNECTIONS {
            let client = TcpStream::connect(listener.local_addr()?)?;
            let (peer, _) = listener.accept()?;
            add(served, &Arc::new(Socket::new(peer, false)))?;
            clients.push(client);
        }
        assert_eq!(served.connections(), IDLE_CONNECTIONS);
        let client = clients
            .last_mut()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        client.set_read_timeout(Some(WAIT))?;
        client.write_all(&call(&f, session, (1, 0, 1), &[ON_A_WORKER])?)?;
        assert_eq!(read_reply(client)?.0, 1);
        let deadline = Instant::now() + WAIT;
        while served.live() > 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(served.live(), 1, "one thread waits for all of them");
        Ok(())
    })
}

/// A client that stops reading holds up its own connection, never a worker:
/// with far fewer workers than requests, every request still executes and
/// every worker is free again while the replies sit unwritten behind a full
/// socket. The replies are not lost: the client reads all of them afterwards.
#[test]
fn a_client_that_never_reads_holds_no_worker() -> Result<()> {
    const REQUESTS: u32 = 16;
    const SIZE: usize = 65536;
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![7; SIZE])?;
    let session = session_with(&f, 16, 69632)?;
    let started = Arc::new(AtomicUsize::new(0));
    let _count = count_runs(session, &started);
    serve(&f, 2, |client, server, served| {
        rustix::net::sockopt::set_socket_send_buffer_size(server, 4096)?;
        rustix::net::sockopt::set_socket_recv_buffer_size(&*client, 4096)?;
        let [root, v000, name] = file(b"big");
        // READ with the anonymous stateid, from offset 0, the whole file.
        let read = [25, 0, 0, 0, 0, 0, 0, 65536];
        let ops: [&[u32]; 4] = [&root, &v000, &name, &read];
        let mut wire = Vec::new();
        for n in 0..REQUESTS {
            wire.extend(call(&f, session, (n + 1, n, 1), &ops)?);
        }
        client.set_nonblocking(true)?;
        let mut sent = 0;
        let deadline = Instant::now() + WAIT;
        // The request bytes are small; the replies are what fill the socket.
        while sent < wire.len() && Instant::now() < deadline {
            match client.write(&wire[sent..]) {
                Ok(n) => sent += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Err(e.into()),
            }
        }
        client.set_nonblocking(false)?;
        assert_eq!(sent, wire.len());
        let deadline = Instant::now() + WAIT;
        while (started.load(Ordering::SeqCst) < REQUESTS as usize || served.busy() != 0)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        let (began, held) = (started.load(Ordering::SeqCst), served.busy());
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..REQUESTS {
            let (xid, reply) = read_reply(client)?;
            assert_eq!(
                reply[SEQUENCE_STATUS], 0,
                "{reply:x?} began {began} held {held}"
            );
            seen.insert(xid);
        }
        assert_eq!(began, REQUESTS as usize, "held {held}");
        assert_eq!(held, 0, "a worker is waiting to send");
        assert_eq!(seen.len(), REQUESTS as usize);
        Ok(())
    })
}

/// Start counting the requests of `session` whose operations run. A READ that
/// would block runs twice and counts once.
fn count_runs(session: SessionId, runs: &Arc<AtomicUsize>) -> impl Drop {
    let runs = Arc::clone(runs);
    let seen = std::sync::Mutex::new(std::collections::HashSet::new());
    seam::arm_before_operations(
        crate::testing::AsSession::id(session),
        move |slot, serial| {
            if seen
                .lock()
                .is_ok_and(|mut seen| seen.insert((slot, serial)))
            {
                runs.fetch_add(1, Ordering::SeqCst);
            }
            Box::new(())
        },
    )
}

/// Shrink both socket buffers, so a reply the client does not read stays in
/// the server.
fn narrow(client: &TcpStream, server: &TcpStream) -> Result<()> {
    rustix::net::sockopt::set_socket_send_buffer_size(server, 4096)?;
    rustix::net::sockopt::set_socket_recv_buffer_size(client, 4096)?;
    Ok(())
}

/// Room again, so what was held back arrives without small-window stalls.
fn widen(client: &TcpStream, server: &TcpStream) -> Result<()> {
    rustix::net::sockopt::set_socket_send_buffer_size(server, 1 << 20)?;
    rustix::net::sockopt::set_socket_recv_buffer_size(client, 1 << 20)?;
    Ok(())
}

/// READ, with the anonymous stateid from offset 0, the whole of `big`.
fn read_big(f: &Fixture, session: SessionId, id: (u32, u32, u32)) -> Result<Vec<u8>> {
    let [root, v000, name] = file(b"big");
    call(
        f,
        session,
        id,
        &[&root, &v000, &name, &[25, 0, 0, 0, 0, 0, 0, 65536]],
    )
}

/// Wait until `value` is `at_least` and has then not moved for a while.
fn settled(value: &AtomicUsize, at_least: usize) -> usize {
    let deadline = Instant::now() + WAIT;
    let (mut last, mut since) = (0, Instant::now());
    while Instant::now() < deadline
        && (last < at_least || since.elapsed() < Duration::from_millis(500))
    {
        let now = value.load(Ordering::SeqCst);
        if now != last {
            (last, since) = (now, Instant::now());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    last
}

/// R5: a connection's reader stops at `CONNECTION_REPLIES` requests running
/// or waiting to be sent. Two sessions give one connection 64 slots of READs
/// while its client reads nothing: half stay unread until it reads.
#[test]
fn a_connection_stops_being_read_at_its_budget() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![7; 65536])?;
    let sessions = [session_with(&f, 32, 69632)?, session_with(&f, 32, 69632)?];
    let runs = Arc::new(AtomicUsize::new(0));
    let _count = sessions.map(|session| count_runs(session, &runs));
    serve(&f, CAPS.requests, |client, server, _| {
        narrow(client, server)?;
        let mut xid = 0;
        for session in sessions {
            for slot in 0..32 {
                xid += 1;
                client.write_all(&read_big(&f, session, (xid, slot, 1))?)?;
            }
        }
        let ran = settled(&runs, CONNECTION_REPLIES);
        assert!(
            (CONNECTION_REPLIES..=CONNECTION_REPLIES + 1).contains(&ran),
            "{ran} of 64 requests ran while the client read nothing"
        );
        widen(client, server)?;
        for _ in 0..64 {
            let (_, reply) = read_reply(client)?;
            assert_eq!(reply[SEQUENCE_STATUS], 0);
        }
        assert_eq!(runs.load(Ordering::SeqCst), 64);
        Ok(())
    })
}

/// R5: a record above the largest the server reads is refused from its record
/// mark. No body is ever sent, so a server that waited for it would not close.
#[test]
fn an_oversized_record_is_refused_before_its_body() -> Result<()> {
    let f = Fixture::new()?;
    serve(&f, 1, |client, _, _| {
        // The largest negotiable request (1 MiB + 4,096) and its margin
        // (4,096), plus one byte: written out, so raising the constant has to
        // be meant.
        client.write_all(&(0x8000_0000_u32 | (1_052_672 + 4096 + 1)).to_be_bytes())?;
        assert_eq!(client.read(&mut [0; 1])?, 0, "the connection stayed open");
        Ok(())
    })
}

/// A READ runs once while its data is cached. When the disk would have to be
/// read, the attempt is given up and it runs again with its connection armed,
/// with the same reply.
#[test]
fn a_read_that_would_block_runs_again_after_the_connection_is_armed() -> Result<()> {
    let f = Fixture::on_disk()?;
    fs::write(f.root.join("big"), vec![7; 65536])?;
    let session = session_with(&f, 4, 69632)?;
    let runs = Arc::new(AtomicUsize::new(0));
    let _record = {
        let runs = Arc::clone(&runs);
        seam::arm_before_operations(crate::testing::AsSession::id(session), move |_, _| {
            runs.fetch_add(1, Ordering::SeqCst);
            Box::new(())
        })
    };
    let client_id = f.export.client_of(session)?;
    serve(&f, CAPS.requests, |client, _, _| {
        client.write_all(&read_big(&f, session, (1, 0, 1))?)?;
        let cached = read_reply(client)?.1;
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        let _uncached = seam::arm_uncached(client_id);
        client.write_all(&read_big(&f, session, (1, 0, 2))?)?;
        let uncached = read_reply(client)?.1;
        assert_eq!((cached[REPLY_STATUS], uncached[REPLY_STATUS]), (0, 0));
        assert_eq!(
            cached[cached.len() - 16_000..],
            uncached[uncached.len() - 16_000..]
        );
        assert_eq!(runs.load(Ordering::SeqCst), 3);
        Ok(())
    })
}

/// The request's hold on its session ends when its reply is recorded, not when
/// the reply has been sent: a client that has a reply in hand, or about to be,
/// is not told DELAY by DESTROY_SESSION (RFC 8881 §18.37.3).
#[test]
fn a_reply_still_unsent_does_not_delay_destroy_session() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![7; 65536])?;
    let session = session_with(&f, 4, 69632)?;
    let runs = Arc::new(AtomicUsize::new(0));
    let _count = count_runs(session, &runs);
    serve(&f, 2, |client, server, served| {
        narrow(client, server)?;
        client.write_all(&read_big(&f, session, (1, 0, 1))?)?;
        settled(&runs, 1);
        while served.busy() != 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut destroy = vec![44];
        destroy.extend(
            session
                .chunks_exact(4)
                .map(|w| u32::from_be_bytes([w[0], w[1], w[2], w[3]])),
        );
        client.write_all(&call(&f, session, (2, 1, 1), &[&destroy])?)?;
        assert_eq!(settled(&runs, 2), 2, "the unsent reply stopped the reader");
        widen(client, server)?;
        assert_eq!(read_reply(client)?.0, 1);
        let (xid, destroyed) = read_reply(client)?;
        assert_eq!((xid, destroyed[REPLY_STATUS]), (2, 0));
        Ok(())
    })
}

/// The send timeout of the stalled-client tests: the socket's own write
/// timeout, which the listener sets to `rpc::IDLE` in production.
const SEND_TIMEOUT: Duration = Duration::from_millis(500);
const STALLED_READS: u32 = 8;
const READ_SIZE: usize = 65536;
/// What every byte of the file is; no reply header word repeats it.
const FILL: u8 = 7;

/// What a stalled client saw of one connection.
struct Stalled {
    /// Every byte received after it resumed, up to the end of the stream.
    stream: Vec<u8>,
    /// The server closed the stream, rather than the client giving up.
    ended: bool,
    /// How long the server took to leave the connection, and what it said.
    teardown: Duration,
    result: std::result::Result<(), std::io::ErrorKind>,
}

/// `STALLED_READS` READs in flight from a client that reads nothing until the
/// server has given up sending, or four timeouts have passed. `half_close`
/// ends the request stream at once, so the reader's side ends by itself.
fn stalled_reader(f: &Fixture, session: SessionId, half_close: bool) -> Result<Stalled> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut client = TcpStream::connect(listener.local_addr()?)?;
    let (peer, _) = listener.accept()?;
    rustix::net::sockopt::set_socket_send_buffer_size(&peer, 4096)?;
    rustix::net::sockopt::set_socket_recv_buffer_size(&client, 4096)?;
    peer.set_write_timeout(Some(SEND_TIMEOUT))?;
    client.set_read_timeout(Some(WAIT))?;
    let socket = Arc::new(Socket::new(peer, false));
    let began = Instant::now();
    with_loop(f, STALLED_READS, |served| {
        add(served, &socket)?;
        let _close = Close(client.try_clone()?);
        let [root, v000, name] = file(b"big");
        // READ with the anonymous stateid, from offset 0, the whole file.
        let read = [25, 0, 0, 0, 0, 0, 0, 65536];
        let ops: [&[u32]; 4] = [&root, &v000, &name, &read];
        for n in 0..STALLED_READS {
            client.write_all(&call(f, session, (n + 1, n, 1), &ops)?)?;
        }
        if half_close {
            client.shutdown(std::net::Shutdown::Write)?;
        }
        let patience = if half_close {
            WAIT * 2
        } else {
            SEND_TIMEOUT * 4
        };
        while served.ended().is_none() && began.elapsed() < patience {
            std::thread::sleep(Duration::from_millis(5));
        }
        let teardown = began.elapsed();
        let mut stream = Vec::new();
        let ended = match client.read_to_end(&mut stream) {
            Ok(_) => true,
            Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
        };
        drop(_close);
        assert!(served.closed_within(WAIT), "the connection did not end");
        let result = served
            .ended()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        Ok(Stalled {
            stream,
            ended,
            teardown,
            result,
        })
    })
}

/// Walk the stream as a client does, record mark by record mark: how many
/// whole READ replies it holds, and whether every byte a record mark claims
/// as file data is file data. A torn last record is allowed.
fn whole_replies(stream: &[u8]) -> usize {
    let mut rest = stream;
    let mut whole = 0;
    let mut header = None;
    while rest.len() >= 4 {
        let (mark, body) = rest.split_at(4);
        let mark = u32::from_be_bytes([mark[0], mark[1], mark[2], mark[3]]);
        let len = (mark & 0x7fff_ffff) as usize;
        // Every reply has the same shape, so the first fixes the header size.
        let head = *header.get_or_insert(len - READ_SIZE);
        assert_eq!(len, head + READ_SIZE, "not a record mark: {mark:08x}");
        let got = &body[..len.min(body.len())];
        assert!(
            got.iter().skip(head).all(|b| *b == FILL),
            "reply {whole}: bytes of a later record handed over as READ data"
        );
        if body.len() < len {
            break;
        }
        whole += 1;
        rest = &body[len..];
    }
    whole
}

fn stalled_fixture() -> Result<(Fixture, SessionId)> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![FILL; READ_SIZE])?;
    let session = session_with(&f, 16, 69632)?;
    Ok((f, session))
}

/// RFC 5531 §11 ("a record is composed of one or more record fragments"): a
/// record the server could not finish must be the last thing on the stream. A
/// client that stalls past the send timeout with READs in flight, then reads
/// on, sees the end of the stream and never another record inside a torn one.
#[test]
fn a_reply_that_fails_part_way_is_the_last_bytes_of_the_connection() -> Result<()> {
    let (f, session) = stalled_fixture()?;
    let seen = stalled_reader(&f, session, false)?;
    let whole = whole_replies(&seen.stream);
    assert!(whole < STALLED_READS as usize, "no send ever timed out");
    assert!(seen.ended, "the connection stayed open after a torn record");
    // The failure is reported as what it was, not as the client going away.
    assert_eq!(seen.result, Err(std::io::ErrorKind::WouldBlock));
    Ok(())
}

/// The writers behind a failed one do not each wait out their own send
/// timeout, and the lease pins they held are released: the client, silent
/// past its lease and holding no state, expires with its session.
#[test]
fn teardown_of_a_stalled_connection_waits_one_send_timeout_and_unpins() -> Result<()> {
    let (f, session) = stalled_fixture()?;
    let seen = stalled_reader(&f, session, true)?;
    // One blocked `write_all` is up to two timeouts (a partial send, then
    // none); eight writers in turn would be nine.
    assert!(
        seen.teardown < SEND_TIMEOUT * 4,
        "teardown took {:?}",
        seen.teardown
    );
    f.export.core.advance_for_test(3600);
    assert_eq!(
        f.export.client_of(session),
        Err(crate::status::BAD_SESSION),
        "a lease stayed pinned"
    );
    Ok(())
}

/// Takes three bytes of the first write, then fails as a reset does.
struct Torn<'a>(&'a AtomicUsize);

impl Write for Torn<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.0.fetch_add(1, Ordering::SeqCst) > 0 {
            return Err(std::io::ErrorKind::ConnectionReset.into());
        }
        Ok(data.len().min(3))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// RFC 5531 §11: callbacks share the replies' stream (RFC 8881 §2.10.3.1), so
/// after a record fails part way neither a callback nor a reply writes again.
/// Kept beside the socket tests: which writer meets the failure first is not
/// something a client can choose.
#[test]
fn after_a_torn_record_nothing_more_reaches_the_socket() -> Result<()> {
    let calls = AtomicUsize::new(0);
    let replies = ReplyStream::new(Memory(std::sync::Mutex::new(Torn(&calls))));
    let record = || {
        let mut frame = ReplyFrame::default();
        frame.words(&[0x8000_0004, 9]);
        frame
    };
    let torn = Err(std::io::ErrorKind::ConnectionReset);
    replies.post(record());
    assert_eq!(replies.failure().map_err(|e| e.kind()), torn);
    let written = calls.load(Ordering::SeqCst);
    replies.post(record());
    replies.post(record());
    assert_eq!(replies.failure().map_err(|e| e.kind()), torn);
    assert_eq!(calls.load(Ordering::SeqCst), written);
    Ok(())
}

/// The largest fore channel: 1 MiB and 4 KiB of headers.
const LARGE: u32 = 1_052_672;
const MIB: u32 = 1 << 20;
const REQ_TOO_BIG: u32 = 10065;

/// A confirmed client whose session offers `size` for both fore channel
/// limits.
fn session_of_size(f: &Fixture, size: u32) -> Result<SessionId> {
    session_of(f, size, 8)
}

/// [`session_of_size`] with `slots` slots.
fn session_of(f: &Fixture, size: u32, slots: u32) -> Result<SessionId> {
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(&random::<8>()?)?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    f.export.exchange(&arg.0, &mut reply)?;
    let client = ClientId(Input(&reply.0).quad()?);
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[1, 0]);
    for _ in 0..2 {
        arg.words(&[0, size, size, 0, 16, slots, 0]);
    }
    arg.words(&[0, 0]);
    let mut reply = Output::default();
    f.export
        .create_session(&arg.0, &mut reply, &mut Bindings::default())?;
    let session = Input(&reply.0).fixed()?;
    f.export.reclaim_completed(client)?;
    Ok(session)
}

/// A FILE_SYNC WRITE of `data` words at offset 0, anonymous stateid.
fn write_words(data: &[u32]) -> Vec<u32> {
    let mut op = vec![
        38,
        0,
        0,
        0,
        0,
        0,
        0,
        2,
        4 * u32::try_from(data.len()).unwrap_or(0),
    ];
    op.extend_from_slice(data);
    op
}

/// Read requests of `big` for `count` bytes from the start.
fn read_of(f: &Fixture, session: SessionId, id: (u32, u32, u32), count: u32) -> Result<Vec<u8>> {
    let [root, v000, name] = file(b"big");
    call(
        f,
        session,
        id,
        &[&root, &v000, &name, &[25, 0, 0, 0, 0, 0, 0, count]],
    )
}

/// RFC 8881 §18.22.3 and §18.32.3: on a session granted 1 MiB + 4 KiB a
/// 1 MiB WRITE is stored whole and a 1 MiB READ returns it whole.
#[test]
fn a_mebibyte_is_written_and_read_in_one_request_each() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), b"")?;
    let session = session_of_size(&f, LARGE)?;
    let data: Vec<u32> = (0..MIB / 4).collect();
    serve(&f, 2, |client, _, _| {
        let [root, v000, name] = file(b"big");
        client.write_all(&call(
            &f,
            session,
            (1, 0, 1),
            &[&root, &v000, &name, &write_words(&data)],
        )?)?;
        let (_, reply) = read_reply(client)?;
        assert_eq!(reply[REPLY_STATUS], 0, "WRITE");
        // count, committed, verifier (2 words)
        assert_eq!(reply[reply.len() - 4], MIB);
        client.write_all(&read_of(&f, session, (2, 0, 2), MIB)?)?;
        let (_, reply) = read_reply(client)?;
        assert_eq!(reply[REPLY_STATUS], 0, "READ");
        // eof, count, then the data.
        let at = reply.len() - data.len();
        assert_eq!(reply[at - 2..at], [1, MIB]);
        assert_eq!(reply[at..], data[..]);
        Ok(())
    })?;
    let on_disk = fs::read(f.root.join("big"))?;
    assert_eq!(on_disk.len(), MIB as usize);
    assert!(
        on_disk
            .chunks_exact(4)
            .zip(&data)
            .all(|(b, w)| b == w.to_be_bytes())
    );
    Ok(())
}

/// RFC 8881 §2.10.6.4: "The replier SHOULD set NFS4ERR_REQ_TOO_BIG on the
/// operation that exceeds ca_maxrequestsize." A 1 MiB WRITE on a session
/// granted 64 KiB is refused, not cut: nothing is written, and the connection
/// still serves.
#[test]
fn a_write_over_the_grant_is_refused_not_cut() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), b"")?;
    let session = session_of_size(&f, 69_632)?;
    let data = vec![7; (MIB / 4) as usize];
    serve(&f, 2, |client, _, _| {
        let [root, v000, name] = file(b"big");
        client.write_all(&call(
            &f,
            session,
            (1, 0, 1),
            &[&root, &v000, &name, &write_words(&data)],
        )?)?;
        let (_, reply) = read_reply(client)?;
        assert_eq!(reply[REPLY_STATUS], REQ_TOO_BIG);
        assert_eq!(fs::metadata(f.root.join("big"))?.len(), 0);
        // SEQUENCE's error did not spend the sequence ID (§2.10.6.1.2).
        client.write_all(&read_of(&f, session, (2, 0, 1), 4)?)?;
        let (_, reply) = read_reply(client)?;
        assert_eq!(reply[REPLY_STATUS], 0);
        Ok(())
    })
}

/// A second connection to `f`'s export, served with `staff`.
fn connect(served: &Served) -> Result<TcpStream> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let stream = TcpStream::connect(listener.local_addr()?)?;
    let (peer, _) = listener.accept()?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(WAIT))?;
    // So that a reply the client does not read stays in the server.
    rustix::net::sockopt::set_socket_send_buffer_size(&peer, 4096)?;
    add(served, &Arc::new(Socket::new(peer, false)))?;
    Ok(stream)
}

/// ARCHITECTURE "What one tenant can make the server hold": while every large
/// buffer is held by records still arriving, a large READ comes back short and
/// not at end of file (§18.22.3), a large WRITE waits unanswered, small
/// requests are served, and all of it recovers when the buffers return.
#[test]
fn with_no_large_buffer_reads_are_short_writes_wait_and_small_requests_run() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![7; MIB as usize])?;
    let session = session_of_size(&f, LARGE)?;
    let data = vec![9; (MIB / 4) as usize];
    with_loop(&f, CAPS.requests, |served| {
        let mut client = connect(served)?;
        let _close = Close(client.try_clone()?);
        client.write_all(&read_of(&f, session, (1, 0, 1), MIB)?)?;
        let (_, full) = read_reply(&mut client)?;
        // Where the READ's count is, in every reply to this COMPOUND.
        let count_at = full.len() - (MIB / 4) as usize - 1;
        assert_eq!(full[count_at], MIB);
        // Each sends the mark of a large record and no more.
        let mut holders = Vec::new();
        for _ in 0..crate::buffers::LARGE_BUFFERS {
            let mut holder = connect(served)?;
            holder.write_all(&(0x8000_0000 | MIB).to_be_bytes())?;
            holders.push(Close(holder));
        }
        // The holders' readers take their buffers in their own time.
        let deadline = Instant::now() + WAIT;
        let mut serial = 1;
        loop {
            serial += 1;
            client.write_all(&read_of(&f, session, (serial, 0, serial), MIB)?)?;
            let (_, reply) = read_reply(&mut client)?;
            assert_eq!(reply[REPLY_STATUS], 0);
            let (eof, count) = (reply[count_at - 1], reply[count_at]);
            if count < MIB {
                // A small buffer's worth, short of the file's end.
                assert!((65_536..74_000).contains(&count), "count {count}");
                assert_eq!(eof, 0);
                break;
            }
            assert!(Instant::now() < deadline, "the buffers never ran out");
        }
        // A shortened READ leaves room for what follows it (audit
        // 7b3490ae finding 7): GETATTR, and more large READs.
        let [root, v000, name] = file(b"big");
        let read: &[u32] = &[25, 0, 0, 0, 0, 0, 0, MIB];
        let after: [&[&[u32]]; 2] = [&[read, &[9, 1, 1 << 3]], &[read, read, read]];
        for rest in after {
            serial += 1;
            let mut ops: Vec<&[u32]> = vec![&root, &v000, &name];
            ops.extend_from_slice(rest);
            client.write_all(&call(&f, session, (serial, 0, serial), &ops)?)?;
            let (_, reply) = read_reply(&mut client)?;
            assert_eq!(reply[REPLY_STATUS], 0, "{} operations", ops.len());
        }
        let mut writer = connect(served)?;
        let _closing = Close(writer.try_clone()?);
        writer.write_all(&call(
            &f,
            session,
            (100, 1, 1),
            &[&root, &v000, &name, &write_words(&data)],
        )?)?;
        writer.set_read_timeout(Some(Duration::from_millis(500)))?;
        assert!(
            writer.read(&mut [0; 4]).is_err(),
            "answered without a buffer"
        );
        serial += 1;
        client.write_all(&read_of(&f, session, (serial, 0, serial), 4)?)?;
        let (_, reply) = read_reply(&mut client)?;
        assert_eq!(reply[REPLY_STATUS], 0, "a small request");
        drop(holders);
        writer.set_read_timeout(Some(WAIT))?;
        let (_, reply) = read_reply(&mut writer)?;
        assert_eq!(reply[REPLY_STATUS], 0, "the WRITE, once a buffer is free");
        assert_eq!(reply[reply.len() - 4], MIB);
        Ok(())
    })
}

/// ARCHITECTURE "What one tenant can make the server hold": a peer that asks
/// for more large READs than the export has large buffers and reads none of
/// the replies holds only its connection's share, so another connection's
/// 1 MiB WRITE and READ still go through whole.
#[test]
fn a_peer_that_stops_reading_keeps_only_its_share_of_large_buffers() -> Result<()> {
    const ASKED: u32 = 48;
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![7; MIB as usize])?;
    let hoarded = session_of(&f, LARGE, ASKED)?;
    let session = session_of_size(&f, LARGE)?;
    let runs = Arc::new(AtomicUsize::new(0));
    let _count = count_runs(hoarded, &runs);
    let data = vec![9; (MIB / 4) as usize];
    with_loop(&f, CAPS.requests, |served| {
        let mut hoarder = connect(served)?;
        let _close = Close(hoarder.try_clone()?);
        rustix::net::sockopt::set_socket_recv_buffer_size(&hoarder, 4096)?;
        for slot in 0..ASKED {
            hoarder.write_all(&read_of(&f, hoarded, (slot + 1, slot, 1), MIB)?)?;
        }
        // The reader stops at its connection's budget of replies.
        let ran = settled(&runs, CONNECTION_REPLIES);
        assert!(ran >= CONNECTION_REPLIES, "{ran} ran");
        let mut client = connect(served)?;
        let _closing = Close(client.try_clone()?);
        let [root, v000, name] = file(b"big");
        client.write_all(&call(
            &f,
            session,
            (100, 0, 1),
            &[&root, &v000, &name, &write_words(&data)],
        )?)?;
        let (_, reply) = read_reply(&mut client)?;
        assert_eq!(reply[REPLY_STATUS], 0, "WRITE");
        assert_eq!(reply[reply.len() - 4], MIB);
        client.write_all(&read_of(&f, session, (101, 0, 2), MIB)?)?;
        let (_, reply) = read_reply(&mut client)?;
        assert_eq!(reply[REPLY_STATUS], 0, "READ");
        let at = reply.len() - data.len();
        assert_eq!(reply[at - 2..at], [1, MIB], "a short READ");
        Ok(())
    })
}

/// ARCHITECTURE "What one tenant can make the server hold": a connection
/// takes more than its own share of large buffers while the export has them
/// free, so sixteen large READs in flight on one connection all come back
/// whole.
#[test]
fn a_lone_connections_large_reads_in_flight_are_not_short() -> Result<()> {
    const ASKED: u32 = 16;
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![7; MIB as usize])?;
    let session = session_of(&f, LARGE, ASKED)?;
    let runs = Arc::new(AtomicUsize::new(0));
    let _count = count_runs(session, &runs);
    with_loop(&f, CAPS.requests, |served| {
        let mut client = connect(served)?;
        let _close = Close(client.try_clone()?);
        for slot in 0..ASKED {
            client.write_all(&read_of(&f, session, (slot + 1, slot, 1), MIB)?)?;
        }
        // Every reply is built before the client reads the first.
        assert_eq!(settled(&runs, ASKED as usize), ASKED as usize);
        for _ in 0..ASKED {
            let (_, reply) = read_reply(&mut client)?;
            assert_eq!(reply[REPLY_STATUS], 0);
            // Short of a whole transfer, the reply is shorter than one.
            let at = reply.len().checked_sub((MIB / 4) as usize);
            let header = at.and_then(|at| reply.get(at - 2..at));
            assert_eq!(header, Some([1, MIB].as_slice()), "a short READ");
        }
        Ok(())
    })
}

/// A peer that has not authenticated never gets a large buffer: its large
/// record mark closes the connection.
#[test]
fn a_large_record_before_authentication_closes_the_connection() -> Result<()> {
    let f = Fixture::new()?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut client = TcpStream::connect(listener.local_addr()?)?;
    let (peer, _) = listener.accept()?;
    client.set_read_timeout(Some(WAIT))?;
    let socket = Arc::new(Socket::new(peer, true));
    with_loop(&f, CAPS.requests, |served| {
        served.add(Arc::clone(&socket), None, Box::new(()))?;
        client.write_all(&(0x8000_0000 | MIB).to_be_bytes())?;
        assert_eq!(client.read(&mut [0; 1])?, 0, "the connection stayed open");
        Ok(())
    })
}

// A connection whose socket is full sleeps until the socket has room: a peer
// that reads nothing costs a few wakeups, not a core. Unit: the wakeups are
// what is asked about, and no reply shows them.
#[test]
fn a_full_socket_is_waited_for_not_polled_in_a_loop() -> Result<()> {
    let (f, session) = stalled_fixture()?;
    serve(&f, CAPS.requests, |client, server, served| {
        narrow(client, server)?;
        let turns = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&turns);
        served.before_rearm(Box::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }));
        for slot in 0..4 {
            client.write_all(&read_big(&f, session, (slot + 1, slot, 1))?)?;
        }
        std::thread::sleep(Duration::from_millis(500));
        let turns = turns.load(Ordering::SeqCst);
        assert!(
            turns < 40,
            "{turns} turns of a connection with a full socket"
        );
        widen(client, server)?;
        for _ in 0..4 {
            assert_eq!(read_reply(client)?.1[REPLY_STATUS], 0);
        }
        Ok(())
    })
}

// A peer that reads a little at a time keeps restarting the send timeout; a
// reply in a large buffer still has a total deadline (audit 7b3490ae finding
// 15). Unit: the server's deadline is 30 s, longer than a test should wait.
#[test]
fn a_large_reply_read_in_drips_ends_at_its_deadline() -> std::io::Result<()> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let mut client = std::net::TcpStream::connect(listener.local_addr()?)?;
    rustix::net::sockopt::set_socket_recv_buffer_size(&client, 4096)?;
    let (peer, _) = listener.accept()?;
    rustix::net::sockopt::set_socket_send_buffer_size(&peer, 4096)?;
    let socket = Arc::new(Socket::new(peer, false));
    socket.configure(std::time::Duration::from_secs(60))?;
    let replies = crate::rpc::stream::with_large_deadline(
        Arc::clone(&socket),
        std::time::Duration::from_millis(500),
    );
    let pool = Arc::<crate::buffers::Buffers>::default();
    let mut reply = crate::rpc::ReplyFrame::new(pool.take());
    assert!(reply.enlarge(replies.share()), "no large buffer");
    reply.0.resize(1 << 20, 0);
    client.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let began = Instant::now();
    let dripper = std::thread::spawn(move || {
        let mut some = [0; 2048];
        while matches!(Read::read(&mut client, &mut some), Ok(1..)) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    });
    replies.post(reply);
    // As the loop does: wait for room or the deadline, then write on.
    while replies.stalled() && replies.failure().is_ok() {
        let mut fds = [rustix::event::PollFd::from_borrowed_fd(
            socket.descriptor(),
            rustix::event::PollFlags::OUT,
        )];
        let wait = rustix::event::Timespec::try_from(std::time::Duration::from_millis(20))
            .map_err(std::io::Error::other)?;
        rustix::event::poll(&mut fds, Some(&wait))?;
        if !fds[0].revents().is_empty() {
            replies.resume()?;
        }
        if replies.expire(None).is_err() {
            break;
        }
    }
    let ended = replies.failure();
    let took = began.elapsed();
    replies.close();
    dripper
        .join()
        .map_err(|_| std::io::Error::other("dripper"))?;
    assert!(ended.is_err(), "sent whole, after {took:?}");
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    Ok(())
}

/// Send `slow`, wait until its disk work has started if `hold` says so, then
/// send `held` and a request that needs no disk: that one must answer while
/// the slow disk work is still held.
fn answers_past(
    f: &Fixture,
    name: Option<&'static [u8]>,
    first: impl FnOnce(SessionId) -> Result<Vec<u8>>,
    then: impl FnOnce(SessionId) -> Result<Vec<u8>>,
    replies: usize,
) -> Result<Vec<(u32, Vec<u32>)>> {
    let session = session_with(f, 4, 8192)?;
    let (entered, release) = (Arc::new(Gate::default()), Arc::new(Gate::default()));
    let _slow = seam::arm_slow(f.export.client_of(session)?, name, &entered, &release);
    let _release = release.opens_on_drop();
    serve(f, CAPS.requests, |client, _, _| {
        client.write_all(&first(session)?)?;
        assert!(entered.wait(WAIT), "the slow work never ran");
        client.write_all(&then(session)?)?;
        let [root, v000, other] = file(b"oth");
        client.write_all(&call(f, session, (9, 2, 1), &[&root, &v000, &other])?)?;
        let (xid, reply) = read_reply(client)?;
        assert_eq!(xid, 9, "a request behind the slow one waited for it");
        assert_eq!((reply[REPLY_STATUS], reply[SEQUENCE_STATUS]), (0, 0));
        release.open();
        let mut held = Vec::new();
        for _ in 0..replies {
            let (xid, reply) = read_reply(client)?;
            assert_eq!(reply[REPLY_STATUS], 0, "request {xid}: {reply:08x?}");
            held.push((xid, reply));
        }
        Ok(held)
    })
}

/// Audit finding 1. RFC 8881 §2.10.6.1: "RPC requests can be executed by the
/// replier in any order". A LOOKUP the kernel cannot answer from what it holds
/// must not stop its connection's reader: the request behind it answers first.
#[test]
fn a_cold_lookup_does_not_delay_the_request_behind_it() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("cld"), b"cold")?;
    fs::write(f.root.join("oth"), b"other")?;
    answers_past(
        &f,
        Some(b"cld"),
        |session| {
            let [root, v000, cold] = file(b"cld");
            call(&f, session, (1, 0, 1), &[&root, &v000, &cold])
        },
        |_| Ok(Vec::new()),
        1,
    )?;
    Ok(())
}

/// Audit finding 3. A READ parked behind a FILE_SYNC WRITE of the same file
/// leaves its connection's reader: the request behind it answers first, and the
/// READ answers with the written bytes once the WRITE is done.
#[test]
fn a_parked_read_does_not_delay_the_request_behind_it() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), b"before..")?;
    fs::write(f.root.join("oth"), b"other")?;
    let held = answers_past(
        &f,
        None,
        |session| {
            let [root, v000, name] = file(b"big");
            let write = write_words(&[0x6166_7465, 0x722e_2e2e]);
            call(&f, session, (1, 0, 1), &[&root, &v000, &name, &write])
        },
        |session| read_of(&f, session, (2, 1, 1), 8),
        2,
    )?;
    let read = held
        .iter()
        .find(|(xid, _)| *xid == 2)
        .map(|(_, reply)| reply.as_slice())
        .unwrap_or_default();
    assert!(
        read.ends_with(&[8, 0x6166_7465, 0x722e_2e2e]),
        "{read:08x?}"
    );
    Ok(())
}

/// A connection with one request held in flight and the second, sent with it,
/// answered by another thread (ARCHITECTURE, "Who reads a connection").
struct Lent {
    session: SessionId,
    gate: Arc<Gate>,
}

/// A LOOKUP, which may wait for the disk.
fn walk(f: &Fixture, session: SessionId, (xid, slot, serial): (u32, u32, u32)) -> Result<Vec<u8>> {
    let [root, v000, name] = file(b"big");
    call(f, session, (xid, slot, serial), &[&root, &v000, &name])
}

fn answered(client: &mut TcpStream, xid: u32) -> Result<()> {
    let (got, reply) = read_reply(client)?;
    assert_eq!(got, xid, "{reply:08x?}");
    assert_eq!((reply[REPLY_STATUS], reply[SEQUENCE_STATUS]), (0, 0));
    Ok(())
}

/// Run `body` on a connection in that state; the held request is answered
/// after it.
fn lent(body: impl FnOnce(&Fixture, &Lent, &mut TcpStream, &Served) -> Result<()>) -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![7; 4096])?;
    let session = session_with(&f, 16, 8192)?;
    let gate = Arc::new(Gate::default());
    let _hold = {
        let gate = Arc::clone(&gate);
        seam::arm_before_operations(crate::testing::AsSession::id(session), move |slot, _| {
            if slot == 0 {
                gate.wait(WAIT);
            }
            Box::new(())
        })
    };
    let held = Arc::clone(&gate);
    let _release = held.opens_on_drop();
    let lent = Lent { session, gate };
    serve(&f, CAPS.requests, |client, _, served| {
        let mut wire = walk(&f, session, (1, 0, 1))?;
        wire.extend(walk(&f, session, (2, 1, 1))?);
        client.write_all(&wire)?;
        answered(client, 2)?;
        body(&f, &lent, client, served)
    })
}

/// Bytes that arrive between a thread's last read and the re-arm wake the
/// next one: re-arming looks at readiness.
#[test]
fn a_request_that_arrives_before_the_socket_is_armed_again_is_answered() -> Result<()> {
    lent(|f, lent, client, served| {
        let late = walk(f, lent.session, (4, 3, 1))?;
        let mut writer = client.try_clone()?;
        let mut late = Some(late);
        served.before_rearm(Box::new(move || {
            if let Some(late) = late.take() {
                // A failed write leaves the reply missing below.
                drop(writer.write_all(&late));
                // Long enough to be in the server's socket.
                std::thread::sleep(Duration::from_millis(20));
            }
        }));
        client.write_all(&walk(f, lent.session, (3, 2, 1))?)?;
        answered(client, 3)?;
        answered(client, 4)?;
        lent.gate.open();
        answered(client, 1)
    })
}

/// What a thread has already read is not on the socket: the next one is woken
/// all the same.
#[test]
fn requests_that_arrive_together_are_all_answered() -> Result<()> {
    lent(|f, lent, client, _| {
        let mut wire = Vec::new();
        for n in 3..11 {
            wire.extend(walk(f, lent.session, (n, n - 1, 1))?);
        }
        client.write_all(&wire)?;
        let mut seen = std::collections::BTreeSet::new();
        for _ in 3..11 {
            seen.insert(read_reply(client)?.0);
        }
        assert_eq!(seen, (3..11).collect());
        lent.gate.open();
        answered(client, 1)
    })
}

/// Half a record stays with its connection: no thread waits for the peer, so
/// only the held request is in flight.
#[test]
fn a_record_that_arrives_in_two_parts_is_read_whole() -> Result<()> {
    lent(|f, lent, client, served| {
        // Inside the record mark, then inside the body.
        for (n, cut) in [(3, 2), (4, 60)] {
            let wire = walk(f, lent.session, (n, n - 1, 1))?;
            client.write_all(&wire[..cut])?;
            std::thread::sleep(Duration::from_millis(50));
            let deadline = Instant::now() + Duration::from_secs(2);
            while served.busy() != 1 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(served.busy(), 1, "something waits for the rest");
            client.write_all(&wire[cut..])?;
            answered(client, n)?;
        }
        lent.gate.open();
        answered(client, 1)
    })
}

/// A connection that ends while its requests run: they finish and their slots
/// come back.
#[test]
fn a_connection_that_ends_while_lent_lets_its_requests_finish() -> Result<()> {
    lent(|_, lent, client, served| {
        client.shutdown(std::net::Shutdown::Both)?;
        std::thread::sleep(Duration::from_millis(50));
        lent.gate.open();
        let deadline = Instant::now() + WAIT;
        while served.busy() != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(served.busy(), 0);
        Ok(())
    })
}

/// The ownership program's NULL procedure, as a record.
fn owner_null(xid: u32) -> Result<Vec<u8>> {
    use glidenfs_wire::owner as wire;
    let mut record = Output::default();
    record.words(&[0, xid, 0, 2, wire::PROGRAM, wire::VERSION, 0]);
    // AUTH_SYS as `call` sends it, then an AUTH_NONE verifier.
    record.words(&[1, 20, 0, 0, 1000, 1000, 0, 0, 0]);
    let mark = 0x8000_0000 | u32::try_from(record.0.len() - 4).map_err(std::io::Error::other)?;
    record.patch(0, mark)?;
    Ok(record.0)
}

/// The idle timeout, a shut socket and the volume's stop each end a
/// connection.
#[test]
fn a_connection_ends_when_idle_shut_or_stopped() -> Result<()> {
    for ends_by in ["idle", "socket", "flag"] {
        let f = Fixture::new()?;
        fs::write(f.root.join("big"), vec![7; 4096])?;
        let session = session_with(&f, 16, 8192)?;
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let mut client = TcpStream::connect(listener.local_addr()?)?;
        let (peer, _) = listener.accept()?;
        client.set_read_timeout(Some(WAIT))?;
        let socket = Arc::new(Socket::new(peer, false));
        if ends_by == "idle" {
            socket.configure(Duration::from_millis(300))?;
        }
        with_loop(&f, CAPS.requests, |served| {
            add(served, &socket)?;
            let mut wire = walk(&f, session, (1, 0, 1))?;
            wire.extend(walk(&f, session, (2, 1, 1))?);
            client.write_all(&wire)?;
            read_reply(&mut client)?;
            read_reply(&mut client)?;
            match ends_by {
                "socket" => socket.stop_reading(),
                "flag" => served.stop(),
                _ => {}
            }
            assert_eq!(client.read(&mut [0; 1])?, 0, "{ends_by}: still open");
            Ok(())
        })?;
    }
    Ok(())
}

/// Hold every request of `session` inside its operations until the returned
/// gate opens.
fn hold_all(session: SessionId) -> (Arc<Gate>, impl Drop) {
    let gate = Arc::new(Gate::default());
    let held = Arc::clone(&gate);
    let hook = seam::arm_before_operations(crate::testing::AsSession::id(session), move |_, _| {
        held.wait(WAIT);
        Box::new(())
    });
    (gate, hook)
}

/// A volume full of requests still takes an ownership call, the one that could
/// give back what they wait for; a plain connection waits for a slot, and a
/// holder's connection, which must go on being read, is told DELAY.
#[test]
fn a_full_volume_still_admits_an_ownership_call() -> Result<()> {
    let mut f = Fixture::new()?;
    fs::create_dir(f.root.join("private"))?;
    let owners = super::owners::owners(&f.root.join("private"), &f.root)?;
    f.export_mut()?.owners = Some(Box::new(owners));
    let session = session_with(&f, 4, 8192)?;
    let held = session_with(&f, 4, 8192)?;
    let (gate, _hold) = hold_all(held);
    let _release = gate.opens_on_drop();
    with_loop(&f, 1, |served| {
        let mut full = connect(served)?;
        let mut plain = connect(served)?;
        let mut holder = connect(served)?;
        full.write_all(&call(&f, held, (1, 0, 1), &[ON_A_WORKER])?)?;
        let deadline = Instant::now() + WAIT;
        while served.busy() != 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        plain.write_all(&call(&f, session, (2, 0, 1), &[ON_A_WORKER])?)?;
        holder.write_all(&owner_null(3)?)?;
        assert_eq!(read_reply(&mut holder)?.0, 3);
        holder.write_all(&call(&f, session, (4, 1, 1), &[ON_A_WORKER])?)?;
        let (xid, delayed) = read_reply(&mut holder)?;
        assert_eq!((xid, delayed[REPLY_STATUS]), (4, DELAY));
        plain.set_read_timeout(Some(Duration::from_millis(200)))?;
        assert!(plain.read(&mut [0; 1]).is_err(), "answered past the cap");
        plain.set_read_timeout(Some(WAIT))?;
        gate.open();
        assert_eq!(read_reply(&mut full)?.0, 1);
        assert_eq!(read_reply(&mut plain)?.0, 2);
        Ok(())
    })
}

/// A volume parks only so many requests: with its one place taken by a READ
/// behind a WRITE of the same file, the next is told DELAY and holds nothing.
#[test]
fn a_request_past_the_parked_cap_is_delayed() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), b"before..")?;
    let session = session_with(&f, 4, 8192)?;
    let (entered, release) = (Arc::new(Gate::default()), Arc::new(Gate::default()));
    let _slow = seam::arm_slow(f.export.client_of(session)?, None, &entered, &release);
    let _release = release.opens_on_drop();
    with_loop(&f, CAPS.requests, |served| {
        served.set_caps(Caps { parked: 1, ..CAPS });
        let mut client = connect(served)?;
        let [root, v000, name] = file(b"big");
        let write = write_words(&[0x6166_7465, 0x722e_2e2e]);
        client.write_all(&call(
            &f,
            session,
            (1, 0, 1),
            &[&root, &v000, &name, &write],
        )?)?;
        assert!(entered.wait(WAIT), "the slow work never ran");
        client.write_all(&read_of(&f, session, (2, 1, 1), 8)?)?;
        client.write_all(&read_of(&f, session, (3, 2, 1), 8)?)?;
        let (xid, delayed) = read_reply(&mut client)?;
        assert!(xid == 2 || xid == 3, "{xid}: {delayed:08x?}");
        assert_eq!(delayed[REPLY_STATUS], DELAY);
        release.open();
        let mut rest = [read_reply(&mut client)?, read_reply(&mut client)?];
        rest.sort_by_key(|(xid, _)| *xid);
        assert_eq!(rest.map(|(_, reply)| reply[REPLY_STATUS]), [0, 0]);
        Ok(())
    })
}

/// Two volumes on one loop: with every request of one stuck on its disk, more
/// than it may have in flight, the other answers as before.
#[test]
fn a_stuck_volume_takes_no_thread_another_needs() -> Result<()> {
    const STUCK: u32 = 8;
    let (slow, quick) = (Fixture::new()?, Fixture::new()?);
    let stuck = session_with(&slow, STUCK * 2, 8192)?;
    let session = session_with(&quick, 4, 8192)?;
    let (gate, _hold) = hold_all(stuck);
    let _release = gate.opens_on_drop();
    let event_loop = Loop::new()?;
    let serve = |f: &Fixture| event_loop.serve(Arc::clone(&f.export), Box::new(|| {}));
    let (slow_served, quick_served) = (serve(&slow), serve(&quick));
    slow_served.set_caps(Caps {
        requests: STUCK,
        ..CAPS
    });
    let result = (|| {
        let mut held = connect(&slow_served)?;
        for slot in 0..STUCK * 2 {
            held.write_all(&call(&slow, stuck, (slot + 1, slot, 1), &[ON_A_WORKER])?)?;
        }
        let deadline = Instant::now() + WAIT;
        while slow_served.busy() != STUCK as usize && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut client = connect(&quick_served)?;
        for serial in 1..=50 {
            let began = Instant::now();
            client.write_all(&call(&quick, session, (serial, 0, serial), &[ON_A_WORKER])?)?;
            assert_eq!(read_reply(&mut client)?.0, serial);
            assert!(began.elapsed() < Duration::from_secs(1));
        }
        assert_eq!(slow_served.busy(), STUCK as usize);
        gate.open();
        for _ in 0..STUCK * 2 {
            assert_eq!(read_reply(&mut held)?.1[SEQUENCE_STATUS], 0);
        }
        Ok(())
    })();
    gate.open();
    slow_served.close();
    quick_served.close();
    let drained = slow_served.closed_within(WAIT) && quick_served.closed_within(WAIT);
    event_loop.shutdown(std::time::Duration::from_secs(60));
    result.map(|()| assert!(drained))
}

/// Closing a volume under load: what was admitted finishes and its reply
/// leaves whole, nothing is taken after, and every connection goes.
#[test]
fn a_volume_closes_and_drains_under_load() -> Result<()> {
    let f = Fixture::new()?;
    let sessions: Vec<_> = (0..4)
        .map(|_| session_with(&f, 16, 8192))
        .collect::<Result<_>>()?;
    let runs = Arc::new(AtomicUsize::new(0));
    let _count: Vec<_> = sessions.iter().map(|s| count_runs(*s, &runs)).collect();
    with_loop(&f, CAPS.requests, |served| {
        let mut clients = Vec::new();
        for session in &sessions {
            let mut client = connect(served)?;
            let mut wire = Vec::new();
            for slot in 0..16 {
                wire.extend(call(&f, *session, (slot + 1, slot, 1), &[ON_A_WORKER])?);
            }
            client.write_all(&wire)?;
            clients.push(client);
        }
        served.close();
        assert!(served.closed_within(WAIT), "a connection did not end");
        assert_eq!((served.connections(), served.busy()), (0, 0));
        let mut answered = 0;
        for client in &mut clients {
            let mut stream = Vec::new();
            // A reset says no more than the end does here.
            drop(client.read_to_end(&mut stream));
            let mut rest = stream.as_slice();
            while let Some((mark, body)) = rest.split_first_chunk::<4>() {
                let len = (u32::from_be_bytes(*mark) & 0x7fff_ffff) as usize;
                assert!(body.len() >= len, "a torn reply");
                rest = &body[len..];
                answered += 1;
            }
        }
        assert!(
            answered <= runs.load(Ordering::SeqCst),
            "a reply with no run"
        );
        let late = TcpListener::bind(("127.0.0.1", 0))?;
        let _peer = TcpStream::connect(late.local_addr()?)?;
        let socket = Arc::new(Socket::new(late.accept()?.0, false));
        assert!(add(served, &socket).is_err(), "added after close");
        Ok(())
    })
}

/// The loop accepts for a listener, with no thread of its own, until the
/// listener is dropped.
#[test]
fn a_listener_on_the_loop_accepts_until_dropped() -> Result<()> {
    let f = Fixture::new()?;
    let session = session_with(&f, 4, 8192)?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let address = listener.local_addr()?;
    with_loop(&f, CAPS.requests, |served| {
        let event_loop = served.event_loop();
        let accepting = served.clone();
        let listening = event_loop.listen(
            listener,
            Box::new(move |stream, _| {
                drop(add(&accepting, &Arc::new(Socket::new(stream, false))));
            }),
        )?;
        for serial in 1..=3 {
            let mut client = TcpStream::connect(address)?;
            client.set_read_timeout(Some(WAIT))?;
            client.write_all(&call(&f, session, (serial, 0, serial), &[ON_A_WORKER])?)?;
            assert_eq!(read_reply(&mut client)?.0, serial);
        }
        drop(listening);
        // A process another test is spawning holds a copy of the socket until
        // it execs, so it can listen a moment longer.
        let end = Instant::now() + WAIT;
        while TcpStream::connect(address).is_ok() {
            assert!(Instant::now() < end, "still listening");
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    })
}

/// RFC 5531 §11: a record is whole however its bytes arrive.
#[test]
fn a_record_that_arrives_byte_by_byte_is_answered() -> Result<()> {
    let f = Fixture::new()?;
    let session = session_with(&f, 4, 8192)?;
    serve(&f, CAPS.requests, |client, _, _| {
        for byte in call(&f, session, (1, 0, 1), &[ON_A_WORKER])? {
            client.write_all(&[byte])?;
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(read_reply(client)?.1[SEQUENCE_STATUS], 0);
        Ok(())
    })
}

/// A request parked behind another's turn leaves when its volume is fenced
/// (ARCHITECTURE, "A panic ends one volume"): whoever was to give the turn may
/// be what panicked, so it does not wait out its park.
#[test]
fn a_fenced_volumes_parked_request_does_not_wait_out_its_park() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), b"before..")?;
    let session = session_with(&f, 4, 8192)?;
    let (entered, release) = (Arc::new(Gate::default()), Arc::new(Gate::default()));
    let _slow = seam::arm_slow(f.export.client_of(session)?, None, &entered, &release);
    let _release = release.opens_on_drop();
    let request = |slot: u32, op: &[u32]| -> Result<Output> {
        let [root, v000, name] = file(b"big");
        let mut x = f.steps(session, 1, &[&root, &v000, &name, op])?;
        x.patch(36, slot)?;
        x.patch(40, slot.max(1))?;
        Ok(x)
    };
    let write = request(0, &write_words(&[0x6166_7465]))?;
    let read = request(1, &[25, 0, 0, 0, 0, 0, 0, 8])?;
    let fence = &f.export.fence;
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| fence.run("compound", || f.dispatch(&write).map(drop)));
        assert!(entered.wait(WAIT), "the slow write never ran");
        let reader = scope.spawn(|| fence.run("compound", || f.dispatch(&read).map(drop)));
        // Long enough for the READ to have parked behind the held WRITE.
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(!reader.is_finished(), "the READ did not park");
        let tripped = std::time::Instant::now();
        fence.trip(&"planted");
        let answered = reader.join().map(|reply| reply.is_some());
        let took = tripped.elapsed();
        release.open();
        let written = writer.join().map(|reply| reply.is_some());
        assert!(matches!(answered, Ok(false)), "a fenced READ was answered");
        assert!(matches!(written, Ok(false)), "a fenced WRITE was answered");
        assert!(took < std::time::Duration::from_secs(2), "waited {took:?}");
    });
    Ok(())
}

// Unit: nothing on the wire tells a connection reported as failed from one
// that is served with no deadline.
#[test]
fn a_connection_refused_at_join_is_not_left_served() -> Result<()> {
    let f = Fixture::new()?;
    with_loop(&f, CAPS.requests, |served| {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let _stream = TcpStream::connect(listener.local_addr()?)?;
        let (peer, _) = listener.accept()?;
        let socket = Arc::new(Socket::new(peer, true));
        std::thread::sleep(crate::rpc::stream::socket::PRE_AUTH + Duration::from_millis(100));
        assert!(add(served, &socket).is_err());
        assert_eq!(served.connections(), 0);
        Ok(())
    })
}

// Unit: only a hook can panic between two requests.
#[test]
fn a_panic_outside_a_request_fences_the_volume_and_ends_the_connection() -> Result<()> {
    let f = Fixture::new()?;
    serve(&f, CAPS.requests, |client, _, served| {
        served.before_rearm(Box::new(|| std::panic::resume_unwind(Box::new("planted"))));
        client.write_all(&owner_null(1)?)?;
        // The reply may arrive first; then the server closes.
        let mut reply = Vec::new();
        client.read_to_end(&mut reply)?;
        assert!(f.export.fence.run("probe", || ()).is_none(), "not fenced");
        Ok(())
    })
}
