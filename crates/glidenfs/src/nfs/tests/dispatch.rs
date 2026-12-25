//! One connection's requests execute concurrently. The reader admits each
//! request itself (SEQUENCE takes the slot), so a retry that follows on the
//! same connection already finds it Running; the operations run on one of the
//! export's workers, and no worker ever waits to send. Real loopback TCP, the
//! production
//! `tcp_connection`; a hook (`seam::arm_before_operations`) holds a request
//! mid-flight so the order is exact and nothing sleeps for a race.
//! Rows: verify/audit/concurrency.md.
#![allow(
    clippy::indexing_slicing,
    reason = "reply words at fixed offsets of a reply the test just read"
)]
use super::*;
#[cfg(feature = "krb5i")]
mod gss;
use crate::{
    ids::ClientId,
    limits::CONNECTION_REPLIES,
    nfs::placement::{CALM_REQUESTS, READ_BACKLOG},
    rpc::{
        Capacity, ReplyFrame, Staff,
        stream::{Memory, ReplyStream, socket::Socket},
        workers::WORKER_NAME,
    },
    seam::{self, Gate},
    session::test_principal,
};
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

/// An operation that can block, so a worker takes it: TEST_STATEID of nothing.
const ON_A_WORKER: &[u32] = &[55, 0];

/// Run `body` with at most `threads` workers for one export.
fn with_workers<T>(
    f: &Fixture,
    threads: usize,
    body: impl FnOnce(&Staff<'_, '_>) -> Result<T>,
) -> Result<T> {
    let capacity = Capacity::new(threads);
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| body(&capacity.start(scope, &f.export, &stop)))
}

/// Serve one connection of `f`'s export through `tcp_connection`, run `client`
/// against it, and end the connection.
fn serve<T>(
    f: &Fixture,
    threads: usize,
    client: impl FnOnce(&mut TcpStream, &TcpStream, &Staff<'_, '_>) -> Result<T>,
) -> Result<T> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut stream = TcpStream::connect(listener.local_addr()?)?;
    let (peer, _) = listener.accept()?;
    peer.set_nodelay(true)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(WAIT))?;
    let socket = Arc::new(Socket::new(peer.try_clone()?, false));
    with_workers(f, threads, |staff| {
        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                crate::rpc::tcp_connection(&socket, None, Some(Arc::new(test_principal())), staff)
            });
            let _close = Close(stream.try_clone()?);
            let result = client(&mut stream, &peer, staff);
            drop(_close);
            let _ = server.join();
            result
        })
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

/// A request never waits for a worker: with the only one held, the next is
/// run by its reader, and answers first.
#[test]
fn with_no_free_worker_the_reader_runs_the_request() -> Result<()> {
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
    serve(&f, 1, |client, _, _| {
        let mut wire = call(&f, session, (1, 0, 1), &[ON_A_WORKER])?;
        wire.extend(call(&f, session, (2, 1, 1), &[ON_A_WORKER])?);
        client.write_all(&wire)?;
        assert_eq!(read_reply(client)?.0, 2);
        gate.open();
        assert_eq!(read_reply(client)?.0, 1);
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
/// connection's bindings, RFC 8881 §18.37.3) runs on the reader, never on a
/// worker, and does not wait behind a request that is held in flight on
/// another slot. It also meets that request: "If there are outstanding
/// requests... the replier MAY return NFS4ERR_DELAY", so the session, which the
/// held request keeps alive, is not destroyed.
#[test]
fn a_connection_operation_runs_on_the_reader_beside_a_held_request() -> Result<()> {
    let f = Fixture::new()?;
    let session = session_with(&f, 4, 8192)?;
    let gate = Arc::new(Gate::default());
    let slots = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _hold = {
        let (gate, slots) = (Arc::clone(&gate), Arc::clone(&slots));
        seam::arm_before_operations(crate::testing::AsSession::id(session), move |slot, _| {
            if let Ok(mut seen) = slots.lock() {
                let worker = std::thread::current().name() == Some(WORKER_NAME);
                seen.push((slot, worker));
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
        assert_eq!(
            ran,
            [(0, true), (1, false)],
            "the held request ran on a worker, DESTROY_SESSION on the reader"
        );
        Ok(())
    })
}

/// Executions at once never exceed the workers plus the reader that
/// runs one itself, and a connection with free workers does overlap: two
/// requests are held until both are inside their operations (a connection
/// that ran them one by one never gets there and the wait times out).
#[test]
fn executing_requests_are_bounded_by_the_workers_plus_the_reader() -> Result<()> {
    const WORKERS: usize = 3;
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
    serve(&f, WORKERS, |client, _, staff| {
        let mut wire = Vec::new();
        for slot in 0..12 {
            wire.extend(call(&f, session, (slot + 1, slot, 1), &[ON_A_WORKER])?);
        }
        client.write_all(&wire)?;
        for _ in 0..12 {
            let (_, reply) = read_reply(client)?;
            assert_eq!((reply[REPLY_STATUS], reply[SEQUENCE_STATUS]), (0, 0));
        }
        assert!(staff.busy() <= WORKERS);
        Ok(())
    })?;
    assert!(met.load(Ordering::SeqCst), "two requests never overlapped");
    assert!(widest.load(Ordering::SeqCst) <= WORKERS + 1);
    Ok(())
}

struct Leave(Arc<AtomicUsize>);
impl Drop for Leave {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// R5: an export holds no worker while idle, starts them as requests need
/// them up to its limit, and reaches the limit again after they have left.
#[test]
fn workers_start_on_demand_leave_when_quiet_and_return() -> Result<()> {
    const LIMIT: usize = 3;
    let f = Fixture::new()?;
    let session = session_with(&f, 8, 8192)?;
    let gate = Arc::new(std::sync::Mutex::new(Arc::new(Gate::default())));
    let _hold = {
        let gate = Arc::clone(&gate);
        seam::arm_before_operations(crate::testing::AsSession::id(session), move |_, _| {
            // The reader runs what no worker is free for, and is not held.
            if std::thread::current().name() == Some(WORKER_NAME)
                && let Ok(gate) = gate.lock().map(|g| Arc::clone(&g))
            {
                gate.wait(WAIT);
            }
            Box::new(())
        })
    };
    serve(&f, LIMIT, |client, _, staff| {
        for burst in 1..=2 {
            assert_eq!(staff.live(), 0, "before burst {burst}");
            let held = Arc::new(Gate::default());
            if let Ok(mut gate) = gate.lock() {
                *gate = Arc::clone(&held);
            }
            let _release = held.opens_on_drop();
            let mut wire = Vec::new();
            for slot in 0..5 {
                wire.extend(call(&f, session, (slot + 1, slot, burst), &[ON_A_WORKER])?);
            }
            client.write_all(&wire)?;
            // Two found every worker busy and ran on the reader.
            read_reply(client)?;
            read_reply(client)?;
            assert_eq!(
                (staff.live(), staff.busy()),
                (LIMIT, LIMIT),
                "burst {burst}"
            );
            held.open();
            for _ in 0..LIMIT {
                read_reply(client)?;
            }
            let deadline = Instant::now() + WAIT;
            while staff.live() != 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        assert_eq!(staff.live(), 0);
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
    serve(&f, 2, |client, server, staff| {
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
        while (started.load(Ordering::SeqCst) < REQUESTS as usize || staff.busy() != 0)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        let (began, held) = (started.load(Ordering::SeqCst), staff.busy());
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
    serve(&f, 4, |client, server, _| {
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

/// Start recording, for each request of `session` that runs, whether it did
/// so on a worker.
fn record_threads(session: SessionId, ran: &Arc<std::sync::Mutex<Vec<bool>>>) -> impl Drop {
    let ran = Arc::clone(ran);
    seam::arm_before_operations(crate::testing::AsSession::id(session), move |_, _| {
        if let Ok(mut seen) = ran.lock() {
            seen.push(std::thread::current().name() == Some(WORKER_NAME));
        }
        Box::new(())
    })
}

/// The next request of slot 0, sent alone and answered before the caller goes
/// on.
fn one_at_a_time(
    client: &mut TcpStream,
    f: &Fixture,
    session: SessionId,
    serial: &mut u32,
    op: &[u32],
) -> Result<()> {
    *serial += 1;
    client.write_all(&call(f, session, (*serial, 0, *serial), &[op])?)?;
    assert_eq!(read_reply(client)?.1[SEQUENCE_STATUS], 0);
    Ok(())
}

/// A request that can block goes to a worker until the connection has had
/// `CALM_REQUESTS` requests in a row with no overlap, and then stays on its
/// reader. One that cannot block stays there from the start.
#[test]
fn a_connection_with_one_request_at_a_time_keeps_them_on_its_reader() -> Result<()> {
    let f = Fixture::new()?;
    let session = session_with(&f, 4, 8192)?;
    let ran = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _record = record_threads(session, &ran);
    let calm = CALM_REQUESTS as usize;
    serve(&f, 4, |client, _, _| {
        let mut serial = 0;
        for _ in 0..calm + 2 {
            one_at_a_time(client, &f, session, &mut serial, ON_A_WORKER)?;
        }
        Ok(())
    })?;
    let mut expected = vec![true; calm];
    expected.extend([false, false]);
    assert_eq!(ran.lock().map(|r| r.clone()).unwrap_or_default(), expected);
    Ok(())
}

/// The first overlap sends requests that can block back to the workers, until
/// the connection has been calm again.
#[test]
fn the_first_overlap_sends_requests_back_to_the_workers() -> Result<()> {
    let f = Fixture::new()?;
    let session = session_with(&f, 4, 8192)?;
    let ran = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _record = record_threads(session, &ran);
    let calm = CALM_REQUESTS as usize;
    serve(&f, 4, |client, _, _| {
        let mut serial = 0;
        // Requests that cannot block count towards calm and stay here.
        for _ in 0..calm {
            one_at_a_time(client, &f, session, &mut serial, &[24])?;
        }
        one_at_a_time(client, &f, session, &mut serial, ON_A_WORKER)?;
        // Two at once: the second has arrived before the first is answered.
        serial += 1;
        let mut both = call(&f, session, (serial, 0, serial), &[ON_A_WORKER])?;
        both.extend(call(&f, session, (100, 1, 1), &[ON_A_WORKER])?);
        client.write_all(&both)?;
        read_reply(client)?;
        read_reply(client)?;
        one_at_a_time(client, &f, session, &mut serial, ON_A_WORKER)
    })?;
    let ran = ran.lock().map(|r| r.clone()).unwrap_or_default();
    assert_eq!(ran.get(..=calm), Some(vec![false; calm + 1].as_slice()));
    // The first of the pair, with the second waiting, and the one after it.
    assert_eq!(ran.get(calm + 1), Some(&true));
    assert_eq!(ran.get(calm + 3), Some(&true));
    Ok(())
}

/// What never touches the disk stays on the reader, however much waits behind
/// it.
#[test]
fn a_request_that_needs_no_disk_stays_on_its_reader() -> Result<()> {
    let f = Fixture::new()?;
    let session = session_with(&f, 4, 8192)?;
    let ran = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _record = record_threads(session, &ran);
    serve(&f, 4, |client, _, _| {
        let mut wire = call(&f, session, (1, 0, 1), &[&[24]])?;
        wire.extend(call(&f, session, (2, 1, 1), &[&[24]])?);
        client.write_all(&wire)?;
        read_reply(client)?;
        read_reply(client)?;
        Ok(())
    })?;
    assert_eq!(
        ran.lock().map(|r| r.clone()).unwrap_or_default(),
        [false, false]
    );
    Ok(())
}

/// A READ runs on the reader while its data is cached, and goes to a worker
/// when the disk would have to be read, with the same reply.
#[test]
fn a_read_leaves_the_reader_only_if_it_would_block() -> Result<()> {
    let f = Fixture::on_disk()?;
    fs::write(f.root.join("big"), vec![7; 65536])?;
    let session = session_with(&f, 4, 69632)?;
    let ran = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _record = record_threads(session, &ran);
    let client_id = f.export.client_of(session)?;
    serve(&f, 4, |client, _, _| {
        client.write_all(&read_big(&f, session, (1, 0, 1))?)?;
        let cached = read_reply(client)?.1;
        let _uncached = seam::arm_uncached(client_id);
        client.write_all(&read_big(&f, session, (1, 0, 2))?)?;
        let uncached = read_reply(client)?.1;
        assert_eq!((cached[REPLY_STATUS], uncached[REPLY_STATUS]), (0, 0));
        assert_eq!(
            cached[cached.len() - 16_000..],
            uncached[uncached.len() - 16_000..]
        );
        Ok(())
    })?;
    // The second run of the second READ is the worker's.
    assert_eq!(
        ran.lock().map(|r| r.clone()).unwrap_or_default(),
        [false, false, true]
    );
    Ok(())
}

/// With more waiting than `READ_BACKLOG`, even a cached READ goes to a worker.
/// Two sessions give one connection enough READs in flight.
#[test]
fn a_read_with_a_long_backlog_goes_to_a_worker() -> Result<()> {
    let f = Fixture::on_disk()?;
    fs::write(f.root.join("big"), vec![7; 65536])?;
    let sessions = [session_with(&f, 32, 69632)?, session_with(&f, 32, 69632)?];
    let ran = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _record = sessions.map(|session| record_threads(session, &ran));
    serve(&f, 16, |client, _, _| {
        let mut wire = Vec::new();
        let mut xid = 0;
        for session in sessions {
            for slot in 0..32 {
                xid += 1;
                wire.extend(read_big(&f, session, (xid, slot, 1))?);
            }
        }
        assert!(wire.len() > READ_BACKLOG + 2048, "{}", wire.len());
        client.write_all(&wire)?;
        for _ in 0..64 {
            assert_eq!(read_reply(client)?.1[REPLY_STATUS], 0);
        }
        Ok(())
    })?;
    let ran = ran.lock().map(|r| r.clone()).unwrap_or_default();
    assert!(
        ran.contains(&true),
        "none of 64 waiting READs left the reader"
    );
    Ok(())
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
    serve(&f, 2, |client, server, staff| {
        narrow(client, server)?;
        client.write_all(&read_big(&f, session, (1, 0, 1))?)?;
        settled(&runs, 1);
        while staff.busy() != 0 {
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
    let capacity = Capacity::new(STALLED_READS as usize);
    let stop = AtomicBool::new(false);
    let began = Instant::now();
    std::thread::scope(|scope| {
        let staff = capacity.start(scope, &f.export, &stop);
        let server = scope.spawn(move || {
            let staff = staff;
            let result =
                crate::rpc::tcp_connection(&socket, None, Some(Arc::new(test_principal())), &staff);
            (began.elapsed(), result.map_err(|e| e.kind()))
        });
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
        while !server.is_finished() && began.elapsed() < patience {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut stream = Vec::new();
        let ended = match client.read_to_end(&mut stream) {
            Ok(_) => true,
            Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
        };
        drop(_close);
        let (teardown, result) = server
            .join()
            .map_err(|_| std::io::Error::other("the server panicked"))?;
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
fn connect<'scope, 'env>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    staff: &'env Staff<'_, '_>,
) -> Result<TcpStream> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let stream = TcpStream::connect(listener.local_addr()?)?;
    let (peer, _) = listener.accept()?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(WAIT))?;
    // So that a reply the client does not read stays in the server.
    rustix::net::sockopt::set_socket_send_buffer_size(&peer, 4096)?;
    let socket = Arc::new(Socket::new(peer, false));
    scope.spawn(move || {
        crate::rpc::tcp_connection(&socket, None, Some(Arc::new(test_principal())), staff)
    });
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
    with_workers(&f, 2, |staff| {
        std::thread::scope(|scope| {
            let mut client = connect(scope, staff)?;
            let _close = Close(client.try_clone()?);
            client.write_all(&read_of(&f, session, (1, 0, 1), MIB)?)?;
            let (_, full) = read_reply(&mut client)?;
            // Where the READ's count is, in every reply to this COMPOUND.
            let count_at = full.len() - (MIB / 4) as usize - 1;
            assert_eq!(full[count_at], MIB);
            // Each sends the mark of a large record and no more.
            let mut holders = Vec::new();
            for _ in 0..crate::buffers::LARGE_BUFFERS {
                let mut holder = connect(scope, staff)?;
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
            let mut writer = connect(scope, staff)?;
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
    with_workers(&f, 2, |staff| {
        std::thread::scope(|scope| {
            let mut hoarder = connect(scope, staff)?;
            let _close = Close(hoarder.try_clone()?);
            rustix::net::sockopt::set_socket_recv_buffer_size(&hoarder, 4096)?;
            for slot in 0..ASKED {
                hoarder.write_all(&read_of(&f, hoarded, (slot + 1, slot, 1), MIB)?)?;
            }
            // The reader stops at its connection's budget of replies.
            let ran = settled(&runs, CONNECTION_REPLIES);
            assert!(ran >= CONNECTION_REPLIES, "{ran} ran");
            let mut client = connect(scope, staff)?;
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
    with_workers(&f, 2, |staff| {
        std::thread::scope(|scope| {
            let mut client = connect(scope, staff)?;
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
    with_workers(&f, 1, |staff| {
        std::thread::scope(|scope| {
            scope.spawn(|| crate::rpc::tcp_connection(&socket, None, None, staff));
            client.write_all(&(0x8000_0000 | MIB).to_be_bytes())?;
            assert_eq!(client.read(&mut [0; 1])?, 0, "the connection stayed open");
            Ok(())
        })
    })
}

/// A socket that counts the sends tried on it.
struct Counted(Arc<Socket>, Arc<AtomicUsize>);

impl crate::rpc::stream::Transport for Counted {
    fn write_now(&self, records: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.write_now(records)
    }

    fn shutdown(&self) {
        self.0.shutdown();
    }

    fn socket(&self) -> Option<&Socket> {
        Some(&self.0)
    }
}

// The reader of a connection whose socket is full sleeps until the socket has
// room: a peer that reads nothing costs a few sends, not a core. Unit: the
// system calls are what is asked about, and no reply shows them.
#[test]
fn a_full_socket_is_waited_for_not_polled_in_a_loop() -> std::io::Result<()> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let client = std::net::TcpStream::connect(listener.local_addr()?)?;
    rustix::net::sockopt::set_socket_recv_buffer_size(&client, 4096)?;
    let (peer, _) = listener.accept()?;
    rustix::net::sockopt::set_socket_send_buffer_size(&peer, 4096)?;
    let socket = Arc::new(Socket::new(peer, false));
    socket.configure(Duration::from_millis(500))?;
    let sends = Arc::new(AtomicUsize::new(0));
    let replies = crate::rpc::stream::ReplyStream::new(Counted(socket, Arc::clone(&sends)));
    let mut reply = crate::rpc::ReplyFrame::new(Arc::<crate::buffers::Buffers>::default().take());
    reply.0.resize(1 << 16, 0);
    let pool = Arc::<crate::buffers::Buffers>::default();
    let mut second = crate::rpc::ReplyFrame::new(pool.take());
    second.0.resize(1 << 16, 0);
    replies.post(reply);
    replies.post(second);
    replies.finish()?;
    assert!(replies.failure().is_err(), "the peer read nothing");
    let sends = sends.load(Ordering::Relaxed);
    assert!(sends < 20, "{sends} sends to a full socket");
    drop(client);
    Ok(())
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
    let (_reader, replies) = crate::rpc::stream::split_with_large_deadline(
        socket,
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
    replies.finish()?;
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
    serve(f, 4, |client, _, _| {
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

/// Audit finding 1, the other side of it: with one request at a time a
/// hand-off delays nothing and costs a wakeup, so a LOOKUP that reads the disk
/// then stays on its reader. Before the connection is calm it runs on the
/// reader, which gives it back, and again on a worker.
#[test]
fn a_cold_lookup_of_a_calm_connection_stays_on_its_reader() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("cld"), b"cold")?;
    let session = session_with(&f, 4, 8192)?;
    let (entered, release) = (Arc::new(Gate::default()), Arc::new(Gate::default()));
    release.open();
    let _slow = seam::arm_slow(
        f.export.client_of(session)?,
        Some(b"cld"),
        &entered,
        &release,
    );
    let ran = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _record = record_threads(session, &ran);
    let calm = CALM_REQUESTS as usize;
    serve(&f, 4, |client, _, _| {
        let mut serial = 0;
        for _ in 0..=calm {
            serial += 1;
            let [root, v000, cold] = file(b"cld");
            client.write_all(&call(
                &f,
                session,
                (serial, 0, serial),
                &[&root, &v000, &cold],
            )?)?;
            assert_eq!(read_reply(client)?.1[REPLY_STATUS], 0);
        }
        Ok(())
    })?;
    let mut expected = [false, true].repeat(calm);
    expected.push(false);
    assert_eq!(ran.lock().map(|r| r.clone()).unwrap_or_default(), expected);
    Ok(())
}

/// A connection whose reading has been lent to followers: its first request is
/// held on the home thread and the second, sent with it, has been answered by
/// a follower (ARCHITECTURE, "Leader and followers").
struct Lent {
    session: SessionId,
    gate: Arc<Gate>,
}

/// A LOOKUP, which may wait for the disk, so the reading moves on.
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
fn lent(
    body: impl FnOnce(&Fixture, &Lent, &mut TcpStream, &Staff<'_, '_>) -> Result<()>,
) -> Result<()> {
    lent_with(4, &[0], body)
}

/// [`lent`] with at most `threads` workers, holding what arrives on the slots
/// in `held` inside its operations until the gate opens.
fn lent_with(
    threads: usize,
    held: &'static [u32],
    body: impl FnOnce(&Fixture, &Lent, &mut TcpStream, &Staff<'_, '_>) -> Result<()>,
) -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![7; 4096])?;
    let session = session_with(&f, 16, 8192)?;
    let gate = Arc::new(Gate::default());
    let _hold = {
        let gate = Arc::clone(&gate);
        seam::arm_before_operations(crate::testing::AsSession::id(session), move |slot, _| {
            if held.contains(&slot) {
                gate.wait(WAIT);
            }
            Box::new(())
        })
    };
    let opens = Arc::clone(&gate);
    let _release = opens.opens_on_drop();
    let lent = Lent { session, gate };
    serve(&f, threads, |client, _, staff| {
        let mut wire = walk(&f, session, (1, 0, 1))?;
        wire.extend(walk(&f, session, (2, 1, 1))?);
        client.write_all(&wire)?;
        answered(client, 2)?;
        body(&f, &lent, client, staff)
    })
}

/// Bytes that arrive between a follower's last read and the re-arm wake the
/// next one: re-arming looks at readiness.
#[test]
fn a_request_that_arrives_before_the_socket_is_armed_again_is_answered() -> Result<()> {
    lent(|f, lent, client, staff| {
        let late = walk(f, lent.session, (4, 3, 1))?;
        let mut writer = client.try_clone()?;
        let mut late = Some(late);
        staff.before_rearm(Box::new(move || {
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

/// What the reader already has in its buffer is not on the socket: the next
/// follower is woken all the same.
#[test]
fn requests_that_arrive_together_are_all_answered_by_followers() -> Result<()> {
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

/// Counts the turns that give the role back and arm the socket again.
fn count_rearms(staff: &Staff<'_, '_>) -> Arc<AtomicUsize> {
    let turns = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&turns);
    staff.before_rearm(Box::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
    }));
    turns
}

/// ARCHITECTURE, "Who reads a connection": a turn takes every request that has
/// arrived, so requests sent together cost one re-arm, not one each.
#[test]
fn one_turn_takes_every_request_that_has_arrived() -> Result<()> {
    lent_with(16, &[0], |f, lent, client, staff| {
        let turns = count_rearms(staff);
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
        assert_eq!(turns.load(Ordering::SeqCst), 1);
        lent.gate.open();
        answered(client, 1)
    })
}

/// No admitted request waits behind one that runs: with no worker free for the
/// first of two, the socket is armed again before that one runs, and the
/// second answers while it is held.
#[test]
fn with_no_free_worker_a_turn_arms_the_socket_before_it_runs() -> Result<()> {
    // Three threads: the held request and two followers.
    lent_with(3, &[0, 2], |f, lent, client, _| {
        let mut wire = walk(f, lent.session, (3, 2, 1))?;
        wire.extend(walk(f, lent.session, (4, 3, 1))?);
        client.write_all(&wire)?;
        answered(client, 4)?;
        lent.gate.open();
        let mut held = [read_reply(client)?.0, read_reply(client)?.0];
        held.sort_unstable();
        assert_eq!(held, [1, 3]);
        Ok(())
    })
}

/// A client that keeps sending does not keep a follower: a turn ends after
/// `CONNECTION_REPLIES` records. All are on one slot, so they are admitted in
/// the order sent or refused as misordered.
#[test]
fn a_turn_ends_though_more_has_arrived() -> Result<()> {
    const SENT: u32 = 80;
    lent(|f, lent, client, staff| {
        let turns = count_rearms(staff);
        let mut wire = Vec::new();
        for n in 1..=SENT {
            wire.extend(call(f, lent.session, (n + 2, 2, n), &[])?);
        }
        client.write_all(&wire)?;
        for n in 1..=SENT {
            answered(client, n + 2)?;
        }
        let turns = turns.load(Ordering::SeqCst);
        assert!(
            turns >= (SENT as usize).div_ceil(CONNECTION_REPLIES),
            "{turns}"
        );
        lent.gate.open();
        answered(client, 1)
    })
}

/// What a turn admitted before it met the end of its connection still runs
/// once and is answered once.
#[test]
fn what_a_turn_admitted_is_answered_though_the_turn_then_fails() -> Result<()> {
    lent_with(16, &[0], |f, lent, client, _| {
        let mut wire = walk(f, lent.session, (3, 2, 1))?;
        wire.extend(walk(f, lent.session, (4, 3, 1))?);
        // A message that is neither a call nor a reply.
        for word in [0x8000_0008_u32, 5, 7] {
            wire.extend(word.to_be_bytes());
        }
        client.write_all(&wire)?;
        let mut seen = [read_reply(client)?.0, read_reply(client)?.0];
        seen.sort_unstable();
        assert_eq!(seen, [3, 4]);
        lent.gate.open();
        answered(client, 1)?;
        assert_eq!(client.read(&mut [0; 1])?, 0, "still open");
        Ok(())
    })
}

/// Half a record goes back to the home, which waits for the rest: no follower
/// waits for the peer, so only the held request has a worker. A whole record
/// ahead of the half one is answered first.
#[test]
fn a_record_that_arrives_in_two_parts_is_read_whole() -> Result<()> {
    lent(|f, lent, client, staff| {
        // Inside the record mark, then inside the body.
        for (n, cut) in [(3, 2), (5, 60)] {
            let mut first = walk(f, lent.session, (n, n - 1, 1))?;
            let wire = walk(f, lent.session, (n + 1, n, 1))?;
            first.extend_from_slice(&wire[..cut]);
            client.write_all(&first)?;
            answered(client, n)?;
            std::thread::sleep(Duration::from_millis(50));
            let deadline = Instant::now() + Duration::from_secs(2);
            while staff.busy() != 1 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(staff.busy(), 1, "a follower waits for the rest");
            client.write_all(&wire[cut..])?;
            answered(client, n + 1)?;
        }
        lent.gate.open();
        answered(client, 1)
    })
}

/// A connection that ends while its requests run: they finish and their
/// threads come back. `serve` joins the connection's thread.
#[test]
fn a_connection_that_ends_while_lent_lets_its_requests_finish() -> Result<()> {
    lent(|_, lent, client, staff| {
        client.shutdown(std::net::Shutdown::Both)?;
        std::thread::sleep(Duration::from_millis(50));
        lent.gate.open();
        let deadline = Instant::now() + WAIT;
        while staff.busy() != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(staff.busy(), 0);
        Ok(())
    })
}

/// ARCHITECTURE, "Who reads a connection": on a server that lends folders a
/// stock client's reading is lent like any other; a connection that has carried
/// an ownership call keeps one reader.
#[test]
fn an_ownership_call_keeps_its_connection_on_one_reader() -> Result<()> {
    let mut f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![7; 4096])?;
    fs::create_dir(f.root.join("private"))?;
    f.export.owners = Some(Box::new(super::owners::owners(
        &f.root.join("private"),
        &f.root,
    )?));
    let session = session_with(&f, 16, 8192)?;
    for holder in [false, true] {
        serve(&f, 4, |client, _, staff| {
            let lent = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&lent);
            staff.before_rearm(Box::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
            }));
            if holder {
                client.write_all(&owner_null(1)?)?;
                assert_eq!(read_reply(client)?.0, 1);
            }
            let slots = if holder { 2..4 } else { 0..2 };
            let mut wire = Vec::new();
            for slot in slots.clone() {
                wire.extend(walk(&f, session, (slot + 2, slot, 1))?);
            }
            client.write_all(&wire)?;
            for _ in slots {
                assert_eq!(read_reply(client)?.1[SEQUENCE_STATUS], 0);
            }
            assert_eq!(lent.load(Ordering::SeqCst) == 0, holder, "holder {holder}");
            Ok(())
        })?;
    }
    Ok(())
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

/// The idle timeout and the server's stop are the home's to keep while the
/// reading is lent.
#[test]
fn a_lent_connection_still_ends_when_idle_or_stopped() -> Result<()> {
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
        with_workers(&f, 4, |staff| {
            std::thread::scope(|scope| {
                let server = scope.spawn(|| {
                    crate::rpc::tcp_connection(
                        &socket,
                        None,
                        Some(Arc::new(test_principal())),
                        staff,
                    )
                });
                let _close = Close(client.try_clone()?);
                let mut wire = walk(&f, session, (1, 0, 1))?;
                wire.extend(walk(&f, session, (2, 1, 1))?);
                client.write_all(&wire)?;
                read_reply(&mut client)?;
                read_reply(&mut client)?;
                match ends_by {
                    "socket" => socket.stop_reading(),
                    "flag" => staff.stop(),
                    _ => {}
                }
                assert_eq!(client.read(&mut [0; 1])?, 0, "{ends_by}: still open");
                drop(server.join());
                Ok(())
            })
        })?;
    }
    Ok(())
}
