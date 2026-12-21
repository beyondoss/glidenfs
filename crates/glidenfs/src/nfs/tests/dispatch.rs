//! One connection's requests execute concurrently. The reader admits each
//! request itself (SEQUENCE takes the slot), so a retry that follows on the
//! same connection already finds it Running; the operations run on a worker,
//! and only they hold an executor permit. Real loopback TCP, the production
//! `tcp_connection`; a hook (`seam::arm_before_operations`) holds a request
//! mid-flight so the order is exact and nothing sleeps for a race.
//! Rows: verify/audit/concurrency.md.
#![allow(
    clippy::indexing_slicing,
    reason = "reply words at fixed offsets of a reply the test just read"
)]
use super::*;
use crate::{
    ids::ClientId,
    nfs::seam::Gate,
    pool::{Shape, Share},
    session::{SessionId, test_principal},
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
fn session_with(f: &Fixture, slots: u32, response: u32) -> Result<SessionId> {
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(&random::<8>()?)?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    f.export
        .sessions
        .exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
    let client = ClientId(Input(&reply.0).quad()?);
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[1, 0]);
    for _ in 0..2 {
        arg.words(&[0, 8192, response, 0, 16, slots, 0]);
    }
    arg.words(&[0, 0]);
    let mut reply = Output::default();
    f.export.sessions.create(
        &mut Input(&arg.0),
        &mut reply,
        &f.export.volume,
        Budget::UNLIMITED,
        &mut Bindings::default(),
    )?;
    let session = Input(&reply.0).fixed()?;
    f.export.volume.complete(client)?;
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

/// Serve one connection of `f`'s export through `tcp_connection` with the
/// given executor share, run `client` against it, and end the connection.
fn serve<T>(
    f: &Fixture,
    share: Option<&Share>,
    client: impl FnOnce(&mut TcpStream, &TcpStream) -> Result<T>,
) -> Result<T> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut stream = TcpStream::connect(listener.local_addr()?)?;
    let (peer, _) = listener.accept()?;
    peer.set_nodelay(true)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(WAIT))?;
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            crate::rpc::tcp_connection(
                &peer,
                &f.export,
                &stop,
                None,
                Some(Arc::new(test_principal())),
                share,
            )
        });
        // However the client ends, a failed assertion included, the server
        // must see the connection close or the scope would wait for it.
        let _close = Close(stream.try_clone()?);
        let result = client(&mut stream, &peer);
        drop(_close);
        let _ = server.join();
        result
    })
}

struct Close(TcpStream);
impl Drop for Close {
    fn drop(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

fn executors(total: usize) -> Share {
    Share::solo(Shape {
        name: "executors_refused",
        total,
        ceiling: total,
        min_floor: 1,
    })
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
        seam::arm_before_operations(session, move |slot, _| {
            if slot == 0 {
                gate.wait(WAIT);
            }
            Box::new(())
        })
    };
    let _release = gate.opens_on_drop();
    let share = executors(4);
    serve(&f, Some(&share), |client, _| {
        let mut wire = call(&f, session, (1, 0, 1), &[&[24]])?;
        wire.extend(call(&f, session, (2, 1, 1), &[&[24]])?);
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
        seam::arm_before_operations(session, move |_, _| {
            runs.fetch_add(1, Ordering::SeqCst);
            gate.wait(WAIT);
            Box::new(())
        })
    };
    let _release = gate.opens_on_drop();
    let share = executors(4);
    serve(&f, Some(&share), |client, _| {
        let mut wire = call(&f, session, (1, 0, 1), &[&[24]])?;
        wire.extend(call(&f, session, (2, 0, 1), &[&[24]])?);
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
        seam::arm_before_operations(session, move |slot, _| {
            if let Ok(mut seen) = slots.lock() {
                let worker = std::thread::current().name() == Some(crate::rpc::WORKER_NAME);
                seen.push((slot, worker));
            }
            if slot == 0 {
                gate.wait(WAIT);
            }
            Box::new(())
        })
    };
    let _release = gate.opens_on_drop();
    let share = executors(4);
    serve(&f, Some(&share), |client, _| {
        let mut destroy = vec![44];
        destroy.extend(
            session
                .chunks_exact(4)
                .map(|w| u32::from_be_bytes([w[0], w[1], w[2], w[3]])),
        );
        let mut wire = call(&f, session, (1, 0, 1), &[&[24]])?;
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

/// Executions at once never exceed the executor permits plus the reader that
/// runs one itself, and a connection with free permits does overlap: two
/// requests are held until both are inside their operations (a connection
/// that ran them one by one never gets there and the wait times out).
#[test]
fn executing_requests_are_bounded_by_the_permits_plus_the_reader() -> Result<()> {
    const PERMITS: usize = 3;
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
        seam::arm_before_operations(session, move |slot, _| {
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
    let share = executors(PERMITS);
    serve(&f, Some(&share), |client, _| {
        let mut wire = Vec::new();
        for slot in 0..12 {
            wire.extend(call(&f, session, (slot + 1, slot, 1), &[&[24]])?);
        }
        client.write_all(&wire)?;
        for _ in 0..12 {
            let (_, reply) = read_reply(client)?;
            assert_eq!((reply[REPLY_STATUS], reply[SEQUENCE_STATUS]), (0, 0));
        }
        Ok(())
    })?;
    assert!(met.load(Ordering::SeqCst), "two requests never overlapped");
    assert!(widest.load(Ordering::SeqCst) <= PERMITS + 1);
    assert_eq!(share.held(), 0);
    Ok(())
}

struct Leave(Arc<AtomicUsize>);
impl Drop for Leave {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A client that stops reading holds up its own connection, not the export's
/// executors: its requests finished executing, so every permit is back while
/// their replies sit unwritten in a full socket. The replies are not lost:
/// the client reads all of them afterwards.
#[test]
fn a_client_that_never_reads_pins_no_executor_permit() -> Result<()> {
    const REQUESTS: u32 = 16;
    const SIZE: usize = 65536;
    let f = Fixture::new()?;
    fs::write(f.root.join("big"), vec![7; SIZE])?;
    let session = session_with(&f, 16, 69632)?;
    let started = Arc::new(AtomicUsize::new(0));
    let _count = {
        let started = Arc::clone(&started);
        seam::arm_before_operations(session, move |_, _| {
            started.fetch_add(1, Ordering::SeqCst);
            Box::new(())
        })
    };
    // As many permits as requests: each takes one, so a writer that kept its
    // permit would show as a held one. (With fewer, the reader runs the
    // surplus itself and blocks on its own socket: the client's own problem.)
    let share = executors(REQUESTS as usize);
    serve(&f, Some(&share), |client, server| {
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
        while (started.load(Ordering::SeqCst) < REQUESTS as usize || share.held() != 0)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        let (began, held) = (started.load(Ordering::SeqCst), share.held());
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
        assert_eq!(held, 0, "a writer holds a permit");
        assert_eq!(seen.len(), REQUESTS as usize);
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
    let share = executors(STALLED_READS as usize);
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut client = TcpStream::connect(listener.local_addr()?)?;
    let (peer, _) = listener.accept()?;
    rustix::net::sockopt::set_socket_send_buffer_size(&peer, 4096)?;
    rustix::net::sockopt::set_socket_recv_buffer_size(&client, 4096)?;
    peer.set_write_timeout(Some(SEND_TIMEOUT))?;
    client.set_read_timeout(Some(WAIT))?;
    let stop = AtomicBool::new(false);
    let began = Instant::now();
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let result = crate::rpc::tcp_connection(
                &peer,
                &f.export,
                &stop,
                None,
                Some(Arc::new(test_principal())),
                Some(&share),
            );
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
    let later = Instant::now() + Duration::from_secs(3600);
    f.export.sessions.expire(&f.export.volume, later)?;
    assert_eq!(
        f.export.sessions.replay_buffer_for_test(session, 0),
        Err(crate::status::BAD_SESSION),
        "a lease stayed pinned"
    );
    Ok(())
}

/// Takes three bytes of the first write, then fails as a send timeout does.
struct Torn<'a>(&'a AtomicUsize, Vec<u8>);

impl Write for Torn<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.0.fetch_add(1, Ordering::SeqCst) > 0 {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        let prefix = data.get(..3).unwrap_or(data);
        self.1.extend_from_slice(prefix);
        Ok(prefix.len())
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
fn after_a_torn_record_neither_replies_nor_callbacks_reach_the_socket() -> Result<()> {
    let calls = AtomicUsize::new(0);
    let wire = crate::rpc::Wire::new(Torn(&calls, Vec::new()), None);
    let mut record = Output::default();
    record.words(&[0x8000_0004, 9]);
    let kind = |r: std::io::Result<()>| r.map_err(|e| e.kind());
    let torn = Err(std::io::ErrorKind::WouldBlock);
    assert_eq!(kind((&wire).write_all(&record.0)), torn);
    let written = calls.load(Ordering::SeqCst);
    assert_eq!(kind(wire.send(&mut record)), torn);
    assert_eq!(kind((&wire).write_all(&record.0)), torn);
    assert_eq!(kind((&wire).write(&record.0).map(drop)), torn);
    assert_eq!(kind(wire.failure()), torn);
    assert_eq!(calls.load(Ordering::SeqCst), written);
    Ok(())
}
