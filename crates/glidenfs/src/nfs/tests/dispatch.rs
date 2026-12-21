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
    nfs::seam::Gate,
    pool::{Shape, Share},
    session::{ClientId, SessionId, test_principal},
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
                seen.push(slot);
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
        assert_eq!(
            slots.lock().ok().as_deref(),
            Some(&vec![0]),
            "only slot 0 parked"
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
