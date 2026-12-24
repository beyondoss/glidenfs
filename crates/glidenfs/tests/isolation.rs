//! Listener admission over real TCP (verify/isolation-design.md M1, T1.1).
//! An attested listener admits the peers the host attests on its own path
//! and gives every other peer no reply bytes at all. Needs the `fixture`
//! feature: loopback is the only path an unprivileged test can use.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "fixture")]

#[path = "wirefx/port.rs"]
mod port;
use std::{
    ffi::OsString,
    io::{Read, Write},
    net::TcpStream,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

static STOP: AtomicBool = AtomicBool::new(false);
/// Each test stops only the server it started.
static STOP_FLOOD: AtomicBool = AtomicBool::new(false);

/// A port the server can bind, below the kernel's ephemeral range. A port
/// taken from the ephemeral range (bind to port 0, then close) can be handed
/// to another test's client socket before the server binds it: the flood and
/// exhaustion tests open thousands of connections. Each call returns a port
/// no other call in this process returns.
fn free_port() -> std::io::Result<u16> {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    // The range stays under 32768, the start of the ephemeral range.
    let base =
        10_000 + u16::try_from(std::process::id() % 20_000).map_err(std::io::Error::other)?;
    for _ in 0..64 {
        let port = base + NEXT.fetch_add(1, Ordering::Relaxed) % 2_000;
        if port::hold(port).is_ok() {
            return Ok(port);
        }
    }
    Err(std::io::Error::other(
        "no free port below the ephemeral range",
    ))
}

fn root(name: &str) -> std::io::Result<PathBuf> {
    let root =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("v000"))?;
    Ok(root)
}

/// RPC NULL over AUTH_NONE (RFC 5531 section 7.1) in one record. Returns the
/// reply bytes: the 28-byte reply of an admitted peer, or nothing for a peer
/// the server closed (EOF or reset). A read that times out is an error: it
/// proves neither an answer nor a refusal.
fn null_call(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let words = [0x8000_0028_u32, 7, 0, 2, 100_003, 4, 0, 0, 0, 0, 0];
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    // A refused peer may already be closed: its write can fail the same way.
    let _ = stream.write_all(&bytes);
    let mut reply = Vec::new();
    // An admitted connection stays open, so read the one reply, not to EOF.
    match Read::take(&mut *stream, 28).read_to_end(&mut reply) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => return Err(e),
    }
    Ok(reply)
}

/// [`null_call`] in a record of `size` bytes, more than a small buffer holds.
/// NULL takes no arguments, so what follows the header is not read.
fn large_null_call(stream: &mut TcpStream, size: u32) -> std::io::Result<[u8; 4]> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut bytes: Vec<u8> = [0x8000_0000 | size, 7, 0, 2, 100_003, 4, 0, 0, 0, 0, 0]
        .iter()
        .flat_map(|w| w.to_be_bytes())
        .collect();
    bytes.resize(4 + size as usize, 0);
    stream.write_all(&bytes)?;
    let mut mark = [0; 4];
    stream.read_exact(&mut mark)?;
    Ok(mark)
}

fn connect(port: u16) -> std::io::Result<TcpStream> {
    for _ in 0..200 {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) {
            return Ok(stream);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err(std::io::Error::other("the listener never came up"))
}

/// Two attested listeners, one export each. The first attests only
/// 127.0.0.2; the second attests the loopback peer this test connects from.
#[test]
fn attested_listener_admits_only_attested_peers() -> std::io::Result<()> {
    let (one, two) = (root("iso-attested-one")?, root("iso-attested-two")?);
    let (p1, p2) = (free_port()?, free_port()?);
    let args: Vec<OsString> = [
        "--attested".as_ref(),
        "127.0.0.1".as_ref(),
        p1.to_string().as_ref(),
        one.as_os_str(),
        "127.0.0.2".as_ref(),
        "127.0.0.1".as_ref(),
        p2.to_string().as_ref(),
        two.as_os_str(),
        "127.0.0.1".as_ref(),
    ]
    .iter()
    .map(|a: &&std::ffi::OsStr| (*a).to_owned())
    .collect();
    let server = std::thread::spawn(move || glidenfs::serve_until(&args, &STOP));

    // M1: a peer the host did not attest on this path gets nothing.
    let refused = null_call(&mut connect(p1)?)?;
    // Liveness: the attested peer gets the NULL reply (accepted, xid 7).
    let admitted = null_call(&mut connect(p2)?)?;

    STOP.store(true, Ordering::Release);
    let ended = server
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))?;
    assert!(ended.is_ok(), "{ended:?}");
    assert!(refused.is_empty(), "refused peer got {refused:?}");
    let mut expected = Vec::new();
    for w in [0x8000_0018_u32, 7, 1, 0, 0, 0, 0] {
        expected.extend_from_slice(&w.to_be_bytes());
    }
    assert_eq!(admitted.get(..28), Some(expected.as_slice()));
    Ok(())
}

/// A TCP connection from `source` (a loopback address) to the listener.
fn connect_from(source: std::net::Ipv4Addr, port: u16) -> std::io::Result<TcpStream> {
    use rustix::net::{AddressFamily, SocketType, bind, connect, socket};
    use std::net::{Ipv4Addr, SocketAddrV4};
    let fd = socket(AddressFamily::INET, SocketType::STREAM, None)?;
    bind(&fd, &SocketAddrV4::new(source, 0))?;
    connect(&fd, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
    let stream = TcpStream::from(fd);
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    Ok(stream)
}

/// One NFSv4.1 COMPOUND of a single operation over AUTH_SYS (RFC 8881
/// sections 14.2 and 18.35, RFC 5531 section 8.1). Returns the operation
/// status and the words after it.
fn compound_one(
    stream: &mut TcpStream,
    xid: u32,
    op: u32,
    args: &[u32],
) -> std::io::Result<(u32, Vec<u32>)> {
    // AUTH_SYS body: stamp, empty machine name, uid, gid, no groups.
    let mut words = vec![xid, 0, 2, 100_003, 4, 1, 1, 20, 0, 0, 0, 0, 0, 0, 0];
    // COMPOUND4args: empty tag, minor version 1, one operation.
    words.extend([0, 1, 1, op]);
    words.extend(args);
    let mut call = Vec::new();
    call.extend(
        (0x8000_0000 | u32::try_from(words.len() * 4).map_err(std::io::Error::other)?)
            .to_be_bytes(),
    );
    call.extend(words.iter().flat_map(|w| w.to_be_bytes()));
    stream.write_all(&call)?;
    let mut mark = [0; 4];
    stream.read_exact(&mut mark)?;
    let mut body = vec![0; (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize];
    stream.read_exact(&mut body)?;
    let got: Vec<u32> = body
        .chunks_exact(4)
        .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes))
        .collect();
    // xid, REPLY, MSG_ACCEPTED, verifier (flavor, length), SUCCESS, then
    // COMPOUND4res: status, empty tag, one result: op, status, body.
    let ok = got.get(..6) == Some(&[xid, 1, 0, 0, 0, 0]);
    let results = got.get(6..).filter(|_| ok);
    match results {
        Some([_status, 0, 1, answered, status, rest @ ..]) if *answered == op => {
            Ok((*status, rest.to_vec()))
        }
        _ => Err(std::io::Error::other(format!("unexpected reply {got:?}"))),
    }
}

/// EXCHANGE_ID (op 42) for `owner`: the client id and sequence id it returns.
fn exchange_id(stream: &mut TcpStream, xid: u32, owner: &[u8]) -> std::io::Result<(u64, u32)> {
    let mut args = vec![
        0,
        1,
        u32::try_from(owner.len()).map_err(std::io::Error::other)?,
    ];
    let mut padded = owner.to_vec();
    padded.resize(owner.len().next_multiple_of(4), 0);
    args.extend(
        padded
            .chunks_exact(4)
            .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes)),
    );
    // No flags, SP4_NONE, no implementation id.
    args.extend([0, 0, 0]);
    let (status, rest) = compound_one(stream, xid, 42, &args)?;
    match (status, rest.as_slice()) {
        (0, [hi, lo, sequence, ..]) => Ok(((u64::from(*hi) << 32) | u64::from(*lo), *sequence)),
        _ => Err(std::io::Error::other(format!(
            "EXCHANGE_ID status {status}"
        ))),
    }
}

/// CREATE_SESSION (op 43) that confirms `client`: the operation status.
fn create_session(
    stream: &mut TcpStream,
    xid: u32,
    client: u64,
    sequence: u32,
) -> std::io::Result<u32> {
    let mut args = Vec::new();
    for half in client.to_be_bytes().chunks_exact(4) {
        args.extend(half.try_into().ok().map(u32::from_be_bytes));
    }
    args.extend([sequence, 0]);
    for _ in 0..2 {
        args.extend([0, 8192, 8192, 1024, 2, 4, 0]);
    }
    // No callback program, one AUTH_NONE security parameter.
    args.extend([0, 1, 0]);
    Ok(compound_one(stream, xid, 43, &args)?.0)
}

/// T2.3 (M4, S-8): 1,100 EXCHANGE_IDs from one principal that never confirm
/// them. Another principal's EXCHANGE_ID still succeeds (liveness) and so does
/// the confirming CREATE_SESSION of the record it made before the flood: one
/// principal's unconfirmed records never evict another's.
#[test]
fn one_principals_unconfirmed_flood_cannot_evict_anothers_record() -> std::io::Result<()> {
    use std::net::Ipv4Addr;
    let root = root("iso-exchange-flood")?;
    let port = free_port()?;
    let (attacker, victim) = (Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3));
    let args: Vec<OsString> = [
        "--attested".as_ref(),
        "127.0.0.1".as_ref(),
        port.to_string().as_ref(),
        root.as_os_str(),
        "127.0.0.2,127.0.0.3".as_ref(),
    ]
    .iter()
    .map(|a: &&std::ffi::OsStr| (*a).to_owned())
    .collect();
    let server = std::thread::spawn(move || glidenfs::serve_until(&args, &STOP_FLOOD));
    let work = || -> std::io::Result<()> {
        // The listener must be up before the first connect_from.
        drop(connect(port)?);
        let mut bob = connect_from(victim, port)?;
        let (pending, sequence) = exchange_id(&mut bob, 1, b"bob-before")?;
        let mut mallory = connect_from(attacker, port)?;
        for n in 0_u32..1_100 {
            exchange_id(&mut mallory, 2 + n, format!("flood-{n}").as_bytes())?;
        }
        exchange_id(&mut bob, 2, b"bob-after")?;
        let created = create_session(&mut bob, 3, pending, sequence)?;
        assert_eq!(created, 0, "the flood evicted bob's pending record");
        Ok(())
    };
    let result = work();
    STOP_FLOOD.store(true, Ordering::Release);
    let ended = server
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))?;
    assert!(ended.is_ok(), "{ended:?}");
    result
}

/// Client sockets and the server's, in one process here.
fn raise_descriptors() -> std::io::Result<()> {
    let limits = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    rustix::process::setrlimit(
        rustix::process::Resource::Nofile,
        rustix::process::Rlimit {
            current: limits.maximum,
            maximum: limits.maximum,
        },
    )?;
    Ok(())
}

/// The connections one export may hold.
const CONNECTIONS: usize = glidenfs_kernels::descriptors::MAX_CONNECTIONS;

/// Attested sources `127.0.0.first` on, `count` of them, as a grant.
fn sources(first: u8, count: usize) -> String {
    (0..count)
        .map(|n| format!("127.0.0.{}", usize::from(first) + n))
        .collect::<Vec<_>>()
        .join(",")
}

/// Attack: one attested peer, one of those the grant names, opens
/// connections until the export's 1,088 are all its own. Guarantee
/// (ARCHITECTURE.md "Who can access a volume?", verify/isolation-design.md
/// 3.3): one peer cannot take an export from the others. Peer A stops at its
/// cap; peer B, on the same export, is still served.
#[test]
fn an_attested_peer_cannot_take_the_whole_export() -> std::io::Result<()> {
    use std::net::Ipv4Addr;
    let stop = AtomicBool::new(false);
    let dir = root("iso-attested-cap")?;
    let port = free_port()?;
    let args: Vec<OsString> = [
        "--attested".as_ref(),
        "127.0.0.1".as_ref(),
        port.to_string().as_ref(),
        dir.as_os_str(),
        "127.0.0.2,127.0.0.3".as_ref(),
    ]
    .iter()
    .map(|a: &&std::ffi::OsStr| (*a).to_owned())
    .collect();
    raise_descriptors()?;
    let served = std::thread::scope(|scope| {
        let server = scope.spawn(|| glidenfs::serve_until(&args, &stop));
        let work = || -> std::io::Result<Vec<u8>> {
            drop(connect(port)?); // the listener is up
            // Peer A holds more connections than an export has room for.
            let attacker = (0..CONNECTIONS + 12)
                .map(|_| connect_from(Ipv4Addr::new(127, 0, 0, 2), port))
                .collect::<std::io::Result<Vec<_>>>()?;
            let reply = null_call(&mut connect_from(Ipv4Addr::new(127, 0, 0, 3), port)?)?;
            drop(attacker);
            Ok(reply)
        };
        let reply = work();
        stop.store(true, Ordering::Release);
        let ended = server
            .join()
            .map_err(|_| std::io::Error::other("server thread panicked"))?;
        assert!(ended.is_ok(), "{ended:?}");
        reply
    })?;
    let mut expected = Vec::new();
    for w in [0x8000_0018_u32, 7, 1, 0, 0, 0, 0] {
        expected.extend_from_slice(&w.to_be_bytes());
    }
    assert_eq!(
        served.get(..28),
        Some(expected.as_slice()),
        "peer B was shut out: {served:?}"
    );
    Ok(())
}

/// Attack: authenticated peers of exports one and two (34 attested sources
/// each, 32 connections per source, all held open and silent) try to take
/// every connection the process has (1,088). Guarantee
/// (verify/isolation-design.md 3.3, M4; audit rows TI-23, TI-29, SB-T4): each
/// export keeps a reserved floor of connections, so a granted peer of export
/// three is still served at once instead of waiting out the 180 s read
/// timeout of a thread the attacker holds. RFC 8881 section 2.10.3.1 has no
/// view on this; the expectation is the design's invariant, not RFC text.
#[test]
fn exports_that_fill_the_process_leave_another_export_its_connections() -> std::io::Result<()> {
    use std::net::Ipv4Addr;
    raise_descriptors()?;
    let stop = AtomicBool::new(false);
    let dirs = [
        root("iso-conn-1")?,
        root("iso-conn-2")?,
        root("iso-conn-3")?,
    ];
    let ports = [free_port()?, free_port()?, free_port()?];
    let attackers = CONNECTIONS.div_ceil(32);
    let grants = [
        sources(2, attackers),
        sources(100, attackers),
        "127.0.0.90".to_string(),
    ];
    let mut args: Vec<OsString> = vec!["--attested".into()];
    for ((port, dir), grant) in ports.iter().zip(&dirs).zip(&grants) {
        args.extend([
            "127.0.0.1".into(),
            port.to_string().into(),
            dir.clone().into_os_string(),
            grant.into(),
        ]);
    }
    let reply = std::thread::scope(|scope| {
        let server = scope.spawn(|| glidenfs::serve_until(&args, &stop));
        let work = || -> std::io::Result<Vec<u8>> {
            for port in ports {
                drop(connect(port)?); // every listener is up
            }
            let mut held = Vec::new();
            let [one, two, three] = ports;
            for (port, first) in [(one, 2_u8), (two, 100)] {
                for source in (first..).take(attackers) {
                    for _ in 0..32 {
                        held.push(connect_from(Ipv4Addr::new(127, 0, 0, source), port)?);
                    }
                }
            }
            null_call(&mut connect_from(Ipv4Addr::new(127, 0, 0, 90), three)?)
        };
        let reply = work();
        stop.store(true, Ordering::Release);
        let ended = server
            .join()
            .map_err(|_| std::io::Error::other("server thread panicked"))?;
        assert!(ended.is_ok(), "{ended:?}");
        reply
    })?;
    assert_eq!(reply.len(), 28, "export three was shut out: {reply:?}");
    Ok(())
}

/// A held connection closed by its peer is forgotten by the export, and one
/// that is still open is never forgotten (ARCHITECTURE.md "Who can access a
/// volume?"): with the export's 1,088 connections all held silent (34 attested
/// sources, 32 each), another source is refused with no reply bytes; once ten
/// of the held connections close, it is served; and a stop ends
/// the server while 1,078 silent connections are still open, because the server
/// still holds every one of them to wake it (a connection it had dropped from
/// its registry would block the stop for the 180 s read timeout).
#[test]
fn a_full_export_refuses_one_more_and_forgets_only_closed_connections() -> std::io::Result<()> {
    use std::net::Ipv4Addr;
    raise_descriptors()?;
    let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
    let dir = root("iso-full-export")?;
    let port = free_port()?;
    let full = CONNECTIONS / 32;
    assert_eq!(full * 32, CONNECTIONS, "whole sources fill an export");
    let grant = sources(2, full + 1);
    let args: Vec<OsString> = [
        "--attested",
        "127.0.0.1",
        port.to_string().as_str(),
        dir.to_str().unwrap_or_default(),
        grant.as_str(),
    ]
    .map(OsString::from)
    .to_vec();
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(glidenfs::serve_until(&args, stop));
    });
    drop(connect(port)?);
    let mut held = Vec::new();
    for source in (2_u8..).take(full) {
        for _ in 0..32 {
            held.push(connect_from(Ipv4Addr::new(127, 0, 0, source), port)?);
        }
    }
    let another = u8::try_from(full + 2).unwrap_or(u8::MAX);
    let ninth = Ipv4Addr::new(127, 0, 0, another);
    // Admission is decided as the server accepts: wait for it to hold them all.
    let mut refused = None;
    for _ in 0..100 {
        let reply = null_call(&mut connect_from(ninth, port)?)?;
        if reply.is_empty() {
            refused = Some(reply);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(refused.is_some(), "a connection past the cap was served");
    held.truncate(CONNECTIONS - 10);
    let mut served = Vec::new();
    for _ in 0..100 {
        served = null_call(&mut connect_from(ninth, port)?)?;
        if !served.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(served.len(), 28, "closing ten connections made no room");
    // The silent connections hold none of the export's buffer bytes: a large
    // record is still read, at once and not after their idle timeout.
    let large = large_null_call(&mut connect_from(ninth, port)?, 1 << 19);
    assert!(
        large.is_ok(),
        "a large record beside silent ones: {large:?}"
    );
    stop.store(true, Ordering::Release);
    let result = ended
        .recv_timeout(Duration::from_secs(20))
        .map_err(|_| std::io::Error::other("the server did not stop with connections open"))?;
    assert!(result.is_ok(), "{result:?}");
    drop(held);
    Ok(())
}

/// Stops a server when dropped: a failed assertion must end the test, not
/// leave it waiting for a server nothing stops.
struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// A server of one attested export for `127.0.0.2` and `127.0.0.3`, stopped
/// once `work` returns.
fn serving<T>(name: &str, work: impl FnOnce(u16) -> std::io::Result<T>) -> std::io::Result<T> {
    let stop = AtomicBool::new(false);
    let dir = root(name)?;
    let port = free_port()?;
    let args: Vec<OsString> = [
        "--attested".as_ref(),
        "127.0.0.1".as_ref(),
        port.to_string().as_ref(),
        dir.as_os_str(),
        "127.0.0.2,127.0.0.3".as_ref(),
    ]
    .iter()
    .map(|a: &&std::ffi::OsStr| (*a).to_owned())
    .collect();
    std::thread::scope(|scope| {
        let server = scope.spawn(|| glidenfs::serve_until(&args, &stop));
        let done = {
            let _stop = StopOnDrop(&stop);
            connect(port).and_then(|_| work(port))
        };
        let ended = server
            .join()
            .map_err(|_| std::io::Error::other("server thread panicked"))?;
        assert!(ended.is_ok(), "{ended:?}");
        done
    })
}

/// The mark of a last fragment of `size` bytes, then a NULL call's header.
fn null_start(size: u32) -> Vec<u8> {
    [0x8000_0000 | size, 7, 0, 2, 100_003, 4, 0, 0, 0, 0, 0]
        .iter()
        .flat_map(|w| w.to_be_bytes())
        .collect()
}

/// Whether the server has closed `stream`, waiting `patience` to see it.
fn closed(stream: &mut TcpStream, patience: Duration) -> std::io::Result<bool> {
    use std::io::ErrorKind::{ConnectionReset, TimedOut, WouldBlock};
    stream.set_read_timeout(Some(patience))?;
    match stream.read(&mut [0]) {
        Ok(0) => Ok(true),
        Ok(_) => Err(std::io::Error::other("a half-sent record was answered")),
        Err(e) if e.kind() == ConnectionReset => Ok(true),
        Err(e) if matches!(e.kind(), WouldBlock | TimedOut) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Attack: a peer begins records and never finishes them, silent or a byte at
/// a time, so that the export's large buffers (31) stay lent. Guarantee
/// (ARCHITECTURE.md "A record has one deadline"): each connection is closed 30
/// s after its record began, and its buffer serves the next request. RFC 8881
/// has no view on this; the expectation is the design's invariant.
#[test]
fn a_record_not_whole_in_time_ends_its_connection_and_frees_its_buffer() -> std::io::Result<()> {
    use std::{net::Ipv4Addr, time::Instant};
    const DUE: Duration = Duration::from_secs(30);
    const EARLY: Duration = Duration::from_secs(28);
    const LATE: Duration = Duration::from_secs(40);
    let honest = Ipv4Addr::new(127, 0, 0, 3);
    serving("iso-record-deadline", |port| {
        let began = Instant::now();
        let mut silent = (0..31)
            .map(|_| {
                let mut stream = connect_from(Ipv4Addr::new(127, 0, 0, 2), port)?;
                stream.write_all(&null_start(1 << 19))?;
                Ok(stream)
            })
            .collect::<std::io::Result<Vec<_>>>()?;
        // One byte of a mark, and a small record that keeps arriving.
        let mut mark = connect_from(honest, port)?;
        mark.write_all(&[0x80])?;
        let mut drip = connect_from(honest, port)?;
        drip.write_all(&null_start(1_000))?;
        std::thread::sleep(Duration::from_secs(1));
        // A large record now waits for a buffer until one of the 31 returns.
        let mut waiting = connect_from(honest, port)?;
        let served = std::thread::scope(|scope| {
            let served = scope.spawn(|| {
                let mut request = null_start(1 << 19);
                request.resize(4 + (1 << 19), 0);
                waiting.set_read_timeout(Some(LATE))?;
                waiting.write_all(&request)?;
                waiting.read_exact(&mut [0; 4])?;
                Ok::<_, std::io::Error>(began.elapsed())
            });
            while !closed(&mut drip, Duration::from_secs(1))? {
                assert!(began.elapsed() < LATE, "a dripped record is still read");
                // Closed between the look and the write is closed too.
                let _ = drip.write_all(&[0]);
            }
            let dripped = began.elapsed();
            assert!(dripped >= EARLY, "cut after {dripped:?}, due at {DUE:?}");
            served
                .join()
                .map_err(|_| std::io::Error::other("the writer panicked"))?
        })?;
        assert!(
            (EARLY..LATE).contains(&served),
            "a buffer came back after {served:?}"
        );
        for stream in silent.iter_mut().chain([&mut mark]) {
            assert!(closed(stream, Duration::from_secs(5))?, "a record is held");
        }
        Ok(())
    })
}

/// An honest peer on a thin link: the largest write, 1 MiB at 50 KiB/s, takes
/// 20 s, inside the record's 30 s (which allow down to about 35 KiB/s).
#[test]
fn a_large_record_at_50_kib_a_second_is_answered() -> std::io::Result<()> {
    serving("iso-thin-link", |port| {
        let mut stream = connect_from(std::net::Ipv4Addr::new(127, 0, 0, 2), port)?;
        let mut request = null_start(1 << 20);
        request.resize(4 + (1 << 20), 0);
        for piece in request.chunks(5 * 1024) {
            stream.write_all(piece)?;
            std::thread::sleep(Duration::from_millis(100));
        }
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.read_exact(&mut [0; 4])
    })
}
