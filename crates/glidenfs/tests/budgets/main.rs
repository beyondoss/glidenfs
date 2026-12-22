//! What one tenant can make the server hold: process memory and threads,
//! measured from `/proc/self/status` while real clients on loopback sockets
//! stall. Nothing here names a server type: the server is `serve_until`, the
//! clients speak the wire (audit 3ccf0eb, F3). RED until connection buffers
//! and worker threads are budgeted.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![allow(
    missing_docs,
    dead_code,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "test client over the shared wire helpers"
)]

#[path = "../properties/wire.rs"]
mod wire;

use std::{
    ffi::OsString,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{Mutex, atomic::AtomicBool},
    time::Duration,
};
use wire::{Client, Enc, Res, call_record, compound_args, fail, nfs};

const SLOTS: u32 = 32;
/// Rounds of one request per slot: 8 MiB of READ replies a connection, more
/// than loopback socket buffers take, so the server's writers block.
const WAVES: u32 = 4;
const READ_SIZE: u32 = 65536;
/// Nearly the largest record the server accepts today.
const OVERSIZED: usize = (1 << 20) - 4096;

/// Process-wide measurements: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());
static STOP: AtomicBool = AtomicBool::new(false);

fn status(field: &str) -> Res<usize> {
    let text = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    let line = text
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .ok_or("no such field")?;
    line.trim_start_matches(':')
        .split_whitespace()
        .next()
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| "not a number".to_string())
}

/// A server of this process's own on a loopback port.
fn server(name: &str) -> Res<(u16, PathBuf)> {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("glidenfs-budgets-{name}-{}", std::process::id()));
    std::fs::create_dir_all(root.join("v000")).map_err(|e| e.to_string())?;
    let port = TcpListener::bind(("127.0.0.1", 0))
        .and_then(|l| l.local_addr())
        .map_err(|e| e.to_string())?
        .port();
    let args: Vec<OsString> = vec![
        "127.0.0.1".into(),
        port.to_string().into(),
        root.clone().into(),
        "127.0.0.1".into(),
    ];
    std::thread::spawn(move || glidenfs::serve_until(&args, &STOP));
    for _ in 0..400 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Ok((port, root));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    fail("the server never accepted a connection")
}

/// A record on the wire, record mark included.
fn framed(record: &[u8]) -> Vec<u8> {
    let mark = 0x8000_0000 | record.len() as u32;
    [&mark.to_be_bytes()[..], record].concat()
}

/// PUTFH, LOOKUP, READ with the anonymous stateid, on `slot` at `seqid`.
fn read_call(client: &Client, slot: u32, seqid: u32) -> Vec<u8> {
    let mut ops = client.sequence_op(seqid, slot, SLOTS - 1, false);
    ops.word(nfs::PUTFH).opaque(&client.dir);
    ops.word(nfs::LOOKUP).opaque(b"big");
    ops.words(&[nfs::READ, 0, 0, 0, 0, 0, 0, READ_SIZE]);
    let xid = seqid * SLOTS + slot;
    framed(&call_record(xid, 1, &compound_args(&ops, 4).0))
}

fn read_record(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut mark = [0; 4];
    stream.read_exact(&mut mark)?;
    let mut body = vec![0; (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize];
    stream.read_exact(&mut body)?;
    Ok(body)
}

/// A tenant client with a session and a file, and a second connection of its
/// own that has answered one small READ.
struct Tenant {
    client: Client,
    stream: TcpStream,
}

fn tenant(port: u16, root: &std::path::Path, name: &str) -> Res<Tenant> {
    let client = Client::on(port, root.to_path_buf(), SLOTS, name.as_bytes())?;
    if client.slots() != SLOTS {
        return fail(format!("granted {} slots", client.slots()));
    }
    std::fs::write(client.host_dir().join("big"), vec![7; READ_SIZE as usize])
        .map_err(|e| e.to_string())?;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(60))))
        .and_then(|()| stream.write_all(&read_call(&client, 0, client.seq[0] + 1)))
        .map_err(|e| e.to_string())?;
    let reply = read_record(&mut stream).map_err(|e| e.to_string())?;
    if reply.len() < READ_SIZE as usize {
        return fail(format!("the first READ answered {} bytes", reply.len()));
    }
    Ok(Tenant { client, stream })
}

/// `WAVES` rounds of READs on every slot from a client that reads nothing,
/// each request preceded by `before`. Stops early if the server closes.
fn flood(client: &Client, mut stream: TcpStream, before: &[u8]) {
    for wave in 0..WAVES {
        for slot in 0..SLOTS {
            // Slot 0 has one more behind it: the tenant's first READ.
            let used = client.seq[slot as usize] + u32::from(slot == 0);
            let call = read_call(client, slot, used + wave + 1);
            if stream.write_all(before).is_err() || stream.write_all(&call).is_err() {
                return;
            }
        }
        // Let this round execute before its slots are used again.
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// F3, memory: a client that alternates a record far larger than any request
/// it negotiated with a small request, with replies in flight, must not leave
/// the server holding those large buffers. A server may refuse the large
/// record by closing the connection; it may not keep it.
#[test]
fn oversized_records_between_small_requests_do_not_stay_in_memory() -> Res<()> {
    const CONNECTIONS: usize = 4;
    // Far above what 32 requests of at most 69,632 bytes and their replies
    // need (about 4.5 MiB).
    const PER_CONNECTION_KIB: usize = 8 * 1024;
    let _turn = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (port, root) = server("memory")?;
    let mut tenants = (0..CONNECTIONS)
        .map(|n| tenant(port, &root, &format!("memory-{n}")))
        .collect::<Res<Vec<_>>>()?;
    // An RPC REPLY to no call of the server's: read, then ignored unanswered.
    let mut junk = Enc::default();
    junk.words(&[0xffff_fff0, 1]);
    junk.0.resize(OVERSIZED, 0);
    let junk = framed(&junk.0);
    let before = status("VmRSS")?;
    let (stalled, drained) = std::thread::scope(|scope| -> Res<(usize, usize)> {
        for t in &tenants {
            let stream = t.stream.try_clone().map_err(|e| e.to_string())?;
            let junk = &junk;
            scope.spawn(move || flood(&t.client, stream, junk));
        }
        std::thread::sleep(Duration::from_secs(5));
        let stalled = status("VmRSS")?;
        for t in &tenants {
            let mut stream = t.stream.try_clone().map_err(|e| e.to_string())?;
            for _ in 0..SLOTS * WAVES {
                if read_record(&mut stream).is_err() {
                    break;
                }
            }
        }
        // Idle workers leave after a second.
        std::thread::sleep(Duration::from_secs(3));
        Ok((stalled, status("VmRSS")?))
    })?;
    let (stalled, drained) = (
        stalled.saturating_sub(before),
        drained.saturating_sub(before),
    );
    eprintln!(
        "memory: {CONNECTIONS} connections, RSS +{stalled} KiB stalled, +{drained} KiB drained and idle"
    );
    tenants.clear();
    assert!(
        drained <= CONNECTIONS * PER_CONNECTION_KIB && stalled <= CONNECTIONS * PER_CONNECTION_KIB,
        "{CONNECTIONS} connections hold +{stalled} KiB stalled and +{drained} KiB idle"
    );
    Ok(())
}

/// F3, threads: executor permits bound execution, not the threads blocked
/// writing to clients that stopped reading. One export's connections must not
/// multiply into one thread per slot each.
#[test]
fn stalled_clients_do_not_multiply_threads() -> Res<()> {
    const CONNECTIONS: usize = 16;
    // The readers, and as many workers as one export may run at once (128).
    const BOUND: usize = CONNECTIONS + 128;
    let _turn = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (port, root) = server("threads")?;
    let tenants = (0..CONNECTIONS)
        .map(|n| tenant(port, &root, &format!("threads-{n}")))
        .collect::<Res<Vec<_>>>()?;
    // Each tenant's second connection is already counted, its workers gone.
    std::thread::sleep(Duration::from_secs(2));
    let before = status("Threads")?;
    for t in &tenants {
        flood(
            &t.client,
            t.stream.try_clone().map_err(|e| e.to_string())?,
            &[],
        );
    }
    std::thread::sleep(Duration::from_secs(3));
    let added = status("Threads")?.saturating_sub(before);
    eprintln!("threads: {CONNECTIONS} stalled connections, +{added} threads over {before}");
    assert!(
        added <= BOUND - CONNECTIONS,
        "{CONNECTIONS} stalled connections of one export added {added} threads"
    );
    Ok(())
}
