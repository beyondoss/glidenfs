//! Per-request cost of the COMPOUND path, over one loopback connection to a
//! real in-process server (`cargo bench -p glidenfs --bench compound`).
//!
//! Each case is 32 samples of 2,000 requests; a sample's value is its mean
//! ns per request, and the table prints p50 and p95 across the samples. The
//! round trip includes the loopback TCP hop, so "NULL (floor)" (an RPC NULL,
//! no COMPOUND) is printed first: subtract it to read the COMPOUND cost.
//! Not a check and not in main-check; compare the same case before and after
//! a change to the request path, on the same machine.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
use std::{
    ffi::OsString,
    io::{Error, Read, Result, Write},
    net::TcpStream,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const SAMPLES: usize = 32;
const ITERATIONS: usize = 2_000;
const WARMUP: usize = 200;
const WRITE_BYTES: usize = 64 * 1024;
/// The attributes a Linux client asks for on a plain GETATTR (stat): type,
/// change, size, fsid, fileid; then mode, numlinks, owner, owner_group,
/// rawdev, space_used, the three times and mounted_on_fileid.
const STAT_ATTRS: [u32; 2] = [0x0010_011a, 0x00b0_a23a];
/// Channel size that carries a 64 KiB WRITE plus its headers.
const CHANNEL_BYTES: u32 = 69_632;
const PUTROOTFH: u32 = 24;
const LOOKUP: u32 = 15;
const OPEN: u32 = 18;
const GETFH: u32 = 10;
const GETATTR: u32 = 9;
const WRITE: u32 = 38;
const EXCHANGE_ID: u32 = 42;
const CREATE_SESSION: u32 = 43;
const SEQUENCE: u32 = 53;
const RECLAIM_COMPLETE: u32 = 58;

static STOP: AtomicBool = AtomicBool::new(false);

fn words(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|w| w.to_be_bytes()).collect()
}

fn opaque(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = words(&[u32::try_from(bytes.len()).map_err(Error::other)?]);
    out.extend_from_slice(bytes);
    out.resize(out.len() + (bytes.len().wrapping_neg() & 3), 0);
    Ok(out)
}

fn op(code: u32, args: &[u32], rest: &[&[u8]]) -> Vec<u8> {
    let mut out = words(&[code]);
    out.extend(words(args));
    for r in rest {
        out.extend_from_slice(r);
    }
    out
}

/// One RPC record: AUTH_SYS call header (RFC 5531 8.1), then `body`.
fn call(xid: u32, procedure: u32, body: &[u8]) -> Result<Vec<u8>> {
    let mut record = words(&[xid, 0, 2, 100_003, 4, procedure, 1, 20, 0, 0, 0, 0, 0, 0, 0]);
    record.extend_from_slice(body);
    let mark = 0x8000_0000 | u32::try_from(record.len()).map_err(Error::other)?;
    let mut out = mark.to_be_bytes().to_vec();
    out.extend(record);
    Ok(out)
}

/// Send `request`, read one reply record.
fn round_trip(stream: &mut TcpStream, request: &[u8], reply: &mut Vec<u8>) -> Result<()> {
    stream.write_all(request)?;
    let mut mark = [0; 4];
    stream.read_exact(&mut mark)?;
    reply.resize((u32::from_be_bytes(mark) & 0x7fff_ffff) as usize, 0);
    stream.read_exact(reply)
}

/// Word `i` of a reply record.
fn word(reply: &[u8], i: usize) -> Result<u32> {
    reply
        .get(i * 4..i * 4 + 4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or_else(|| Error::other("short reply"))
}

/// The reply is an accepted COMPOUND with status NFS4_OK (word 6).
fn expect_ok(reply: &[u8], what: &str) -> Result<()> {
    match (word(reply, 1)?, word(reply, 5)?, word(reply, 6)?) {
        (1, 0, 0) => Ok(()),
        got => Err(Error::other(format!("{what}: reply {got:?}"))),
    }
}

fn compound(xid: u32, ops: &[u8], count: u32) -> Result<Vec<u8>> {
    let mut body = words(&[0, 1, count]);
    body.extend_from_slice(ops);
    call(xid, 1, &body)
}

fn sequence(session: &[u8; 16], serial: u32) -> Vec<u8> {
    op(SEQUENCE, &[], &[session, &words(&[serial, 0, 0, 0])])
}

/// A confirmed client with a session whose channels carry `CHANNEL_BYTES`
/// and whose RECLAIM_COMPLETE is done: its session id and client id words.
fn open_session(stream: &mut TcpStream, owner: &[u8]) -> Result<([u8; 16], (u32, u32))> {
    let mut reply = Vec::new();
    // EXCHANGE_ID owner is verifier (2 words) then opaque owner.
    let mut args = words(&[0, 1]);
    args.extend(opaque(owner)?);
    args.extend(words(&[0, 0, 0]));
    round_trip(
        stream,
        &compound(1, &op(EXCHANGE_ID, &[], &[&args]), 1)?,
        &mut reply,
    )?;
    expect_ok(&reply, "EXCHANGE_ID")?;
    // After the 7 header words: tag, count, op, status; then clientid, sequenceid.
    let (client, sequence_id) = ((word(&reply, 11)?, word(&reply, 12)?), word(&reply, 13)?);
    let mut args = words(&[client.0, client.1, sequence_id, 0]);
    for _ in 0..2 {
        args.extend(words(&[0, CHANNEL_BYTES, CHANNEL_BYTES, 0, 16, 1, 0]));
    }
    args.extend(words(&[0, 1, 0]));
    round_trip(
        stream,
        &compound(2, &op(CREATE_SESSION, &[], &[&args]), 1)?,
        &mut reply,
    )?;
    expect_ok(&reply, "CREATE_SESSION")?;
    let mut session = [0; 16];
    session.copy_from_slice(
        reply
            .get(44..60)
            .ok_or_else(|| Error::other("short session"))?,
    );
    let mut ops = sequence(&session, 1);
    ops.extend(op(RECLAIM_COMPLETE, &[0], &[]));
    round_trip(stream, &compound(3, &ops, 2)?, &mut reply)?;
    expect_ok(&reply, "RECLAIM_COMPLETE")?;
    Ok((session, client))
}

/// Mean ns per request over `SAMPLES` samples; prints p50 and p95.
fn measure(label: &str, mut one: impl FnMut() -> Result<()>) -> Result<()> {
    for _ in 0..WARMUP {
        one()?;
    }
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            one()?;
        }
        samples.push(start.elapsed().as_nanos() as f64 / ITERATIONS as f64);
    }
    samples.sort_by(f64::total_cmp);
    let at = |p: usize| samples.get(p * SAMPLES / 100).copied().unwrap_or(f64::NAN);
    println!(
        "{label:<32} p50 {:>9.0} ns   p95 {:>9.0} ns   (n={SAMPLES}x{ITERATIONS})",
        at(50),
        at(95)
    );
    Ok(())
}

fn run(stream: &mut TcpStream) -> Result<()> {
    let mut reply = Vec::new();
    let null = call(0, 0, &[])?;
    measure("NULL (floor, no COMPOUND)", || {
        round_trip(stream, &null, &mut reply)
    })?;

    let lookup = op(LOOKUP, &[], &[&opaque(b"v000")?]);
    let data = opaque(&vec![7; WRITE_BYTES])?;

    // The open names the case's own client, so it is built per case.
    for (label, count) in [
        ("SEQUENCE+PUTROOTFH+GETATTR", 3),
        ("stat GETATTR", 4),
        ("5-op OPEN", 5),
        ("WRITE 64 KiB", 5),
    ] {
        let (session, client) = open_session(stream, label.as_bytes())?;
        // seqid, READ|WRITE, deny NONE, clientid, owner, UNCHECKED create with
        // no attributes (opentype, how, empty mask, empty values), CLAIM_NULL.
        let open = op(
            OPEN,
            &[0, 3, 0, client.0, client.1],
            &[
                &opaque(b"owner")?,
                &words(&[1, 0, 0, 0, 0]),
                &opaque(b"bench")?,
            ],
        );
        let root = op(PUTROOTFH, &[], &[]);
        let body = match label {
            "5-op OPEN" => [root, lookup.clone(), open, op(GETFH, &[], &[])].concat(),
            "WRITE 64 KiB" => [
                root,
                lookup.clone(),
                open,
                op(WRITE, &[0, 0, 0, 0, 0, 0, 0], &[&data]),
            ]
            .concat(),
            "stat GETATTR" => [
                root,
                lookup.clone(),
                op(GETATTR, &[2, STAT_ATTRS[0], STAT_ATTRS[1]], &[]),
            ]
            .concat(),
            _ => [root, op(GETATTR, &[1, 0x1a], &[])].concat(),
        };
        let mut serial = 1;
        measure(label, || {
            serial += 1;
            let mut ops = sequence(&session, serial);
            ops.extend_from_slice(&body);
            round_trip(stream, &compound(serial, &ops, count)?, &mut reply)?;
            expect_ok(&reply, label)
        })?;
    }

    // A new owner each request, so every call scans the client table (and, past
    // 1,024 unconfirmed, evicts the oldest): the cost of RFC 8881 18.35.
    let mut n = 0_u64;
    measure("EXCHANGE_ID new owner", || {
        n += 1;
        let mut args = words(&[0, 1]);
        args.extend(opaque(format!("fresh-{n}").as_bytes())?);
        args.extend(words(&[0, 0, 0]));
        round_trip(
            stream,
            &compound(1, &op(EXCHANGE_ID, &[], &[&args]), 1)?,
            &mut reply,
        )?;
        expect_ok(&reply, "EXCHANGE_ID")
    })
}

fn main() -> Result<()> {
    let root =
        PathBuf::from(std::env::var_os("CARGO_TARGET_TMPDIR").unwrap_or_else(|| "/tmp".into()))
            .join("bench-compound");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("v000"))?;
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let args: Vec<OsString> = ["--attested", "127.0.0.1", &port.to_string()]
        .iter()
        .map(OsString::from)
        .chain([root.clone().into_os_string(), "127.0.0.1".into()])
        .collect();
    let server = std::thread::spawn(move || glidenfs::serve_until(&args, &STOP));
    let result = (|| {
        let mut stream = loop {
            match TcpStream::connect(("127.0.0.1", port)) {
                Ok(s) => break s,
                Err(_) => std::thread::sleep(Duration::from_millis(25)),
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_nodelay(true)?;
        run(&mut stream)
    })();
    STOP.store(true, Ordering::Release);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&root);
    result
}
