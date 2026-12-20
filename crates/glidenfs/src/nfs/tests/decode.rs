//! RFC 8881 §16.2.3: the whole COMPOUND is decoded before any operation runs.
//! A request that does not decode has no effect and no SEQUENCE slot use, and
//! answers NFS4ERR_BADXDR with an empty result array (R-4, RC12, RC13).
use super::*;

const BADXDR: u32 = 10036;

fn rebuilt(request: &Output, tail: &[u8], ops: u32) -> Result<Output> {
    let mut copy = Output(request.0.clone());
    // SEQUENCE, PUTROOTFH and LOOKUP come first (see `Fixture::request`).
    copy.patch(8, 3 + ops)?;
    copy.0.extend_from_slice(tail);
    Ok(copy)
}

fn words(words: &[u32]) -> Vec<u8> {
    let mut x = Output::default();
    x.words(words);
    x.0
}

fn word(op: u32, args: &[u32]) -> Vec<u8> {
    [words(&[op]), words(args)].concat()
}

fn named(code: u32, name: &[u8]) -> Result<Vec<u8>> {
    Ok(op(code, &[], &[&opaque(name)?]))
}

fn opaque(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut x = Output::default();
    x.opaque(bytes)?;
    Ok(x.0)
}

fn op(code: u32, args: &[u32], rest: &[&[u8]]) -> Vec<u8> {
    let mut bytes = word(code, args);
    bytes.extend(rest.iter().copied().flatten());
    bytes
}

// One well-formed encoding of every operation the decode pass knows, taken
// from the argument structures of RFC 8881 §18. None is cut by a semantic
// refusal before its last argument.
fn grammar() -> Result<Vec<(&'static str, Vec<u8>)>> {
    let (name, owner) = (opaque(b"name")?, opaque(b"o")?);
    Ok(vec![
        ("ACCESS", op(3, &[1], &[])),
        ("CLOSE", op(4, &[1, 1, 0, 0, 0], &[])),
        ("COMMIT", op(5, &[0, 0, 0], &[])),
        ("GETATTR", op(9, &[1, 1 << 4], &[])),
        ("GETFH", op(10, &[], &[])),
        ("LOOKUPP", op(16, &[], &[])),
        ("READLINK", op(27, &[], &[])),
        ("PUTROOTFH", op(24, &[], &[])),
        ("SAVEFH", op(32, &[], &[])),
        ("RESTOREFH", op(31, &[], &[])),
        ("LOCKU", op(14, &[1, 1, 1, 0, 0, 0, 0, 0, 0, 1], &[])),
        ("FREE_STATEID", op(45, &[1, 0, 0, 0], &[])),
        ("TEST_STATEID", op(55, &[1, 1, 0, 0, 0], &[])),
        ("OPEN_DOWNGRADE", op(21, &[1, 0, 0, 0, 1, 1, 1], &[])),
        ("READ", op(25, &[1, 0, 0, 0, 0, 0, 4], &[])),
        ("READDIR", op(26, &[0, 0, 0, 0, 512, 512, 1, 1 << 4], &[])),
        ("SECINFO_NO_NAME", op(52, &[0], &[])),
        ("RECLAIM_COMPLETE", op(58, &[1], &[])),
        ("DESTROY_CLIENTID", op(57, &[0, 7], &[])),
        ("LOOKUP", op(15, &[], &[&name])),
        ("REMOVE", op(28, &[], &[&name])),
        ("SECINFO", op(33, &[], &[&name])),
        ("LINK", op(11, &[], &[&name])),
        ("RENAME", op(29, &[], &[&name, &name])),
        ("PUTFH", op(22, &[], &[&opaque(&[7; 8])?])),
        (
            "WRITE",
            op(38, &[1, 0, 0, 0, 0, 0, 2], &[&opaque(b"payload")?]),
        ),
        ("VERIFY", op(37, &[1, 1 << 4, 8, 0, 0], &[])),
        ("SETATTR", op(34, &[0, 0, 0, 0, 1, 1 << 4, 8, 0, 0], &[])),
        ("CREATE", op(6, &[2], &[&name, &[0; 8]])),
        (
            "LOCK",
            op(
                12,
                &[1, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 5],
                &[&owner],
            ),
        ),
        ("LOCKT", op(13, &[1, 0, 0, 0, 1, 0, 5], &[&owner])),
        // seqid, access READ, deny NONE, clientid, owner, NOCREATE, CLAIM_NULL.
        ("OPEN", op(18, &[0, 1, 0, 0, 0], &[&owner, &[0; 8], &name])),
    ])
}

// A well-formed operation followed by four more bytes: the argarray length
// fixes the operations, so the extra bytes are an XDR error (RC13). Nothing
// executes, and the slot is not consumed: the same SEQUENCE then succeeds.
#[test]
fn bytes_after_the_last_operation_have_no_effect() -> Result<()> {
    let f = Fixture::new()?;
    for (label, remove) in [("REMOVE", true), ("CREATE", false)] {
        let path = f.root.join("file");
        fs::write(&path, b"untouched")?;
        let request = f.request(256, 0)?;
        let op = if remove {
            named(28, b"file")?
        } else {
            op(6, &[2], &[&opaque(b"made")?, &[0; 8]])
        };
        let bad = rebuilt(
            &request,
            &[op.clone(), vec![0xde, 0xad, 0xbe, 0xef]].concat(),
            1,
        )?;
        assert_eq!(f.outcome(&bad)?, (BADXDR, 0), "{label}");
        assert!(path.exists(), "{label}");
        assert!(!f.root.join("made").exists(), "{label}");
        let good = rebuilt(&request, &op, 1)?;
        assert_eq!(f.outcome(&good)?, (0, 4), "{label}: slot unchanged");
        assert_eq!(path.exists(), !remove, "{label}");
        assert_eq!(f.root.join("made").exists(), !remove, "{label}");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(f.root.join("made"));
    }
    Ok(())
}

// A valid operation followed by a malformed later one: the first has no
// side effect (§16.2.3 second pass). WRITE is the later op too, cut inside
// its data.
#[test]
fn a_malformed_later_operation_stops_every_earlier_one() -> Result<()> {
    let f = Fixture::new()?;
    let path = f.root.join("file");
    fs::write(&path, b"untouched")?;
    let request = f.request(256, 0)?;
    let remove = named(28, b"file")?;
    let write = op(38, &[1, 0, 0, 0, 0, 0, 2, 64], &[&[1, 2, 3]]);
    for later in [
        word(9, &[3, 1]),
        word(38, &[1, 0, 0, 0, 0, 0, 7, 0]),
        write,
        word(52, &[2]),
    ] {
        let bad = rebuilt(&request, &[remove.clone(), later].concat(), 2)?;
        assert_eq!(f.outcome(&bad)?, (BADXDR, 0));
        assert!(path.exists());
    }
    let good = rebuilt(&request, &remove, 1)?;
    assert_eq!(f.outcome(&good)?, (0, 4));
    assert!(!path.exists());
    Ok(())
}

// Every operation: any prefix of its arguments, and any extra bytes after
// them, fail the whole COMPOUND with BADXDR and no results.
#[test]
fn every_operation_decodes_completely_or_not_at_all() -> Result<()> {
    let f = Fixture::new()?;
    let request = f.request(256, 0)?;
    for (label, op) in grammar()? {
        for cut in 1..op.len() {
            let bad = rebuilt(&request, op.get(..cut).ok_or(BAD_XDR)?, 1)?;
            assert_eq!(f.outcome(&bad)?, (BADXDR, 0), "{label} cut at {cut}");
        }
        let tail = rebuilt(&request, &[op.clone(), vec![0, 0, 0, 0]].concat(), 1)?;
        assert_eq!(f.outcome(&tail)?, (BADXDR, 0), "{label} with a tail");
        let whole = rebuilt(&request, &op, 1)?;
        assert_ne!(f.outcome(&whole)?.1, 0, "{label} decodes whole");
    }
    Ok(())
}

// An operation the server refuses outright (§16.2.3 OP_ILLEGAL) ends the
// COMPOUND; its undefined arguments are never decoded.
#[test]
fn an_illegal_operation_ends_decoding() -> Result<()> {
    let f = Fixture::new()?;
    let request = f.request(256, 0)?;
    let bad = rebuilt(&request, &word(9999, &[1, 2, 3]), 2)?;
    assert_eq!(f.outcome(&bad)?, (10044, 4));
    Ok(())
}

// Per-COMPOUND cost of the request path, release build:
// `cargo test --release -p glidenfs --lib compound_cost -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, not a check"]
fn compound_cost() -> Result<()> {
    const SAMPLES: usize = 2000;
    const WARMUP: usize = 200;
    const WRITE_BYTES: usize = 64 * 1024;
    let f = Fixture::new()?;
    let open = || -> Result<Vec<u8>> {
        // seqid, READ|WRITE, deny NONE, clientid, owner, UNCHECKED create
        // without attributes (opentype, how, empty mask, empty values), CLAIM_NULL "bench".
        Ok(op(
            18,
            &[0, 3, 0, 0, 1],
            &[
                &opaque(b"owner")?,
                &words(&[1, 0, 0, 0, 0]),
                &opaque(b"bench")?,
            ],
        ))
    };
    let lookup = op(15, &[], &[&opaque(b"v000")?]);
    let mut data = Output::default();
    data.opaque(&vec![7; WRITE_BYTES])?;
    let cases: Vec<(&str, u32, Vec<u8>)> = vec![
        (
            "SEQUENCE+PUTROOTFH+GETATTR",
            3,
            [word(24, &[]), word(9, &[1, 0x1a])].concat(),
        ),
        (
            "5-op OPEN",
            5,
            [word(24, &[]), lookup.clone(), open()?, word(10, &[])].concat(),
        ),
        (
            "WRITE 64 KiB",
            5,
            [
                word(24, &[]),
                lookup,
                open()?,
                op(38, &[0, 0, 0, 0, 0, 0, 0], &[&data.0]),
            ]
            .concat(),
        ),
    ];
    for (label, count, body) in cases {
        let (session, client) = f.sized_session(0, 69632, 69632)?;
        f.export.volume.complete(client)?;
        let mut requests = Vec::new();
        for serial in 1..=u32::try_from(WARMUP + SAMPLES).map_err(|_| BAD_XDR)? {
            let mut x = Output::default();
            x.words(&[0, 1, count, 53]);
            x.0.extend_from_slice(&session);
            x.words(&[serial, 0, 0, 0]);
            x.0.extend_from_slice(&body);
            requests.push(x);
        }
        let mut nanos = Vec::new();
        for (i, request) in requests.iter().enumerate() {
            let start = std::time::Instant::now();
            let out = f.dispatch(request)?;
            let spent = start.elapsed().as_nanos();
            let mut x = Input(&out.0);
            x.take(28)?;
            assert_eq!(x.word()?, 0, "{label}");
            if i >= WARMUP {
                nanos.push(spent);
            }
        }
        nanos.sort_unstable();
        let at = |p: usize| nanos.get(nanos.len() * p / 100).copied().unwrap_or(0);
        println!(
            "COST {label}: n={} p50={} ns p95={} ns",
            nanos.len(),
            at(50),
            at(95)
        );
    }
    Ok(())
}
