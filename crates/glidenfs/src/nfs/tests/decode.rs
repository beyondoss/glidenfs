//! RFC 8881 §16.2.3: the COMPOUND is decoded, up to the first operation whose
//! arguments do not, before any operation runs. Operations before it run and
//! the operation itself answers NFS4ERR_BADXDR, an operation status
//! (§15.1.1.1), as the last result (R-4 revised), including the first
//! operation. Bytes after the last operation mean its arguments do not match
//! its XDR (§15.1.1.1), so it answers BADXDR unexecuted (RC13). Only where no
//! operation can be named (header, unreadable opcode word) is the result
//! array empty.
use super::*;

const BADXDR: u32 = 10036;
const ILLEGAL: u32 = 10044;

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

// A well-formed operation followed by four more bytes. RFC 8881 §15.1.1.1:
// BADXDR is "The arguments for this operation do not match those specified in
// the XDR definition." The argarray length fixes the operations, so the extra
// bytes belong to the last operation's arguments: the operations before it
// run (§16.2.3) and the last answers BADXDR without executing (RC13). The
// SEQUENCE ran, so its slot is used and the next sequence id executes.
#[test]
fn bytes_after_the_last_operation_fail_that_operation() -> Result<()> {
    for (label, remove) in [("REMOVE", true), ("CREATE", false)] {
        // A fresh session each: SEQUENCE ids start at 1.
        let f = Fixture::new()?;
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
        // SEQUENCE, PUTROOTFH, LOOKUP, then the last operation: BADXDR.
        assert_eq!(f.outcome(&bad)?, (BADXDR, 4), "{label}");
        assert!(path.exists(), "{label}: not executed");
        assert!(!f.root.join("made").exists(), "{label}: not executed");
        let mut good = rebuilt(&request, &op, 1)?;
        good.patch(32, 2)?;
        assert_eq!(f.outcome(&good)?, (0, 4), "{label}: slot advanced");
        assert_eq!(path.exists(), !remove, "{label}");
        assert_eq!(f.root.join("made").exists(), !remove, "{label}");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(f.root.join("made"));
    }
    Ok(())
}

// RFC 8881 §16.2.3: "The server continues this process until there are no
// more operations to be executed or until one of the operations has a status
// value other than NFS4_OK." Bytes after the third of three operations make
// the third's arguments not match its XDR (§15.1.1.1): SEQUENCE and PUTROOTFH
// execute, LOOKUP answers BADXDR. Three results.
#[test]
fn a_trailing_word_after_three_operations_fails_the_third() -> Result<()> {
    let f = Fixture::new()?;
    let bad = rebuilt(&f.request(256, 0)?, &[0, 0, 0, 7], 0)?;
    assert_eq!(f.outcome(&bad)?, (BADXDR, 3));
    let first = f.run(&bad, BADXDR, 3)?;
    // PUTROOTFH executed (status 0); LOOKUP did not.
    assert_eq!(first, words(&[24, 0, 15, BADXDR]));
    Ok(())
}

// RFC 8881 §15.1.1.1: BADXDR is an operation status, "includes situations in
// which the request ends before all the arguments have been seen"; §16.2.3
// evaluates operations in order, so the first operation is no exception: it
// answers as the only result (nothing executes, `Op::Refused`). A lone
// EXCHANGE_ID with a word after its arguments (the AWS recording's
// `pending_after_bad_xdr`) is one result and does not register a client.
#[test]
fn a_malformed_first_operation_is_the_only_result() -> Result<()> {
    let f = Fixture::new()?;
    let exchange = [
        words(&[0, 1, 1, 42]),
        vec![9; 8],
        opaque(b"owner")?,
        words(&[0, 0, 0]),
    ]
    .concat();
    let mut padded = exchange.clone();
    padded.extend_from_slice(&words(&[99]));
    let cases = [
        (
            "SEQUENCE cut",
            [words(&[0, 1, 1, 53]), vec![1; 6]].concat(),
            53,
        ),
        (
            "EXCHANGE_ID cut",
            exchange.get(..20).ok_or(BAD_XDR)?.to_vec(),
            42,
        ),
        ("EXCHANGE_ID trailing word", padded, 42),
    ];
    for (label, bytes, code) in cases {
        let out = f.dispatch(&Output(bytes))?;
        let mut x = Input(&out.0);
        x.take(28)?;
        assert_eq!(x.word()?, BADXDR, "{label}");
        x.opaque(usize::MAX)?;
        assert_eq!(x.word()?, 1, "{label}: one result");
        assert_eq!((x.word()?, x.word()?), (code, BADXDR), "{label}");
        x.end()?;
    }
    Ok(())
}

// RFC 8881 §16.2.3 names the COMPOUND header (tag, minorversion, argarray
// length) and each operation by its opcode; a result needs an opcode to name
// (§15.2 resop). Where the header or the first opcode word is unreadable no
// operation exists, so the request does not decode and no result is carried.
#[test]
fn an_unreadable_header_or_opcode_has_no_result() -> Result<()> {
    let f = Fixture::new()?;
    let long_tag = [words(&[1025]), vec![b'a'; 1028], words(&[1, 1])].concat();
    for (label, bytes) in [
        ("tag cut", vec![0, 0, 0, 5, b'a']),
        ("minorversion missing", words(&[0])),
        ("count missing", words(&[0, 1])),
        ("tag over 1024", long_tag),
    ] {
        assert_eq!(f.dispatch(&Output(bytes)).err(), Some(BAD_XDR), "{label}");
    }
    // The opcode word is cut: the COMPOUND answers BADXDR with no results.
    let cut = Output([words(&[0, 1, 1]), vec![0, 0, 0]].concat());
    assert_eq!(f.outcome(&cut)?, (BADXDR, 0), "opcode cut");
    Ok(())
}

// A valid operation followed by a malformed later one. RFC 8881 §16.2.3: "If
// an operation is executed by the server and the status of that operation is
// NFS4_OK, then the next operation in the COMPOUND procedure is executed. The
// server continues this process until there are no more operations to be
// executed or until one of the operations has a status value other than
// NFS4_OK." §15.1.1.1: BADXDR "includes situations in which the request ends
// before all the arguments have been seen." BADXDR is an operation's status,
// so the REMOVE before the malformed operation runs and the malformed one is
// the last result. The reply is cached with its slot: the same SEQUENCE
// replays it byte for byte (§2.10.6.1.3) and removes nothing a second time.
#[test]
fn a_malformed_later_operation_follows_the_operations_before_it() -> Result<()> {
    let f = Fixture::new()?;
    let remove = named(28, b"file")?;
    let write = op(38, &[1, 0, 0, 0, 0, 0, 2, 64], &[&[1, 2, 3]]);
    for (n, (code, later)) in [
        (9, word(9, &[3, 1])),
        (38, word(38, &[1, 0, 0, 0, 0, 0, 7, 0])),
        (38, write),
        (52, word(52, &[2])),
        // A length word beyond the request, then an operation that must not run.
        (15, [word(15, &[u32::MAX]), word(10, &[])].concat()),
        // The request ends inside the opcode word.
        (ILLEGAL, vec![0, 0, 0]),
    ]
    .into_iter()
    .enumerate()
    {
        let path = f.root.join("file");
        fs::write(&path, b"untouched")?;
        let request = f.request(256, 0)?;
        let bad = rebuilt(&request, &[remove.clone(), later].concat(), 2)?;
        // SEQUENCE, PUTROOTFH, LOOKUP and REMOVE succeeded; the fifth is BADXDR.
        assert_eq!(f.outcome(&bad)?, (BADXDR, 5), "case {n}");
        let first = f.run(&bad, BADXDR, 5)?;
        let tail = first.get(first.len() - 8..).ok_or(BAD_XDR)?;
        assert_eq!(tail, words(&[code, BADXDR]), "case {n}");
        assert!(!path.exists(), "case {n}: the operations before it ran");
        fs::write(&path, b"again")?;
        assert_eq!(f.run(&bad, BADXDR, 5)?, first, "case {n}: replay");
        assert!(path.exists(), "case {n}: a replay executes nothing");
        let _ = fs::remove_file(&path);
    }
    Ok(())
}

// The count is declared as 3 but the request ends in the second operation, and
// in the third: the operations before the cut run (RFC 8881 §16.2.3) and the
// cut one answers BADXDR (§15.1.1.1), whichever position it is.
#[test]
fn a_request_cut_at_the_second_or_third_operation_answers_there() -> Result<()> {
    // After SEQUENCE and PUTROOTFH, GETATTR with two bitmap words and one
    // present: 3 of 3. After SEQUENCE alone, LOOKUP with a name cut short:
    // 2 of 3.
    let third = [word(24, &[]), word(9, &[2, 1])].concat();
    let second = [word(15, &[4]), vec![b'a', b'b']].concat();
    for (label, tail, code, results) in [("3 of 3", third, 9, 3), ("2 of 3", second, 15, 2)] {
        // A fresh session each: both use sequence 1 of slot 0.
        let f = Fixture::new()?;
        let request = f.request(256, 0)?;
        let mut bad = Output(request.0.get(..48).ok_or(BAD_XDR)?.to_vec());
        bad.0.extend_from_slice(&tail);
        bad.patch(8, 3)?;
        assert_eq!(f.outcome(&bad)?, (BADXDR, results), "{label}");
        let first = f.run(&bad, BADXDR, results)?;
        assert_eq!(
            first.get(first.len() - 8..),
            Some(words(&[code, BADXDR]).as_slice()),
            "{label}"
        );
        assert_eq!(f.run(&bad, BADXDR, results)?, first, "{label}: replay");
    }
    Ok(())
}

// Every operation: any prefix of its arguments answers BADXDR as that
// operation's result (RFC 8881 §15.1.1.1); any extra bytes after the last
// operation mean its arguments do not match its XDR, so it answers BADXDR too
// (RC13).
#[test]
fn every_operation_decodes_completely_or_answers_badxdr() -> Result<()> {
    let f = Fixture::new()?;
    let request = f.request(256, 0)?;
    // A BADXDR answer used its slot (RFC 8881 §2.10.6.1.3): each request that
    // reaches SEQUENCE carries the next sequence id.
    let mut next = 0;
    let mut sequenced = |mut x: Output| -> Result<Output> {
        next += 1;
        x.patch(32, next)?;
        Ok(x)
    };
    for (label, op) in grammar()? {
        for cut in 1..op.len() {
            let bad = sequenced(rebuilt(&request, op.get(..cut).ok_or(BAD_XDR)?, 1)?)?;
            assert_eq!(f.outcome(&bad)?, (BADXDR, 4), "{label} cut at {cut}");
        }
        let tail = sequenced(rebuilt(
            &request,
            &[op.clone(), vec![0, 0, 0, 0]].concat(),
            1,
        )?)?;
        assert_eq!(f.outcome(&tail)?, (BADXDR, 4), "{label} with a tail");
        let whole = sequenced(rebuilt(&request, &op, 1)?)?;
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

// RFC 8881 §15.1.1.1: BADXDR is for arguments that "do not match those
// specified in the XDR definition"; an argument that is well formed but not
// acceptable is another status (INVAL, §15.1.1.4). §16.2.3: the server stops
// at the first operation whose status is not NFS4_OK. A last operation that
// is refused before its arguments are read to the end (createattrs naming
// mode_set_masked, which only SETATTR accepts; a callback offer of 17
// alternatives, where 16 is the most the server takes) answers INVAL, as the
// last result. Its unread bytes are no later operation's, so they must not
// turn the answer into BADXDR.
#[test]
fn a_refused_last_operation_answers_its_own_status_not_badxdr() -> Result<()> {
    const INVAL: u32 = 22;
    const MODE_SET_MASKED_WORD: u32 = 1 << (74 - 64);
    let create = op(
        6,
        &[2],
        &[
            &opaque(b"made")?,
            // The attribute mask: three words, attribute 74 set; then its value.
            &words(&[3, 0, 0, MODE_SET_MASKED_WORD, 4, 0o755]),
        ],
    );
    // BACKCHANNEL_CTL: cb_program, then 17 sec_parms alternatives, none read.
    let backchannel = op(40, &[0x4000_0000, 17], &[&words(&[0; 4])]);
    // SETATTR: the current-state stateid, then both mode and mode_set_masked.
    let setattr = op(
        34,
        &[0; 4],
        &[&words(&[
            3,
            0,
            1 << (33 - 32),
            MODE_SET_MASKED_WORD,
            4,
            0o755,
        ])],
    );
    // OPEN: seqid, access, deny, clientid, owner, OPEN4_CREATE with UNCHECKED4
    // and the same refused createattrs; the claim after it is never read.
    let open = op(
        18,
        &[0, 1, 0, 0, 0],
        &[
            &opaque(b"o")?,
            &words(&[1, 0, 3, 0, 0, MODE_SET_MASKED_WORD, 4, 0o755, 0]),
            &opaque(b"made")?,
        ],
    );
    // CREATE_SESSION: client, sequence, flags, the fore and back channel
    // attributes, cb_program, then 17 alternatives, none read.
    let channel = [0, 8192, 8192, 8192, 16, 1, 0];
    let create_session = op(
        43,
        &[0, 1, 1, 0],
        &[
            &words(&channel),
            &words(&channel),
            &words(&[0x4000_0000, 17, 0, 0]),
        ],
    );
    for (label, refused) in [
        ("CREATE", create),
        ("CREATE_SESSION", create_session),
        ("BACKCHANNEL_CTL", backchannel),
        ("SETATTR", setattr),
        ("OPEN", open),
    ] {
        let f = Fixture::new()?;
        let request = f.request(256, 0)?;
        let bad = rebuilt(&request, &refused, 1)?;
        // SEQUENCE, PUTROOTFH, LOOKUP, then the refused operation.
        assert_eq!(f.outcome(&bad)?, (INVAL, 4), "{label}");
        assert!(!f.root.join("made").exists(), "{label}: not executed");
    }
    Ok(())
}
