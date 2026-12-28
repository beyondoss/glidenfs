//! Independent tests for the rows of `verify/audit/remainder.md`. Every
//! expectation is derived from the RFC text cited on the test.
use super::*;

fn header(out: &Output) -> Result<(u32, Vec<u8>, u32)> {
    let mut x = Input(&out.0);
    x.take(28)?;
    let status = x.word()?;
    let tag = x.opaque(usize::MAX)?.to_vec();
    let count = x.word()?;
    Ok((status, tag, count))
}

// RFC 8881 §16.2.3: "NFS4ERR_MINOR_VERS_MISMATCH error takes precedence over
// all other errors", with a zero-length result array. A server that does not
// support the minor version cannot know the operation encoding, so nothing
// after the minorversion field can be a decode error (R-3, RC04, RC15).
#[test]
fn minor_version_mismatch_precedes_every_decode_error() -> Result<()> {
    let f = Fixture::new()?;
    for minor in [0, 2, 3, u32::MAX] {
        // A tag past the 1024-byte implementation limit, and no count word.
        for (tag, tail) in [
            (vec![b't'; 2000], &[][..]),
            (vec![b't'; 5], &[][..]),
            (b"\xc0\xc1".to_vec(), &[][..]),
            (vec![b't'; 2000], &[0, 0, 0, 7][..]),
        ] {
            let mut request = Output::default();
            request.opaque(&tag)?;
            request.word(minor);
            request.0.extend_from_slice(tail);
            let (status, echoed, count) = header(&f.dispatch(&request)?)?;
            assert_eq!(
                (status, count),
                (10021, 0),
                "minor {minor} tag {}",
                tag.len()
            );
            assert_eq!(echoed, tag);
        }
    }
    // Minor version 1 keeps the limit: BADXDR is a decode error there.
    let mut request = Output::default();
    request.opaque(&vec![b't'; 2000])?;
    request.words(&[1, 0]);
    assert_eq!(f.dispatch(&request).err(), Some(BAD_XDR));
    Ok(())
}

// RFC 8881 §18.45.1: secinfo_style4 is an XDR enum {0, 1}; a discriminant
// outside the enum is a decode error, NFS4ERR_BADXDR (§15.1.1.1), not INVAL
// (R-5, SN06). Styles 0 and 1 stay valid.
#[test]
fn secinfo_no_name_with_an_undefined_style_is_badxdr() -> Result<()> {
    let f = Fixture::new()?;
    for style in [2, 3, 4, 0x8000_0000, u32::MAX] {
        let mut req = f.request(256, 1)?;
        req.words(&[52, style]);
        f.assert_undecodable(&req)?;
    }
    let mut req = f.request(256, 1)?;
    req.words(&[52, 0]);
    f.run(&req, 0, 4)?;
    Ok(())
}

// RFC 8881 §18.16.1: open_claim_type4 is an enum 0..6; a discriminant outside
// it is a decode error, NFS4ERR_BADXDR (R-6, DG15). Defined-but-unsupported
// claims (3, 6) keep their refusal.
#[test]
fn open_with_an_undefined_claim_type_is_badxdr() -> Result<()> {
    let f = Fixture::new()?;
    for claim in [7, 8, 100, u32::MAX] {
        let mut req = f.request(256, 1)?;
        // OPEN: seqid, access READ, deny NONE, clientid, owner, NOCREATE, claim.
        req.words(&[18, 0, 1, 0, 0, 0]);
        req.opaque(b"o")?;
        req.words(&[0, claim]);
        f.assert_undecodable(&req)?;
    }
    Ok(())
}

fn result_ops(out: &Output) -> Result<(u32, Vec<(u32, u32)>)> {
    let (status, _, count) = header(out)?;
    let mut x = Input(&out.0);
    x.take(28 + 4)?;
    x.opaque(usize::MAX)?;
    x.word()?;
    let mut ops = Vec::new();
    for _ in 0..count {
        let op = x.word()?;
        let st = x.word()?;
        ops.push((op, st));
        if st != 0 {
            break;
        }
        // Only SEQUENCE, PUTROOTFH and LOOKUP precede the operation under
        // test; skip SEQUENCE's resok body (16 + 5 words).
        if op == 53 {
            x.take(16 + 20)?;
        }
    }
    Ok((status, ops))
}

fn bare(f: &Fixture, ops: &[u32], count: u32) -> Result<Output> {
    let mut x = Output::default();
    x.words(&[0, 1, count]);
    let _ = f;
    x.words(ops);
    Ok(x)
}

// RFC 8881 §16.2.3: an opcode below OP_ACCESS (3) or above OP_RELEASE_LOCKOWNER
// (58) is encoded in the reply as OP_ILLEGAL (10044) with status
// NFS4ERR_OP_ILLEGAL, and the COMPOUND status is NFS4ERR_OP_ILLEGAL. Operation
// 2 is reserved, 0 and 1 are not defined, and OP_ILLEGAL itself (§18.52) always
// answers OP_ILLEGAL. Without a session the same holds for a first operation
// (RC07, RC08, IL03).
#[test]
fn undefined_and_illegal_opcodes_answer_op_illegal() -> Result<()> {
    let f = Fixture::new()?;
    for op in [0, 1, 2, 59, 60, 1000, 10044, 0x8000_0000, u32::MAX] {
        let (status, ops) = result_ops(&f.dispatch(&bare(&f, &[op], 1)?)?)?;
        assert_eq!(
            (status, ops),
            (10044, vec![(10044, 10044)]),
            "first op {op}"
        );
        let mut req = f.request(256, 1)?;
        req.word(op);
        let (status, ops) = result_ops(&f.dispatch(&req)?)?;
        assert_eq!(status, 10044, "fourth op {op}");
        assert_eq!(ops.last(), Some(&(10044, 10044)), "fourth op {op}");
        assert_eq!(ops.len(), 4);
    }
    // Operation 2 with minorversion 0 is OP_ILLEGAL under the rule above
    // only for minor version 1; an unsupported minor wins (§16.2.3).
    for minor in [0, 2] {
        let mut req = Output::default();
        req.words(&[0, minor, 1, 2]);
        let (status, ops) = result_ops(&f.dispatch(&req)?)?;
        assert_eq!((status, ops.len()), (10021, 0), "minor {minor}");
    }
    Ok(())
}

// RFC 8881 §18.47.3 and §2.10.6.1: SET_SSV is a session operation and must
// follow SEQUENCE in its COMPOUND. As the first operation it is
// NFS4ERR_OP_NOT_IN_SESSION (SS01).
#[test]
fn set_ssv_without_sequence_is_op_not_in_session() -> Result<()> {
    let f = Fixture::new()?;
    let (status, ops) = result_ops(&f.dispatch(&bare(&f, &[54, 0, 0], 1)?)?)?;
    assert_eq!((status, ops), (10071, vec![(54, 10071)]));
    Ok(())
}

// RFC 8881 §18.45.3 and §18.45.5 error list: SECINFO_NO_NAME needs a current
// filehandle (NOFILEHANDLE, SN08); PARENT of a non-directory is NOTDIR, for a
// regular file and a symlink alike (SN05); CURRENT_FH style of a file is fine.
#[test]
fn secinfo_no_name_filehandle_rules() -> Result<()> {
    let f = Fixture::new()?;
    // No current filehandle.
    for style in [0, 1] {
        let mut req = Output::default();
        req.words(&[0, 1, 2, 53]);
        req.0.extend_from_slice(&f.session(256)?);
        req.words(&[1, 0, 0, 1, 52, style]);
        f.run(&req, 10020, 2)?;
    }
    fs::write(f.root.join("file"), b"x")?;
    std::os::unix::fs::symlink("file", f.root.join("link"))?;
    for name in [&b"file"[..], b"link"] {
        let mut req = f.request(256, 2)?;
        req.word(15);
        req.opaque(name)?;
        req.words(&[52, 1]);
        f.run(&req, 20, 5)?;
        let mut req = f.request(256, 2)?;
        req.word(15);
        req.opaque(name)?;
        req.words(&[52, 0]);
        f.run(&req, 0, 5)?;
    }
    Ok(())
}

// RFC 8881 §18.5.3: a server without DELEGPURGE must not support
// CLAIM_DELEGATE_PREV (3) or CLAIM_DELEG_PREV_FH (6). After RECLAIM_COMPLETE
// both are refused (DG03). NOTSUPP is not in the OPEN error list (§15.2), so
// the refusal is NO_GRACE: the client "has no current role in reclaiming"
// (§15.1.9.3). Lead decision, state audit "Lead decisions" 3; needs a Linux
// comparison.
#[test]
fn previous_delegation_claims_are_refused_as_no_grace() -> Result<()> {
    let f = Fixture::new()?;
    for claim in [3, 6] {
        let mut req = f.request(256, 1)?;
        req.words(&[18, 0, 1, 0, 0, 0]);
        req.opaque(b"o")?;
        req.words(&[0, claim]);
        // CLAIM_DELEG_PREV_FH carries no arguments (§18.16.1).
        if claim == 3 {
            req.opaque(b"name")?;
        }
        f.run(&req, 10033, 4)?;
    }
    Ok(())
}
