//! OPEN, OPEN_DOWNGRADE and CLOSE through COMPOUND (RFC 8881 §18.2, §18.16,
//! §18.18).
use super::*;
use crate::status::{
    BAD_STATE, BAD_XDR as BADXDR, GRACE, INVAL, ISDIR, NO_FH, NO_GRACE, NOTDIR, SYMLINK, WRONG_TYPE,
};

fn item(f: &Fixture) -> Result<()> {
    fs::write(f.root.join("item"), b"keep")?;
    Ok(())
}

// 18.16.3: CLAIM_NULL and CLAIM_FH are ordinary opens, so they get GRACE until
// the client's RECLAIM_COMPLETE; CLAIM_PREVIOUS has no role without a grace
// period (NO_GRACE, 15.1.9.3); the CUR delegation claims are valid in grace
// and designate a delegation that was never granted (BAD_STATEID, in the OPEN
// error list); the PREV delegation claims are optional, refused with NO_GRACE
// (not NOTSUPP, which 15.2 omits from OPEN) once the GRACE gate has passed;
// open_claim_type4 values above 6 do not decode; a create must carry a name,
// which CLAIM_FH and CLAIM_PREVIOUS lack (INVAL).
#[test]
fn open_claim_types_follow_18_16_3() -> Result<()> {
    let stateid = [0, 0, 0, 0];
    let with = |head: &[u32], tail: &[u32]| [head, tail].concat();
    const NULL: &[u32] = &[0, 0]; // OPEN4_NOCREATE, CLAIM_NULL (name follows)
    const CREATE: &[u32] = &[1, 1, 0, 0, 0]; // GUARDED, no attrs, CLAIM_NULL
    // (label, open-how and claim words, name, on the file, status before and
    // after the client's RECLAIM_COMPLETE)
    type Claim<'a> = (&'a str, Vec<u32>, &'a [u8], bool, u32, u32);
    let table: Vec<Claim> = vec![
        ("NULL", with(NULL, &[]), b"item", false, GRACE.0, 0),
        ("FH", with(CLAIM_FH, &[]), b"", true, GRACE.0, 0),
        (
            "create NULL",
            with(CREATE, &[]),
            b"fresh",
            false,
            GRACE.0,
            0,
        ),
        (
            "create FH",
            vec![1, 1, 0, 0, 4],
            b"",
            true,
            GRACE.0,
            INVAL.0,
        ),
        ("PREVIOUS", vec![0, 1, 0], b"", true, NO_GRACE.0, NO_GRACE.0),
        (
            "create PREVIOUS",
            vec![1, 1, 0, 0, 1, 0],
            b"",
            true,
            NO_GRACE.0,
            NO_GRACE.0,
        ),
        (
            "DELEGATE_CUR",
            with(&[0, 2], &stateid),
            b"item",
            false,
            BAD_STATE.0,
            BAD_STATE.0,
        ),
        (
            "DELEG_CUR_FH",
            with(&[0, 5], &stateid),
            b"",
            true,
            BAD_STATE.0,
            BAD_STATE.0,
        ),
        (
            "DELEGATE_PREV",
            vec![0, 3],
            b"item",
            false,
            GRACE.0,
            NO_GRACE.0,
        ),
        ("DELEG_PREV_FH", vec![0, 6], b"", true, GRACE.0, NO_GRACE.0),
        ("claim 7", vec![0, 7], b"", true, BADXDR.0, BADXDR.0),
    ];
    for (label, tail, name, on_file, before, after) in table {
        for (complete, want) in [(false, before), (true, after)] {
            let f = Fixture::new()?;
            item(&f)?;
            let mut p = f.caller(complete)?;
            let place = if on_file {
                Place::Child(b"item")
            } else {
                Place::Root
            };
            let open = open_named(3, 0, b"owner", &tail, name)?;
            let got = f.at(&mut p, place, &open)?.status;
            assert_eq!(got, want, "{label}, RECLAIM_COMPLETE {complete}");
        }
    }
    Ok(())
}

// 18.16.4 and 9.7: share_access & ~WANT_MASK MUST be READ, WRITE or BOTH and
// share_deny one of the four deny values, else INVAL; 18.18.3 requires the
// same of OPEN_DOWNGRADE (want bits are ignored there).
#[test]
fn share_values_outside_the_defined_set_are_inval() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let mut p = f.caller(true)?;
    for access in [0, 4, 5, 6, 7, 0x100, 0x104] {
        let got = f.on(&mut p, b"item", &open_fh(access, 0, b"a")?)?.status;
        assert_eq!(got, INVAL.0, "OPEN access {access:#x}");
    }
    for deny in [4, 5, 6, 7, 8, 0x100, u32::MAX] {
        let got = f.on(&mut p, b"item", &open_fh(3, deny, b"a")?)?.status;
        assert_eq!(got, INVAL.0, "OPEN deny {deny:#x}");
    }
    let id = f
        .expect(&mut p, b"item", &open_fh(3, 0, b"b")?, 0, "OPEN")?
        .stateid()?;
    for (access, deny, want) in [
        (0, 0, INVAL.0),
        (4, 0, INVAL.0),
        (7, 0, INVAL.0),
        (1, 4, INVAL.0),
        (1, 8, INVAL.0),
        (0x100, 0, INVAL.0), // want bits only: no access
        (3 | 0x100, 0, 0),   // want bits are ignored: a no-op downgrade
    ] {
        let got = f.on(&mut p, b"item", &downgrade(id, access, deny))?.status;
        assert_eq!(got, want, "OPEN_DOWNGRADE access {access:#x} deny {deny}");
    }
    Ok(())
}

// 18.16.3 "the server MUST ignore the clientid in open_owner4 and derive it
// from the session"; seqid "MAY be any value and the server MUST ignore it"
// for OPEN (18.16.3), CLOSE (18.2.3) and OPEN_DOWNGRADE (18.18.3). The stateid
// belongs to the session's client (8.2.4), and CLOSE leaves no state.
#[test]
fn seqid_and_the_owners_clientid_are_ignored() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut p, mut other) = (f.caller(true)?, f.caller(true)?);
    let open = open_with(0x7fff_ffff, 3, 0, 0xdead_beef, b"o", CLAIM_FH, b"")?;
    let id = f.expect(&mut p, b"item", &open, 0, "OPEN")?.stateid()?;
    let tested = |f: &Fixture, who: &mut Peer| -> Result<u32> {
        let r = f.expect(who, b"item", &test_stateid(&[id])?, 0, "TEST_STATEID")?;
        r.words().get(1).copied().ok_or(BAD_XDR)
    };
    assert_eq!(tested(&f, &mut p)?, 0);
    assert_eq!(
        tested(&f, &mut other)?,
        BAD_STATE.0,
        "not the foreign clientid's"
    );
    let id = f
        .expect(
            &mut p,
            b"item",
            &downgrade_seq(55, id, 3, 0),
            0,
            "OPEN_DOWNGRADE",
        )?
        .stateid()?;
    f.expect(&mut p, b"item", &close_seq(99, id), 0, "CLOSE")?;
    let gone = f.expect(&mut p, b"item", &test_stateid(&[id])?, 0, "TEST_STATEID")?;
    assert_eq!(gone.words().get(1).copied(), Some(BAD_STATE.0));
    Ok(())
}

// 18.18.3: the new share_access and share_deny "MUST be" a combination of
// those the client has granted through OPENs. "The bits in share_access
// SHOULD equal the union of the share_access bits ... specified for some
// subset of the OPENs in effect for the current open-owner on the current
// file." After OPEN(READ) and OPEN(WRITE) of one owner, READ alone and WRITE
// alone are such subsets (ST-D05); a request that adds access or deny no OPEN
// asked for SHOULD draw INVAL, and after a downgrade to WRITE alone READ is
// no longer granted separately. "It is not possible for the OPEN_DOWNGRADE
// request to be denied", so SHARE_DENIED never occurs.
#[test]
fn st_d05_downgrade_only_to_a_combination_in_effect() -> Result<()> {
    for (to_access, then_read) in [(1, None), (2, Some(1))] {
        let f = Fixture::new()?;
        item(&f)?;
        let mut p = f.caller(true)?;
        f.expect(&mut p, b"item", &open_fh(1, 0, b"o")?, 0, "OPEN READ")?;
        let id = f
            .expect(&mut p, b"item", &open_fh(2, 0, b"o")?, 0, "OPEN WRITE")?
            .stateid()?;
        let got = f.on(&mut p, b"item", &downgrade(id, to_access, 0))?;
        assert_eq!(got.status, 0, "downgrade to {to_access} of READ and WRITE");
        if let Some(read) = then_read {
            let id = got.stateid()?;
            let again = f.on(&mut p, b"item", &downgrade(id, read, 0))?.status;
            assert_eq!(
                again, INVAL.0,
                "READ was not granted separately after the WRITE downgrade"
            );
        }
    }
    for (access, deny) in [(2, 0), (3, 0), (1, 3), (1, 1), (1, 2)] {
        let f = Fixture::new()?;
        item(&f)?;
        let mut p = f.caller(true)?;
        let id = f
            .expect(&mut p, b"item", &open_fh(1, 0, b"o")?, 0, "OPEN")?
            .stateid()?;
        let got = f.on(&mut p, b"item", &downgrade(id, access, deny))?.status;
        assert_eq!(got, INVAL.0, "access {access} deny {deny}");
    }
    Ok(())
}

// 18.16.3: an UNCHECKED4 create of an existing file with size 0 truncates it.
// Pinned observation, not an RFC rule: truncating through an OPEN whose
// share_access lacks WRITE is refused (INVAL, from ftruncate on a read-only
// descriptor) and leaves the bytes; the RFC does not name the error, so the row
// is marked for a Linux nfsd comparison.
#[test]
fn a_truncating_open_without_write_access_leaves_the_file_alone() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let mut p = f.caller(true)?;
    // UNCHECKED4, attrs: bitmap [size], 8 bytes of 0, CLAIM_NULL.
    let truncate = [1, 0, 1, 16, 8, 0, 0, 0];
    let read_only = open_named(1, 0, b"o", &truncate, b"item")?;
    f.expect(&mut p, b"", &read_only, INVAL.0, "OPEN READ with size 0")?;
    assert_eq!(fs::read(f.root.join("item"))?, b"keep");
    let both = open_named(3, 0, b"o", &truncate, b"item")?;
    let opened = f.expect(&mut p, b"", &both, 0, "OPEN BOTH with size 0")?;
    assert_eq!(fs::read(f.root.join("item"))?, b"");
    // 18.16.2: the reply's attrset names the attribute the server applied:
    // stateid (4 words), change_info (5), rflags, then the bitmap4 [size].
    assert_eq!(
        opened.words().get(10..12),
        Some(&[1, 1 << 4][..]),
        "attrset"
    );
    Ok(())
}

// 18.2.4: CLOSE returns the invalid special stateid (seqid NFS4_UINT32_MAX,
// other zero) and keeps the current filehandle (16.2); 18.2.3: it frees byte-
// range locks the server MAY free; CLOSE without a filehandle is NOFILEHANDLE;
// the closed stateid is BAD_STATEID afterwards.
#[test]
fn close_returns_the_invalid_stateid_frees_locks_and_keeps_the_filehandle() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut a, mut b) = (f.caller(true)?, f.caller(true)?);
    let id = f
        .expect(&mut a, b"item", &open_fh(3, 0, b"o")?, 0, "OPEN")?
        .stateid()?;
    let held = f
        .expect(
            &mut a,
            b"item",
            &lock_new(id, b"holder", WRITE_LT, 0, 0, 5)?,
            0,
            "LOCK",
        )?
        .stateid()?;
    let mut getfh = Output::default();
    getfh.word(10);
    let closed = f.at_all(&mut a, Place::Child(b"item"), &[&close(id), &getfh])?;
    assert_eq!(closed.status, 0, "the current filehandle survives CLOSE");
    assert_eq!(
        closed.words().get(..4),
        Some(&[u32::MAX, 0, 0, 0][..]),
        "CLOSE returns the invalid stateid"
    );
    // The lock went with the open: its stateid is gone and another client
    // can lock the range.
    let tested = f.expect(&mut a, b"item", &test_stateid(&[held])?, 0, "TEST_STATEID")?;
    assert_eq!(tested.words(), [1, BAD_STATE.0]);
    f.expect(&mut a, b"item", &close(id), BAD_STATE.0, "second CLOSE")?;
    let other = f
        .expect(&mut b, b"item", &open_fh(3, 0, b"p")?, 0, "OPEN")?
        .stateid()?;
    let theirs = lock_new(other, b"theirs", WRITE_LT, 0, 0, 5)?;
    f.expect(&mut b, b"item", &theirs, 0, "LOCK by another client")?;
    f.at(&mut a, Place::Nothing, &close(id))
        .map(|r| assert_eq!(r.status, NO_FH.0))?;
    Ok(())
}

// 18.16.4: a symlink component is SYMLINK, a directory ISDIR, any other
// non-regular object WRONG_TYPE; a current filehandle that is not a directory
// for CLAIM_NULL is NOTDIR.
#[test]
fn open_of_a_non_regular_object_gets_its_specific_type_error() -> Result<()> {
    const NULL: &[u32] = &[0, 0]; // OPEN4_NOCREATE, CLAIM_NULL (name follows)
    let f = Fixture::new()?;
    item(&f)?;
    fs::create_dir(f.root.join("dir"))?;
    std::os::unix::fs::symlink("item", f.root.join("link"))?;
    assert!(
        std::process::Command::new("mkfifo")
            .arg(f.root.join("fifo"))
            .status()?
            .success()
    );
    let mut p = f.caller(true)?;
    for (name, want) in [
        (&b"link"[..], SYMLINK.0),
        (b"dir", ISDIR.0),
        (b"fifo", WRONG_TYPE.0),
    ] {
        let by_name = open_named(1, 0, b"o", NULL, name)?;
        assert_eq!(
            f.at(&mut p, Place::Root, &by_name)?.status,
            want,
            "CLAIM_NULL {name:?}"
        );
        let by_fh = open_fh(1, 0, b"o")?;
        assert_eq!(
            f.at(&mut p, Place::Child(name), &by_fh)?.status,
            want,
            "CLAIM_FH {name:?}"
        );
    }
    let as_dir = open_named(1, 0, b"o", NULL, b"item")?;
    assert_eq!(
        f.at(&mut p, Place::Child(b"item"), &as_dir)?.status,
        NOTDIR.0,
        "file as directory"
    );
    Ok(())
}
