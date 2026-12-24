//! Attribute, handle and access rows of the namespace area through COMPOUND
//! (RFC 8881 §5, §18). Every expectation is quoted from the RFC or read from
//! the operating system at the test, never from what the server returns.
use super::namespace::{named, opaque_bytes, raw, readdir_all, typed_tree};
use super::*;
use crate::status::{
    ATTRNOTSUPP, BADHANDLE, INVAL, NO_FH, NOENT, NOT_SAME, NOTDIR, NOTSUPP, SAME, STALE, TOOSMALL,
};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const ATTR_TYPE: u32 = 1;
const ATTR_UNIQUE_HANDLES: u32 = 9;
const ATTR_NAMED_ATTR: u32 = 7;
const ATTR_FILEID: u32 = 20;
const OP_ACCESS: u32 = 3;
const OP_GETFH: u32 = 10;
const OP_LINK: u32 = 11;
const OP_REMOVE: u32 = 28;
const OP_SAVEFH: u32 = 32;
const OP_NVERIFY: u32 = 17;
const OP_VERIFY: u32 = 37;
const OP_OPENATTR: u32 = 19;
const OP_SECINFO: u32 = 33;
/// RFC 8881 §3.3.1: nfstime4 nseconds are below 10^9.
const NSEC_PER_SEC: u32 = 1_000_000_000;
/// RFC 8881 §5.8.1.2: NF4DIR.
const NF4DIR: u32 = 2;

/// The words of a bitmap4 with the bits of `ids` set.
fn bitmap_of(ids: &[u32]) -> Vec<u32> {
    let words = ids.iter().max().map_or(1, |n| n / 32 + 1);
    let mut bitmap = vec![0; usize::try_from(words).unwrap_or(1)];
    for id in ids {
        if let Some(word) = bitmap.get_mut(usize::try_from(id / 32).unwrap_or(0)) {
            *word |= 1 << (id % 32);
        }
    }
    bitmap
}

/// GETATTR of the attributes `ids`.
fn getattr_ids(ids: &[u32]) -> Result<Output> {
    let bitmap = bitmap_of(ids);
    let mut a = Output::default();
    a.words(&[
        OP_GETATTR,
        u32::try_from(bitmap.len()).map_err(|_| BAD_XDR)?,
    ]);
    a.words(&bitmap);
    Ok(a)
}

/// `attrs` in the bitmap4 + attrlist4 form VERIFY, NVERIFY and SETATTR take.
fn fattr(code: u32, ids: &[u32], values: &[u8]) -> Result<Output> {
    let bitmap = bitmap_of(ids);
    let mut a = Output::default();
    a.words(&[code, u32::try_from(bitmap.len()).map_err(|_| BAD_XDR)?]);
    a.words(&bitmap);
    a.opaque(values)?;
    Ok(a)
}

/// The bitmap bits and attribute bytes of a GETATTR reply.
fn parsed(reply: &Reply) -> Result<(Vec<u32>, Vec<u8>)> {
    let mut x = Input(&reply.body);
    let mut bits = Vec::new();
    for w in 0..x.word()? {
        let word = x.word()?;
        bits.extend((0..32).filter(|b| word & (1 << b) != 0).map(|b| w * 32 + b));
    }
    Ok((bits, x.opaque(usize::MAX)?.to_vec()))
}

/// GETATTR of one attribute at `place`; `None` when the COMPOUND failed.
fn attr_at(
    f: &Fixture,
    p: &mut Peer,
    place: Place<'_>,
    n: u32,
) -> Result<Option<(Vec<u32>, Vec<u8>)>> {
    let reply = f.at(p, place, &getattr_ids(&[n])?)?;
    (reply.status == 0).then(|| parsed(&reply)).transpose()
}

fn must_attr(f: &Fixture, p: &mut Peer, place: Place<'_>, n: u32) -> Result<Vec<u8>> {
    Ok(attr_at(f, p, place, n)?.ok_or(INVAL)?.1)
}

fn word_of(data: &[u8]) -> Result<u32> {
    Ok(Input(data).word()?)
}

fn quad_of(data: &[u8]) -> Result<u64> {
    Ok(Input(data).quad()?)
}

/// The set bits of a bitmap4 attribute value (supported_attrs and kin).
fn bits_of(data: &[u8]) -> Result<Vec<u32>> {
    let mut x = Input(data);
    let mut bits = Vec::new();
    for w in 0..x.word()? {
        let word = x.word()?;
        bits.extend((0..32).filter(|b| word & (1 << b) != 0).map(|b| w * 32 + b));
    }
    Ok(bits)
}

fn tree() -> Result<(Fixture, Peer)> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let p = f.caller(true)?;
    Ok((f, p))
}

// RFC 8881 §5.6 Table 4 and §5.8.1.10: unique_handles TRUE means "two distinct
// filehandles are guaranteed to refer to two different file system objects";
// by contraposition two names for one object (a hard link) share a handle.
#[test]
fn at_distinct_objects_get_distinct_handles_and_hard_links_share_one() -> Result<()> {
    let (f, mut p) = tree()?;
    assert_eq!(
        word_of(&must_attr(&f, &mut p, Place::Root, ATTR_UNIQUE_HANDLES)?)?,
        1
    );
    let mut seen = std::collections::HashSet::new();
    for object in [&b"f"[..], b"d", b"l", b"p", b""] {
        assert!(seen.insert(f.handle_of(&mut p, object)?), "{object:?}");
    }
    let getfh = raw(OP_GETFH, &[]);
    let pseudo = f.at(&mut p, Place::Pseudo, &getfh)?;
    assert!(
        seen.insert(Input(&pseudo.body).opaque(128)?.to_vec()),
        "pseudo root"
    );
    // A hard link: LINK takes the saved handle's object into the current directory.
    let original = f.handle_of(&mut p, b"f")?;
    let [to_root, v000] = super::namespace::to_export_root()?;
    let ops = [raw(OP_SAVEFH, &[]), to_root, v000, named(OP_LINK, b"f2")?];
    let reply = f.at_all(&mut p, Place::Child(b"f"), &ops.iter().collect::<Vec<_>>())?;
    assert_eq!(reply.status, 0, "LINK");
    assert_eq!(f.handle_of(&mut p, b"f2")?, original, "hard link");
    Ok(())
}

// RFC 8881 §15.1.2.1: NFS4ERR_BADHANDLE is "illegal NFS filehandle for the
// current server"; PUTFH is where a handle is checked, so a handle this server
// issued is never BADHANDLE afterwards, even once the object is gone (STALE,
// §15.1.2.7).
#[test]
fn at_no_operation_after_an_accepted_putfh_answers_badhandle() -> Result<()> {
    let (f, mut p) = tree()?;
    let mut issued = Vec::new();
    for object in [&b"f"[..], b"d", b"l", b"p"] {
        issued.push(f.handle_of(&mut p, object)?);
    }
    let pseudo = f.at(&mut p, Place::Pseudo, &raw(OP_GETFH, &[]))?;
    issued.push(Input(&pseudo.body).opaque(128)?.to_vec());
    let access = raw(OP_ACCESS, &1_u32.to_be_bytes());
    let type_of = getattr_ids(&[ATTR_TYPE])?;
    let getfh = raw(OP_GETFH, &[]);
    let probe = |f: &Fixture, p: &mut Peer| -> Result<()> {
        for fh in &issued {
            let reply = f.at_all(p, Place::Handle(fh), &[&access, &type_of, &getfh])?;
            assert_ne!(reply.status, BADHANDLE.0, "an issued handle");
        }
        Ok(())
    };
    probe(&f, &mut p)?;
    f.expect(&mut p, b"", &named(OP_REMOVE, b"f")?, 0, "REMOVE f")?;
    f.expect(&mut p, b"", &named(OP_REMOVE, b"p")?, 0, "REMOVE p")?;
    probe(&f, &mut p)?;
    let removed = f.at_all(
        &mut p,
        Place::Handle(issued.first().ok_or(BAD_XDR)?),
        &[&access],
    )?;
    assert_eq!(removed.status, STALE.0, "the removed file's handle");
    Ok(())
}

// RFC 8881 §5.6 Table 4 lists suppattr_exclcreat and §18.16.3 says the
// allowable attributes for EXCLUSIVE4_1 "may be fewer than the set of
// attributes SETATTR allows", so the vector names only supported attributes.
#[test]
fn at_suppattr_exclcreat_is_a_subset_of_the_supported_attributes() -> Result<()> {
    let (f, mut p) = tree()?;
    let supported = bits_of(&must_attr(&f, &mut p, Place::Root, 0)?)?;
    let exclusive = bits_of(&must_attr(&f, &mut p, Place::Root, 75)?)?;
    assert!(
        exclusive.iter().all(|n| supported.contains(n)),
        "{exclusive:?}"
    );
    Ok(())
}

// RFC 8881 §5.6 Table 4, §18.16.3: suppattr_exclcreat names the attributes an
// EXCLUSIVE4_1 create may carry besides the verifier. This server accepts
// size (4), mode (33), owner (36) and owner_group (37), and no others: the
// verifier travels in the time attributes (§18.16.3), so they are absent.
#[test]
fn at_suppattr_exclcreat_names_size_mode_owner_and_group() -> Result<()> {
    let (f, mut p) = tree()?;
    let exclusive = bits_of(&must_attr(&f, &mut p, Place::Root, 75)?)?;
    assert_eq!(exclusive, [4, 33, 36, 37]);
    Ok(())
}

// RFC 8881 §5.8.2: files_total and space_total are totals of the file system;
// "avail" (what this user may use) never exceeds "free", which never exceeds
// "total". The totals are the backing file system's, read independently by
// statvfs. numlinks never exceeds maxlink (§5.8.2.15), and time_delta is a
// valid, non-zero nfstime4 (§5.8.2.45, §3.3.1).
#[test]
fn at_filesystem_attributes_agree_with_the_backing_file_system() -> Result<()> {
    let (f, mut p) = tree()?;
    let stat = rustix::fs::statvfs(&f.root)?;
    for (place, pseudo) in [(Place::Root, false), (Place::Pseudo, true)] {
        // One GETATTR per triple, so one statvfs snapshot: concurrent file
        // creation on the host cannot make two separate replies disagree.
        let triple = |f: &Fixture, p: &mut Peer, ids: [u32; 3]| -> Result<[u64; 3]> {
            let reply = f.at(p, place, &getattr_ids(&ids)?)?;
            assert_eq!(reply.status, 0);
            let (_, data) = parsed(&reply)?;
            let mut x = Input(&data);
            Ok([x.quad()?, x.quad()?, x.quad()?])
        };
        let [avail, free, total] = triple(&f, &mut p, [21, 22, 23])?;
        assert!(
            avail <= free && free <= total,
            "files {avail} {free} {total}"
        );
        assert_eq!(total, stat.f_files, "files_total pseudo={pseudo}");
        let [avail, free, total] = triple(&f, &mut p, [42, 43, 44])?;
        assert!(
            avail <= free && free <= total,
            "space {avail} {free} {total}"
        );
        assert_eq!(
            total,
            stat.f_blocks * stat.f_frsize,
            "space_total pseudo={pseudo}"
        );
        let maxlink = u64::from(word_of(&must_attr(&f, &mut p, place, 28)?)?);
        let numlinks = u64::from(word_of(&must_attr(&f, &mut p, place, 35)?)?);
        assert!(
            maxlink > 0 && numlinks <= maxlink,
            "numlinks {numlinks} maxlink {maxlink}"
        );
        for n in [30, 31] {
            assert!(
                quad_of(&must_attr(&f, &mut p, place, n)?)? > 0,
                "maxread, maxwrite"
            );
        }
        let delta = must_attr(&f, &mut p, place, 51)?;
        let (seconds, nanos) = (quad_of(&delta)?, word_of(delta.get(8..).ok_or(BAD_XDR)?)?);
        assert!(
            nanos < NSEC_PER_SEC && (seconds > 0 || nanos > 0),
            "time_delta"
        );
    }
    Ok(())
}

// RFC 8881 §11.3 and §5.8.1.2: the pseudo-fs is a read-only file system of its
// own. Its root is a directory with no write permission, a fileid of its own,
// a different fsid from the export, and valid owner and time attributes.
#[test]
fn at_the_pseudo_root_attributes_describe_a_read_only_directory_of_its_own() -> Result<()> {
    let (f, mut p) = tree()?;
    let export_fileid = must_attr(&f, &mut p, Place::Root, ATTR_FILEID)?;
    let export_fsid = must_attr(&f, &mut p, Place::Root, 8)?;
    let mut at = |n| must_attr(&f, &mut p, Place::Pseudo, n);
    assert_eq!(word_of(&at(ATTR_TYPE)?)?, NF4DIR);
    assert_eq!(word_of(&at(33)?)? & 0o222, 0, "mode grants no write");
    assert_ne!(at(ATTR_FILEID)?, export_fileid);
    assert_ne!(at(8)?, export_fsid, "a different file system");
    assert!(word_of(&at(35)?)? >= 2, "a directory has . and its name");
    for owner in [36, 37] {
        let value = at(owner)?;
        assert!(
            Input(&value)
                .opaque(usize::MAX)
                .is_ok_and(|s| !s.is_empty())
        );
    }
    for time in [47, 52, 53] {
        let t = at(time)?;
        assert!(
            word_of(t.get(8..).ok_or(BAD_XDR)?)? < NSEC_PER_SEC,
            "time attribute {time}"
        );
    }
    Ok(())
}

// RFC 8881 §15.2 gives READDIR the errors TOOSMALL, NOFILEHANDLE and NOTDIR;
// §18.23.3 makes a maxcount too small for the fixed reply fields TOOSMALL.
// Each condition alone answers its own error. The RFC orders none of them, so
// no precedence is pinned.
#[test]
fn at_readdir_answers_each_of_its_own_errors_for_its_own_condition() -> Result<()> {
    let (f, mut p) = tree()?;
    let readdir = readdir_all(4096, 4096);
    assert_eq!(f.at(&mut p, Place::Nothing, &readdir)?.status, NO_FH.0);
    assert_eq!(f.on(&mut p, b"f", &readdir)?.status, NOTDIR.0);
    assert_eq!(f.on(&mut p, b"", &readdir_all(0, 0))?.status, TOOSMALL.0);
    assert_eq!(f.on(&mut p, b"", &readdir)?.status, 0);
    Ok(())
}

// RFC 8881 §18.1.3 and §18.1.4: ACCESS4_EXECUTE "MUST check only execute
// permissions, not read permissions"; the server "MUST NOT reply with
// ACCESS4_EXECUTE set ... unless there is at least one execute permission bit
// set in the mode", and ACCESS4_LOOKUP has "no meaning for non-directory
// objects" while ACCESS4_EXECUTE has none for a directory.
#[test]
fn at_access_execute_follows_only_the_mode_execute_bits() -> Result<()> {
    const LOOKUP: u32 = 2;
    const EXECUTE: u32 = 32;
    const ALL: u32 = 63;
    let (f, mut p) = tree()?;
    let access = raw(OP_ACCESS, &ALL.to_be_bytes());
    for mode in [
        0o000, 0o100, 0o200, 0o400, 0o500, 0o600, 0o010, 0o001, 0o700, 0o755,
    ] {
        fs::set_permissions(f.root.join("f"), fs::Permissions::from_mode(mode))?;
        let words = f.on(&mut p, b"f", &access)?.words();
        let &[supported, got] = words.as_slice() else {
            return Err(BAD_XDR);
        };
        assert_eq!(
            supported & LOOKUP,
            0,
            "LOOKUP means nothing for a file, mode {mode:o}"
        );
        assert_eq!(got & !supported, 0);
        if mode & 0o111 == 0 {
            assert_eq!(got & EXECUTE, 0, "no execute bit, mode {mode:o}");
        }
        if mode & 0o100 != 0 {
            assert_ne!(got & EXECUTE, 0, "owner execute bit, mode {mode:o}");
        }
        if mode & 0o700 == 0o400 {
            assert_eq!(got & EXECUTE, 0, "read does not imply execute");
        }
    }
    let words = f.on(&mut p, b"d", &access)?.words();
    assert_eq!(
        words.first().map(|s| s & EXECUTE),
        Some(0),
        "EXECUTE means nothing for a directory"
    );
    Ok(())
}

// RFC 8881 §18.31.3 (NVERIFY) and §18.30.3 (VERIFY): VERIFY succeeds only when
// the attributes are the same and answers NFS4ERR_NOT_SAME otherwise; NVERIFY
// succeeds only when they differ and answers NFS4ERR_SAME otherwise. Every
// fixed-size attribute, current value against a value one bit away.
#[test]
fn at_verify_and_nverify_compare_every_fixed_size_attribute_by_value() -> Result<()> {
    let (f, mut p) = tree()?;
    let mut compared = 0;
    for object in [&b"f"[..], b"d"] {
        let place = Place::Child(object);
        for n in 0..=80_u32 {
            let Some((bits, data)) = attr_at(&f, &mut p, place, n)? else {
                continue;
            };
            // Variable-length, enumerated, and identity attributes are not
            // perturbable by one bit: bitmap4 and opaque carry a length word.
            if bits != [n]
                || !matches!(data.len(), 4 | 8 | 12 | 16)
                || [0, 1, 8, 11, 19, 21, 22, 42, 43, 47, 52, 53].contains(&n)
            {
                continue;
            }
            let mut other = data.clone();
            *other.last_mut().ok_or(BAD_XDR)? ^= 1;
            let status = |f: &Fixture, p: &mut Peer, code, value: &[u8]| -> Result<u32> {
                Ok(f.at(p, place, &fattr(code, &[n], value)?)?.status)
            };
            assert_eq!(status(&f, &mut p, OP_VERIFY, &data)?, 0, "VERIFY same {n}");
            assert_eq!(
                status(&f, &mut p, OP_NVERIFY, &data)?,
                SAME.0,
                "NVERIFY same {n}"
            );
            assert_eq!(
                status(&f, &mut p, OP_VERIFY, &other)?,
                NOT_SAME.0,
                "VERIFY other {n}"
            );
            assert_eq!(
                status(&f, &mut p, OP_NVERIFY, &other)?,
                0,
                "NVERIFY other {n}"
            );
            compared += 1;
        }
    }
    assert!(compared >= 10, "only {compared} attributes compared");
    Ok(())
}

// RFC 8881 §5.9: owner is a string; a server that cannot map an id to a name
// returns the decimal id as a string. VERIFY compares those strings by value:
// the file's own string is the same, another id is not, and an empty string
// is not.
#[test]
fn at_verify_of_owner_compares_the_owner_string() -> Result<()> {
    let (f, mut p) = tree()?;
    let uid = fs::metadata(f.root.join("f"))?.uid();
    let owner = |code, text: &str| -> Result<Output> {
        fattr(code, &[36], &opaque_bytes(text.as_bytes())?)
    };
    let place = Place::Child(b"f");
    let mine = uid.to_string();
    assert_eq!(f.at(&mut p, place, &owner(OP_VERIFY, &mine)?)?.status, 0);
    assert_eq!(
        f.at(&mut p, place, &owner(OP_NVERIFY, &mine)?)?.status,
        SAME.0
    );
    for other in [(uid + 1).to_string(), String::new(), format!("{mine}x")] {
        let verify = f.at(&mut p, place, &owner(OP_VERIFY, &other)?)?.status;
        assert_eq!(verify, NOT_SAME.0, "VERIFY {other:?}");
        let nverify = f.at(&mut p, place, &owner(OP_NVERIFY, &other)?)?.status;
        assert_eq!(nverify, 0, "NVERIFY {other:?}");
    }
    Ok(())
}

// RFC 8881 §5.8.1.8: attribute 7, named_attr, says whether the object has
// named attributes; a server whose OPENATTR answers NFS4ERR_NOTSUPP
// (§18.17.4) has none, so it must report FALSE for every object.
#[test]
fn at_named_attr_is_false_while_openattr_is_not_supported() -> Result<()> {
    let (f, mut p) = tree()?;
    for object in [&b"f"[..], b"d", b"l", b"p"] {
        let place = Place::Child(object);
        assert_eq!(
            word_of(&must_attr(&f, &mut p, place, ATTR_NAMED_ATTR)?)?,
            0,
            "{object:?}"
        );
        let got = f
            .at(&mut p, place, &raw(OP_OPENATTR, &0_u32.to_be_bytes()))?
            .status;
        assert_eq!(got, NOTSUPP.0, "{object:?}");
    }
    assert_eq!(
        word_of(&must_attr(&f, &mut p, Place::Pseudo, ATTR_NAMED_ATTR)?)?,
        0,
        "pseudo"
    );
    Ok(())
}

// RFC 8881 §18.29.3: SECINFO lists the flavors for a (directory, name) pair,
// "the current filehandle is consumed" on success so the next use fails with
// NFS4ERR_NOFILEHANDLE; a zero-length name is NFS4ERR_INVAL; the name is
// looked up like LOOKUP, so a missing name is NFS4ERR_NOENT and a
// non-directory is NFS4ERR_NOTDIR. The pseudo-fs root answers the same way
// (§2.6.3.1.1.3).
#[test]
fn at_secinfo_lists_flavors_and_consumes_the_current_filehandle() -> Result<()> {
    const AUTH_NONE: u32 = 0;
    const AUTH_SYS: u32 = 1;
    const RPCSEC_GSS: u32 = 6;
    let (f, mut p) = tree()?;
    for (place, present) in [(Place::Root, &b"f"[..]), (Place::Pseudo, b"v000")] {
        let reply = f.at(&mut p, place, &named(OP_SECINFO, present)?)?;
        assert_eq!(reply.status, 0);
        let mut x = Input(&reply.body);
        let count = x.word()?;
        assert!(count >= 1, "the server offers at least one flavor");
        for _ in 0..count {
            match x.word()? {
                AUTH_NONE | AUTH_SYS => {}
                RPCSEC_GSS => {
                    x.opaque(usize::MAX)?;
                    x.word()?;
                    x.word()?;
                }
                other => assert!(other > RPCSEC_GSS, "flavor {other}"),
            }
        }
        let getfh = raw(OP_GETFH, &[]);
        let after = f.at_all(&mut p, place, &[&named(OP_SECINFO, present)?, &getfh])?;
        assert_eq!(after.status, NO_FH.0, "consumed");
        assert_eq!(
            f.at(&mut p, place, &named(OP_SECINFO, b"nope")?)?.status,
            NOENT.0
        );
        assert_eq!(
            f.at(&mut p, place, &named(OP_SECINFO, b"")?)?.status,
            INVAL.0
        );
    }
    assert_eq!(
        f.on(&mut p, b"f", &named(OP_SECINFO, b"x")?)?.status,
        NOTDIR.0
    );
    assert_eq!(
        f.at(&mut p, Place::Nothing, &named(OP_SECINFO, b"x")?)?
            .status,
        NO_FH.0
    );
    Ok(())
}

/// RFC 8881 §5.6/§5.7 Tables 4 and 5, column Acc. W is write-only (SETATTR may
/// set, GETATTR may not retrieve); RW is read/write; everything else is R.
const WRITE_ONLY: [u32; 6] = [48, 54, 63, 70, 72, 74];
const READ_WRITE: [u32; 14] = [4, 12, 14, 25, 32, 33, 36, 37, 46, 49, 50, 58, 59, 73];
/// REQUIRED attributes (§5.6 Table 4, including suppattr_exclcreat 75): every
/// server MUST support them.
const REQUIRED: [u32; 14] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 19, 75];
/// Attribute ids are 0..=127 here; the defined set ends at 76 (§5.8).
const LAST_ID: u32 = 127;
const LAST_DEFINED_ID: u32 = 76;
const ATTR_MODE_SET_MASKED: u32 = 74;
const ATTR_RDATTR_ERROR: u32 = 11;

/// SETATTR with the anonymous stateid of attribute `n` and an empty value.
fn setattr_empty(n: u32) -> Result<Output> {
    let bitmap = bitmap_of(&[n]);
    let mut a = Output::default();
    a.words(&[OP_SETATTR, 0, 0, 0, 0]);
    a.word(u32::try_from(bitmap.len()).map_err(|_| BAD_XDR)?);
    a.words(&bitmap);
    a.opaque(&[])?;
    Ok(a)
}

// The attribute table: every id against GETATTR, SETATTR, VERIFY and NVERIFY,
// with the expected status derived from the RFC's access column and the
// server's own supported_attrs.
#[test]
fn at_attribute_table_against_getattr_setattr_verify_and_nverify() -> Result<()> {
    let (f, mut p) = tree()?;
    let file = Place::Child(b"f");
    let supported = bits_of(&must_attr(&f, &mut p, file, 0)?)?;
    for n in REQUIRED {
        assert!(
            supported.contains(&n),
            "REQUIRED attribute {n} is advertised"
        );
    }
    // NA-07: ids beyond the defined set (up to 127) are not supported either.
    for n in 0..=LAST_ID {
        let write_only = WRITE_ONLY.contains(&n);
        let writable = write_only || READ_WRITE.contains(&n);
        let has = supported.contains(&n);
        // GETATTR: supported and readable -> returned; otherwise omitted, OK.
        // A write-only id is "not retrievable" (Table 4 legend); the RFC does
        // not say whether GETATTR fails or omits it, so either is accepted,
        // but the value must never be returned.
        let reply = f.at(&mut p, file, &getattr_ids(&[n])?)?;
        let (bits, data) = if reply.status == 0 {
            parsed(&reply)?
        } else {
            assert!(write_only, "GETATTR {n} failed with {}", reply.status);
            assert_eq!(reply.status, INVAL.0, "GETATTR write-only {n}");
            (vec![], vec![])
        };
        let expect = if has && !write_only { vec![n] } else { vec![] };
        assert_eq!(bits, expect, "GETATTR {n}");
        // SETATTR with a read-only id: INVAL; an unsupported writable id:
        // ATTRNOTSUPP (§18.30.4).
        let got = f.at(&mut p, file, &setattr_empty(n)?)?.status;
        if !writable && n <= LAST_DEFINED_ID {
            assert_eq!(got, INVAL.0, "SETATTR read-only {n}");
        } else if !has && n != ATTR_MODE_SET_MASKED {
            // mode_set_masked decodes a body first.
            assert_eq!(got, ATTRNOTSUPP.0, "SETATTR unsupported {n}");
        }
        // VERIFY / NVERIFY (§18.15.4, §18.31.4): rdattr_error and set-only ids
        // are INVAL; an unsupported attribute is ATTRNOTSUPP; a supported one
        // compares by value, so its own GETATTR value is SAME / matches.
        for (code, same) in [(OP_VERIFY, 0), (OP_NVERIFY, SAME.0)] {
            let got = f.at(&mut p, file, &fattr(code, &[n], &data)?)?.status;
            let want = if n == ATTR_RDATTR_ERROR || write_only {
                INVAL.0
            } else if !has {
                ATTRNOTSUPP.0
            } else {
                same
            };
            // Filesystem-wide counters (files_*, space_*) move with other
            // processes' activity on the same filesystem; only their
            // comparison outcome may differ, never the error class.
            let volatile = matches!(n, 21..=23 | 42..=44) && has;
            if volatile {
                assert!(
                    [0, SAME.0, NOT_SAME.0].contains(&got),
                    "op {code} attribute {n}: {got}"
                );
            } else {
                assert_eq!(got, want, "op {code} attribute {n}");
            }
        }
    }
    Ok(())
}
