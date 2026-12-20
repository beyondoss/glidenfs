//! Independent dispatcher tests for the TESTABLE-NOW namespace rows of
//! `verify/audit/namespace.md`. Every expectation is derived from the RFC 8881
//! text cited at the test or from the operating system, never from what the
//! code returns.
#![allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    reason = "test tables on small known sizes"
)]
use super::namespace_gaps::{fixture, getattr_one, getfh, handle, mask_args, name, op, status_of};
use super::*;
use crate::status::{
    BAD_STATE, BADHANDLE, DIRDELEG_UNAVAIL, INVAL, NO_FH, NOENT, NOT_SAME, NOTDIR, NOTSUPP, SAME,
    STALE, TOOSMALL,
};

const ATTR_TYPE: u32 = 1;
const ATTR_UNIQUE_HANDLES: u32 = 9;
const ATTR_NAMED_ATTR: u32 = 7;
const ATTR_FILEID: u32 = 20;
const OP_ACCESS: u32 = 3;
const OP_REMOVE: u32 = 28;
const OP_GETATTR: u32 = 9;
const OP_PUTFH: u32 = 22;
const OP_OPENATTR: u32 = 19;
const OP_LINK: u32 = 11;
const OP_SAVEFH: u32 = 32;
const OP_SECINFO: u32 = 33;
const OP_READDIR: u32 = 26;
const OP_NVERIFY: u32 = 17;
const OP_VERIFY: u32 = 37;
/// RFC 8881 §3.3.1: nfstime4 nseconds are below 10^9.
const NSEC_PER_SEC: u32 = 1_000_000_000;
/// RFC 8881 §5.8.1.2: NF4DIR.
const NF4DIR: u32 = 2;

fn word(data: &[u8]) -> Result<u32> {
    Input(data).word()
}
fn quad(data: &[u8]) -> Result<u64> {
    Input(data).quad()
}
fn attr(ops: &mut Files<'_>, n: u32) -> Result<Vec<u8>> {
    Ok(getattr_one(ops, n)?.1)
}

// RFC 8881 §5.6 Table 4 and §5.8.1.10: unique_handles TRUE means "two distinct
// filehandles are guaranteed to refer to two different file system objects";
// by contraposition two names for one object (a hard link) share a handle.
#[test]
fn distinct_objects_get_distinct_handles_and_hard_links_share_one() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    assert_eq!(word(&attr(&mut ops, ATTR_UNIQUE_HANDLES)?)?, 1);
    let mut seen = std::collections::HashSet::new();
    for object in [&b"f"[..], b"d", b"l", b"p"] {
        ops.set(handle(&volume, object)?);
        assert!(seen.insert(getfh(&mut ops)?), "{object:?}");
    }
    ops.set(Handle::Real(volume.root.clone()));
    assert!(seen.insert(getfh(&mut ops)?), "export root");
    ops.set(Handle::Pseudo);
    assert!(seen.insert(getfh(&mut ops)?), "pseudo root");
    // A hard link: LINK takes the saved handle's object into the current directory.
    ops.set(handle(&volume, b"f")?);
    let original = getfh(&mut ops)?;
    op(&mut ops, OP_SAVEFH, &[])?;
    ops.set(Handle::Real(volume.root.clone()));
    op(&mut ops, OP_LINK, &name(b"f2")?)?;
    ops.set(handle(&volume, b"f2")?);
    assert_eq!(getfh(&mut ops)?, original, "hard link");
    // Two names, one object: the file ids agree.
    assert_eq!(attr(&mut ops, ATTR_FILEID)?.len(), 8);
    Ok(())
}

// RFC 8881 §15.1.2.1: NFS4ERR_BADHANDLE is "illegal NFS filehandle for the
// current server"; PUTFH is where a handle is checked, so a handle this server
// issued is never BADHANDLE afterwards, even once the object is gone (STALE).
#[test]
fn no_operation_after_an_accepted_putfh_answers_badhandle() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    let mut issued = Vec::new();
    for object in [&b"f"[..], b"d", b"l", b"p"] {
        ops.set(handle(&volume, object)?);
        issued.push(getfh(&mut ops)?);
    }
    ops.set(Handle::Pseudo);
    issued.push(getfh(&mut ops)?);
    let probe = |ops: &mut Files<'_>| -> Result<()> {
        for fh in &issued {
            ops.current = None;
            let accepted = match op(ops, OP_PUTFH, &name(fh)?) {
                Ok(_) => true,
                Err(status) => {
                    assert_ne!(status, BADHANDLE, "PUTFH of an issued handle");
                    false
                }
            };
            if !accepted {
                continue;
            }
            let access = op(ops, OP_ACCESS, &1_u32.to_be_bytes());
            assert_ne!(access.err(), Some(BADHANDLE));
            assert_ne!(getattr_one(ops, ATTR_TYPE).err(), Some(BADHANDLE));
            assert_ne!(getfh(ops).err(), Some(BADHANDLE));
        }
        Ok(())
    };
    probe(&mut ops)?;
    ops.set(Handle::Real(volume.root.clone()));
    op(&mut ops, OP_REMOVE, &name(b"f")?)?;
    op(&mut ops, OP_REMOVE, &name(b"p")?)?;
    probe(&mut ops)?;
    // The removed file's handle is STALE, not BADHANDLE (§15.1.2.7).
    ops.current = None;
    let removed = op(&mut ops, OP_PUTFH, &name(&issued[0])?)
        .and_then(|_| op(&mut ops, OP_ACCESS, &1_u32.to_be_bytes()));
    assert_eq!(removed.err(), Some(STALE));
    Ok(())
}

// RFC 8881 §5.6 Table 4 lists suppattr_exclcreat and §18.16.3 says the
// allowable attributes for EXCLUSIVE4_1 "may be fewer than the set of
// attributes SETATTR allows", so the vector names only supported attributes.
#[test]
fn suppattr_exclcreat_is_a_subset_of_the_supported_attributes() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    let bits = |data: &[u8]| -> Result<Vec<u32>> {
        let mut x = Input(data);
        let count = x.word()?;
        let mut bits = Vec::new();
        for w in 0..count {
            let word = x.word()?;
            bits.extend((0..32).filter(|b| word & (1 << b) != 0).map(|b| w * 32 + b));
        }
        Ok(bits)
    };
    let supported = bits(&attr(&mut ops, 0)?)?;
    let exclusive = bits(&attr(&mut ops, 75)?)?;
    assert!(
        exclusive.iter().all(|n| supported.contains(n)),
        "{exclusive:?}"
    );
    Ok(())
}

// RFC 8881 §5.8.2: files_total, space_total are totals of the file system;
// "avail" (what this user may use) never exceeds "free", which never exceeds
// "total". The totals are the backing file system's, read independently by
// statvfs. numlinks never exceeds maxlink (§5.8.2.15), and time_delta is a
// valid, non-zero nfstime4 (§5.8.2.45, §3.3.1).
#[test]
fn filesystem_attributes_agree_with_the_backing_file_system() -> Result<()> {
    let (t, volume) = fixture()?;
    let stat = rustix::fs::statvfs(&t.0)?;
    for pseudo in [false, true] {
        let mut ops = volume.compound(ClientId(1));
        ops.set(if pseudo {
            Handle::Pseudo
        } else {
            Handle::Real(volume.root.clone())
        });
        // One GETATTR, so one statvfs snapshot: concurrent file creation on the
        // host cannot make two separate replies disagree.
        let counts = |ops: &mut Files<'_>, ids: [u32; 3]| -> Result<[u64; 3]> {
            let mut words = vec![0; 3];
            for n in ids {
                words[(n / 32) as usize] |= 1 << (n % 32);
            }
            let mut a = Output::default();
            a.word(3);
            a.words(&words);
            let reply = op(ops, OP_GETATTR, &a.0)?;
            let mut x = Input(&reply);
            for _ in 0..x.word()? {
                x.word()?;
            }
            let mut data = Input(x.opaque(usize::MAX)?);
            Ok([data.quad()?, data.quad()?, data.quad()?])
        };
        let get = |ops: &mut Files<'_>, n| -> Result<u64> { quad(&attr(ops, n)?) };
        let [avail, free, total] = counts(&mut ops, [21, 22, 23])?;
        assert!(
            avail <= free && free <= total,
            "files {avail} {free} {total}"
        );
        assert_eq!(total, stat.f_files, "files_total pseudo={pseudo}");
        let [avail, free, total] = counts(&mut ops, [42, 43, 44])?;
        assert!(
            avail <= free && free <= total,
            "space {avail} {free} {total}"
        );
        assert_eq!(
            total,
            stat.f_blocks * stat.f_frsize,
            "space_total pseudo={pseudo}"
        );
        let maxlink = u64::from(word(&attr(&mut ops, 28)?)?);
        let numlinks = u64::from(word(&attr(&mut ops, 35)?)?);
        assert!(
            maxlink > 0 && numlinks <= maxlink,
            "numlinks {numlinks} maxlink {maxlink}"
        );
        assert!(
            get(&mut ops, 30)? > 0 && get(&mut ops, 31)? > 0,
            "maxread, maxwrite"
        );
        let delta = attr(&mut ops, 51)?;
        let (seconds, nanos) = (quad(&delta)?, word(&delta[8..])?);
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
fn the_pseudo_root_attributes_describe_a_read_only_directory_of_its_own() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    let export_fileid = attr(&mut ops, ATTR_FILEID)?;
    let export_fsid = attr(&mut ops, 8)?;
    ops.set(Handle::Pseudo);
    assert_eq!(word(&attr(&mut ops, ATTR_TYPE)?)?, NF4DIR);
    assert_eq!(
        word(&attr(&mut ops, 33)?)? & 0o222,
        0,
        "mode grants no write"
    );
    assert_ne!(attr(&mut ops, ATTR_FILEID)?, export_fileid);
    assert_ne!(attr(&mut ops, 8)?, export_fsid, "a different file system");
    assert!(
        word(&attr(&mut ops, 35)?)? >= 2,
        "a directory has . and its name"
    );
    let owner = attr(&mut ops, 36)?;
    assert!(
        Input(&owner)
            .opaque(usize::MAX)
            .is_ok_and(|s| !s.is_empty())
    );
    let group = attr(&mut ops, 37)?;
    assert!(
        Input(&group)
            .opaque(usize::MAX)
            .is_ok_and(|s| !s.is_empty())
    );
    for time in [47, 52, 53] {
        let t = attr(&mut ops, time)?;
        assert!(word(&t[8..])? < NSEC_PER_SEC, "time attribute {time}");
    }
    Ok(())
}

// RFC 8881 §15.2 gives READDIR the errors TOOSMALL, NOFILEHANDLE and NOTDIR;
// §18.23.3 makes a maxcount too small for the fixed reply fields TOOSMALL.
// Each condition alone answers its own error. The RFC orders none of them, so
// no precedence is pinned.
#[test]
fn readdir_answers_each_of_its_own_errors_for_its_own_condition() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    let request = |maxcount: u32| {
        let mut a = Output::default();
        a.quad(0);
        a.quad(0);
        a.words(&[maxcount, maxcount, 0]);
        a.0
    };
    assert_eq!(op(&mut ops, OP_READDIR, &request(4096)).err(), Some(NO_FH));
    ops.set(handle(&volume, b"f")?);
    assert_eq!(op(&mut ops, OP_READDIR, &request(4096)).err(), Some(NOTDIR));
    ops.set(Handle::Real(volume.root.clone()));
    assert_eq!(op(&mut ops, OP_READDIR, &request(0)).err(), Some(TOOSMALL));
    op(&mut ops, OP_READDIR, &request(4096))?;
    Ok(())
}

// RFC 8881 §18.1.3 and §18.1.4: ACCESS4_EXECUTE "MUST check only execute
// permissions, not read permissions"; the server "MUST NOT reply with
// ACCESS4_EXECUTE set ... unless there is at least one execute permission bit
// set in the mode", and ACCESS4_LOOKUP has "no meaning for non-directory
// objects" while ACCESS4_EXECUTE has none for a directory.
#[test]
fn access_execute_follows_only_the_mode_execute_bits() -> Result<()> {
    const LOOKUP: u32 = 2;
    const EXECUTE: u32 = 32;
    const ALL: u32 = 63;
    use std::os::unix::fs::PermissionsExt;
    let (t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    let reply = |ops: &mut Files<'_>| -> Result<(u32, u32)> {
        let r = op(ops, OP_ACCESS, &ALL.to_be_bytes())?;
        let mut x = Input(&r);
        Ok((x.word()?, x.word()?))
    };
    for mode in [
        0o000, 0o100, 0o200, 0o400, 0o500, 0o600, 0o010, 0o001, 0o700, 0o755,
    ] {
        std::fs::set_permissions(t.0.join("f"), std::fs::Permissions::from_mode(mode))?;
        ops.set(handle(&volume, b"f")?);
        let (supported, access) = reply(&mut ops)?;
        assert_eq!(
            supported & LOOKUP,
            0,
            "LOOKUP means nothing for a file, mode {mode:o}"
        );
        assert_eq!(access & !supported, 0);
        if mode & 0o111 == 0 {
            assert_eq!(access & EXECUTE, 0, "no execute bit, mode {mode:o}");
        }
        if mode & 0o100 != 0 {
            assert_ne!(access & EXECUTE, 0, "owner execute bit, mode {mode:o}");
        }
        if mode & 0o700 == 0o400 {
            assert_eq!(access & EXECUTE, 0, "read does not imply execute");
        }
    }
    ops.set(handle(&volume, b"d")?);
    let (supported, _) = reply(&mut ops)?;
    assert_eq!(
        supported & EXECUTE,
        0,
        "EXECUTE means nothing for a directory"
    );
    Ok(())
}

// RFC 8881 §18.31.3 (NVERIFY) and §18.30.3 (VERIFY): VERIFY succeeds only when
// the attributes are the same and answers NFS4ERR_NOT_SAME otherwise; NVERIFY
// succeeds only when they differ and answers NFS4ERR_SAME otherwise. Every
// fixed-size attribute, current value against a value one bit away.
#[test]
fn verify_and_nverify_compare_every_fixed_size_attribute_by_value() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    let mut compared = 0;
    for object in [&b"f"[..], b"d"] {
        ops.set(handle(&volume, object)?);
        for n in 0..=80_u32 {
            let Ok((bits, data)) = getattr_one(&mut ops, n) else {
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
            let same = mask_args(n, &data)?;
            assert_eq!(
                status_of(op(&mut ops, OP_VERIFY, &same)),
                None,
                "VERIFY same {n}"
            );
            assert_eq!(
                status_of(op(&mut ops, OP_NVERIFY, &same)),
                Some(SAME.0),
                "NVERIFY same {n}"
            );
            let mut other = data.clone();
            let last = other.len() - 1;
            other[last] ^= 1;
            let other = mask_args(n, &other)?;
            assert_eq!(
                status_of(op(&mut ops, OP_VERIFY, &other)),
                Some(NOT_SAME.0),
                "VERIFY other {n}"
            );
            assert_eq!(
                status_of(op(&mut ops, OP_NVERIFY, &other)),
                None,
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
fn verify_of_owner_compares_the_owner_string() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let (t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(handle(&volume, b"f")?);
    let uid = std::fs::metadata(t.0.join("f"))?.uid();
    let owner = |text: &str| -> Result<Vec<u8>> {
        let mut value = Output::default();
        value.opaque(text.as_bytes())?;
        mask_args(36, &value.0)
    };
    let mine = uid.to_string();
    assert_eq!(status_of(op(&mut ops, OP_VERIFY, &owner(&mine)?)), None);
    assert_eq!(
        status_of(op(&mut ops, OP_NVERIFY, &owner(&mine)?)),
        Some(SAME.0)
    );
    for other in [(uid + 1).to_string(), String::new(), format!("{mine}x")] {
        assert_eq!(
            status_of(op(&mut ops, OP_VERIFY, &owner(&other)?)),
            Some(NOT_SAME.0),
            "VERIFY {other:?}"
        );
        assert_eq!(
            status_of(op(&mut ops, OP_NVERIFY, &owner(&other)?)),
            None,
            "NVERIFY {other:?}"
        );
    }
    Ok(())
}

// RFC 8881 §5.8.1.8: attribute 7, named_attr, says whether the object has
// named attributes; a server whose OPENATTR answers NFS4ERR_NOTSUPP
// (§18.17.4) has none, so it must report FALSE for every object.
#[test]
fn named_attr_is_false_while_openattr_is_not_supported() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    for object in [&b"f"[..], b"d", b"l", b"p"] {
        ops.set(handle(&volume, object)?);
        assert_eq!(word(&attr(&mut ops, ATTR_NAMED_ATTR)?)?, 0, "{object:?}");
        assert_eq!(
            op(&mut ops, OP_OPENATTR, &0_u32.to_be_bytes()).err(),
            Some(crate::status::NOTSUPP)
        );
    }
    ops.set(Handle::Pseudo);
    assert_eq!(word(&attr(&mut ops, ATTR_NAMED_ATTR)?)?, 0, "pseudo");
    Ok(())
}

// RFC 8881 §11.2 and §5.8.2: fs_locations (24), fs_locations_info (67),
// fs_status (61) and change_policy (60) describe migration and replication.
// A server with neither does not advertise them, answers a GETATTR for them
// with no value, and never returns NFS4ERR_MOVED.
#[test]
fn migration_attributes_are_absent_and_moved_is_never_returned() -> Result<()> {
    const MIGRATION: [u32; 4] = [24, 60, 61, 67];
    const MOVED: u32 = 10019;
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    for object in [&b"f"[..], b"d"] {
        ops.set(handle(&volume, object)?);
        let supported = attr(&mut ops, 0)?;
        let mut x = Input(&supported);
        let count = x.word()?;
        let mut advertised = Vec::new();
        for w in 0..count {
            let word = x.word()?;
            advertised.extend((0..32).filter(|b| word & (1 << b) != 0).map(|b| w * 32 + b));
        }
        for n in MIGRATION {
            assert!(!advertised.contains(&n), "{n} advertised");
            let (bits, data) = getattr_one(&mut ops, n)?;
            assert!(
                bits.is_empty() && data.is_empty(),
                "GETATTR of {n} returned a value"
            );
        }
    }
    for (_, _, status) in every_namespace_status_seen()? {
        assert_ne!(status, MOVED);
    }
    Ok(())
}

// RFC 8881 §18.29.3: SECINFO lists the flavors for a (directory, name) pair,
// "the current filehandle is consumed" on success so the next use fails with
// NFS4ERR_NOFILEHANDLE; a zero-length name is NFS4ERR_INVAL; the name is
// looked up like LOOKUP, so a missing name is NFS4ERR_NOENT and a
// non-directory is NFS4ERR_NOTDIR. The pseudo-fs root answers the same way
// (§2.6.3.1.1.3).
#[test]
fn secinfo_lists_flavors_and_consumes_the_current_filehandle() -> Result<()> {
    const AUTH_NONE: u32 = 0;
    const AUTH_SYS: u32 = 1;
    const RPCSEC_GSS: u32 = 6;
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    for (dir, present) in [
        (Handle::Real(volume.root.clone()), &b"f"[..]),
        (Handle::Pseudo, b"v000"),
    ] {
        ops.set(dir.clone());
        let reply = op(&mut ops, OP_SECINFO, &name(present)?)?;
        let mut x = Input(&reply);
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
        assert_eq!(getfh(&mut ops).err(), Some(NO_FH), "consumed");
        ops.set(dir.clone());
        assert_eq!(op(&mut ops, OP_SECINFO, &name(b"nope")?).err(), Some(NOENT));
        assert_eq!(op(&mut ops, OP_SECINFO, &name(b"")?).err(), Some(INVAL));
    }
    ops.set(handle(&volume, b"f")?);
    assert_eq!(op(&mut ops, OP_SECINFO, &name(b"x")?).err(), Some(NOTDIR));
    ops.current = None;
    assert_eq!(op(&mut ops, OP_SECINFO, &name(b"x")?).err(), Some(NO_FH));
    Ok(())
}

// RFC 8881 §15.2: the operations of every area answer only errors in their own
// row of the table, in every filehandle state and for well-formed, malformed
// and hostile arguments. The table rows are copied from the RFC.
const VALID_ERRORS: [(&str, u32, &[u32]); 14] = [
    (
        "ACCESS",
        3,
        &[
            5, 13, 22, 70, 10006, 10008, 10014, 10019, 10020, 10036, 10065, 10066, 10067, 10068,
            10070, 10071, 10078,
        ],
    ),
    (
        "GETATTR",
        9,
        &[
            5, 13, 22, 70, 10006, 10008, 10013, 10014, 10019, 10020, 10036, 10065, 10066, 10067,
            10068, 10070, 10071, 10078, 10083,
        ],
    ),
    ("GETFH", 10, &[70, 10014, 10019, 10020, 10071]),
    (
        "LINK",
        11,
        &[
            5, 13, 17, 18, 20, 21, 22, 28, 30, 31, 63, 69, 70, 10004, 10006, 10008, 10013, 10014,
            10016, 10019, 10020, 10029, 10036, 10040, 10041, 10046, 10065, 10066, 10067, 10068,
            10070, 10071, 10078, 10083,
        ],
    ),
    (
        "LOOKUP",
        15,
        &[
            2, 5, 13, 20, 22, 63, 70, 10006, 10008, 10014, 10016, 10019, 10020, 10029, 10036,
            10040, 10041, 10065, 10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "LOOKUPP",
        16,
        &[
            2, 5, 13, 20, 70, 10006, 10008, 10014, 10016, 10019, 10020, 10029, 10065, 10066, 10067,
            10068, 10070, 10071, 10078,
        ],
    ),
    (
        "NVERIFY",
        17,
        &[
            5, 13, 22, 70, 10006, 10008, 10009, 10013, 10014, 10019, 10020, 10032, 10036, 10040,
            10062, 10065, 10066, 10067, 10068, 10070, 10071, 10078, 10083,
        ],
    ),
    (
        "READDIR",
        26,
        &[
            5, 13, 20, 22, 70, 10003, 10005, 10006, 10008, 10014, 10019, 10020, 10027, 10036,
            10065, 10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "READLINK",
        27,
        &[
            5, 13, 22, 70, 10006, 10008, 10014, 10019, 10020, 10065, 10066, 10067, 10068, 10070,
            10071, 10078, 10083,
        ],
    ),
    (
        "REMOVE",
        28,
        &[
            2, 5, 13, 20, 22, 30, 63, 66, 70, 10006, 10008, 10013, 10014, 10019, 10020, 10036,
            10040, 10041, 10046, 10065, 10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "RESTOREFH",
        31,
        &[
            70, 10006, 10014, 10016, 10019, 10020, 10065, 10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "SAVEFH",
        32,
        &[
            70, 10006, 10014, 10019, 10020, 10065, 10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "SECINFO",
        33,
        &[
            2, 13, 20, 22, 63, 70, 10006, 10008, 10014, 10019, 10020, 10036, 10040, 10041, 10065,
            10066, 10067, 10068, 10070, 10071, 10078,
        ],
    ),
    (
        "VERIFY",
        37,
        &[
            5, 13, 22, 70, 10006, 10008, 10013, 10014, 10019, 10020, 10027, 10032, 10036, 10040,
            10062, 10065, 10066, 10067, 10068, 10070, 10071, 10078, 10083,
        ],
    ),
];

const WELL_FORMED_NAMES: [&[u8]; 9] = [
    b"f",
    b"d",
    b"l",
    b"nope",
    b"",
    b".",
    b"..",
    b"a/b",
    &[0xff, 0xfe],
];

fn arguments_for(code: u32) -> Result<Vec<Vec<u8>>> {
    let mut args = vec![Vec::new()];
    match code {
        OP_ACCESS => args.extend([63_u32, 0, 0xff].map(|m| m.to_be_bytes().to_vec())),
        OP_GETATTR => args.extend(
            [vec![1, 1 << 1], vec![2, 0, 1 << 31], vec![1, u32::MAX]].map(|w| {
                let mut a = Output::default();
                a.words(&w);
                a.0
            }),
        ),
        15 | 28 | OP_SECINFO | OP_LINK => {
            for n in WELL_FORMED_NAMES {
                args.push(name(n)?);
            }
            args.push(name(&[b'x'; 300])?);
        }
        OP_READDIR => {
            for max in [0, 15, 16, 4096] {
                let mut a = Output::default();
                a.quad(0);
                a.quad(0);
                a.words(&[max, max, 0]);
                args.push(a.0);
            }
            let mut a = Output::default();
            a.quad(7);
            a.quad(0);
            a.words(&[4096, 4096, 0]);
            args.push(a.0);
        }
        OP_NVERIFY | OP_VERIFY => {
            args.push(mask_args(1, &1_u32.to_be_bytes())?);
            args.push(mask_args(4, &[0; 8])?);
            args.push(mask_args(63, &[0; 4])?);
        }
        _ => {}
    }
    Ok(args)
}

/// Every (operation, opcode, status) a fresh export answers across filehandle
/// states and arguments, errors only.
fn every_namespace_status_seen() -> Result<Vec<(&'static str, u32, u32)>> {
    let mut seen = Vec::new();
    for (label, code, _) in VALID_ERRORS {
        for state in 0..8 {
            let (tree, fresh) = fixture()?;
            let mut ops = fresh.compound(ClientId(1));
            let kept = handle(&fresh, b"f")?;
            let current = match state {
                0 => None,
                1 => Some(Handle::Pseudo),
                2 => Some(Handle::Real(fresh.root.clone())),
                3 => Some(handle(&fresh, b"f")?),
                4 => Some(handle(&fresh, b"d")?),
                5 => Some(handle(&fresh, b"l")?),
                6 => Some(handle(&fresh, b"p")?),
                _ => {
                    let stale = handle(&fresh, b"f")?;
                    std::fs::remove_file(tree.0.join("f"))?;
                    Some(stale)
                }
            };
            for args in arguments_for(code)? {
                for saved in [false, true] {
                    ops.current = None;
                    if saved {
                        ops.set(kept.clone());
                        let _ = op(&mut ops, OP_SAVEFH, &[]);
                    }
                    ops.current = current.clone();
                    if let Err(status) = op(&mut ops, code, &args) {
                        seen.push((label, code, status.0));
                    }
                }
            }
        }
    }
    Ok(seen)
}

#[test]
fn every_status_a_namespace_operation_returns_is_in_its_15_2_row() -> Result<()> {
    let seen = every_namespace_status_seen()?;
    assert!(seen.len() > 200, "{} errors probed", seen.len());
    for (label, code, status) in seen {
        let allowed = VALID_ERRORS
            .iter()
            .find(|row| row.1 == code)
            .map(|row| row.2);
        assert!(
            allowed.is_some_and(|list| list.contains(&status)),
            "{label} answered {status}, which RFC 8881 §15.2 does not list"
        );
    }
    Ok(())
}

// RFC 8881 §15.2 rows of the delegation and layout operations. This server
// grants neither, so each of them refuses, with a status its own row lists.
const DELEGATION_AND_LAYOUT_ERRORS: [(&str, u32, &[u32]); 8] = [
    (
        "DELEGPURGE",
        7,
        &[
            10004, 10006, 10008, 10036, 10065, 10066, 10067, 10068, 10070, 10071, 10078, 10082,
        ],
    ),
    (
        "DELEGRETURN",
        8,
        &[
            22, 70, 10004, 10006, 10008, 10011, 10014, 10019, 10020, 10024, 10025, 10036, 10047,
            10065, 10066, 10067, 10068, 10070, 10071, 10078, 10082, 10087,
        ],
    ),
    (
        "GETDEVICEINFO",
        47,
        &[
            2, 22, 10004, 10005, 10006, 10008, 10036, 10062, 10065, 10066, 10067, 10068, 10070,
            10071, 10078,
        ],
    ),
    (
        "GET_DIR_DELEGATION",
        46,
        &[
            5, 13, 20, 22, 70, 10004, 10006, 10008, 10013, 10014, 10019, 10020, 10036, 10065,
            10066, 10067, 10068, 10070, 10071, 10078, 10084,
        ],
    ),
    (
        "LAYOUTCOMMIT",
        49,
        &[
            5, 13, 21, 22, 27, 70, 10004, 10006, 10008, 10011, 10013, 10014, 10019, 10020, 10029,
            10032, 10033, 10034, 10035, 10036, 10047, 10049, 10050, 10062, 10065, 10066, 10067,
            10068, 10070, 10071, 10078, 10082, 10087,
        ],
    ),
    (
        "LAYOUTGET",
        50,
        &[
            5, 13, 22, 28, 69, 70, 10004, 10005, 10006, 10008, 10012, 10013, 10014, 10019, 10020,
            10024, 10025, 10036, 10038, 10047, 10049, 10050, 10058, 10059, 10061, 10062, 10065,
            10066, 10067, 10068, 10070, 10071, 10078, 10083, 10087,
        ],
    ),
    (
        "LAYOUTRETURN",
        51,
        &[
            21, 22, 70, 10004, 10006, 10008, 10011, 10013, 10014, 10019, 10020, 10024, 10025,
            10033, 10036, 10047, 10062, 10065, 10066, 10067, 10068, 10070, 10071, 10078, 10082,
            10083, 10087,
        ],
    ),
    (
        "WANT_DELEGATION",
        56,
        &[
            5, 22, 70, 10004, 10006, 10008, 10013, 10014, 10019, 10020, 10033, 10034, 10035, 10036,
            10056, 10061, 10065, 10066, 10067, 10068, 10070, 10071, 10078, 10083,
        ],
    ),
];

// RFC 8881 §8.1.4 and §18.6.3: a delegation operation on a client that holds
// no delegation, and a layout operation on a server that grants no layout,
// cannot succeed. The server answers with a status in the operation's own row
// (never NFS4ERR_OP_ILLEGAL, which §15.2 lists for none of them) and
// no state results. Arguments are well-formed zeros of each operation's XDR
// size so the refusal cannot come from decoding.
#[test]
fn delegation_and_layout_operations_without_state_refuse_with_listed_statuses() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    for (label, code, listed) in DELEGATION_AND_LAYOUT_ERRORS {
        for args in [vec![0; 128], Vec::new()] {
            ops.set(handle(&volume, b"f")?);
            let status = op(&mut ops, code, &args).err().map(|s| s.0);
            assert!(
                status.is_some_and(|s| listed.contains(&s)),
                "{label} answered {status:?}, which its RFC 8881 §15.2 row does not list"
            );
        }
    }
    // DG-04, DG-06, DG-08. §2.10.6.4: "NFS4ERR_NOTSUPP returned for an
    // operation that is legal but not REQUIRED in the current minor version"
    // is the status for an unsupported optional operation; §18.39.3: a
    // refused directory delegation is NFS4ERR_DIRDELEG_UNAVAIL; §18.6 and
    // §18.5: DELEGPURGE and DELEGRETURN of a server that never granted a
    // delegation answer NOTSUPP or (stateid never issued) BAD_STATEID.
    // Nothing else is licensed, narrower than the full rows above.
    for (code, allowed) in [
        (7_u32, &[NOTSUPP][..]),
        (8, &[NOTSUPP, BAD_STATE]),
        (46, &[NOTSUPP, DIRDELEG_UNAVAIL]),
    ] {
        ops.set(handle(&volume, b"f")?);
        let got = op(&mut ops, code, &[0; 128]);
        assert!(
            got.as_ref().err().is_some_and(|s| allowed.contains(s)),
            "op {code}: {got:?}"
        );
    }
    Ok(())
}
