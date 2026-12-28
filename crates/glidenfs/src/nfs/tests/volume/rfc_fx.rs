//! RFC 8881 rows of `verify/audit/namespace.md` that no test checked from the
//! RFC's text (lane FX). Each expectation is the quoted sentence; where the RFC
//! allows several answers the test accepts exactly those.
use super::namespace::{attrs_of, getattr_bits, named, raw};
use super::*;
use crate::status::{BADNAME, FILE_OPEN, INVAL, NOT_SAME, SAME};
use std::os::unix::ffi::OsStrExt;

const BADCHAR: u32 = 10040;
const OP_LINK: u32 = 11;
const OP_LOOKUP: u32 = 15;
const OP_NVERIFY: u32 = 17;
const OP_PUTROOTFH: u32 = 24;
const OP_REMOVE: u32 = 28;
const OP_RENAME: u32 = 29;
const OP_SAVEFH: u32 = 32;
const OP_VERIFY: u32 = 37;

// NA-12, the OPEN arm: a create whose mode has a bit above 07777 is INVAL and
// makes no file, under UNCHECKED4 and GUARDED4.
//= rfc8881.txt#section-6.2.4
//= type=test
//# A server MUST NOT return bits other than those
//# defined above in a GETATTR or READDIR operation, and it MUST return
//# NFS4ERR_INVAL if bits other than those defined above are set in a
//# SETATTR, CREATE, OPEN, VERIFY, or NVERIFY operation.
#[test]
fn fx_open_create_with_undefined_mode_bits_is_inval_and_makes_nothing() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    for how in [0, 1] {
        for mode in [0x1000, 0x8000_0000, 0x1000 | 0o644] {
            // OPEN4_CREATE, `how`, createattrs {mode}, CLAIM_NULL.
            let tail = [1, how, 2, 0, 1 << 1, 4, mode, 0];
            let op = open_named(3, 0, b"owner", &tail, b"new")?;
            let got = f.at(&mut p, Place::Root, &op)?.status;
            assert_eq!(got, INVAL.0, "createmode {how}, mode {mode:#x}");
            assert!(!f.root.join("new").exists(), "mode {mode:#x} made a file");
        }
    }
    Ok(())
}

// NV-07, the variable-length values (supported_attrs, filehandle): the
// object's own value matches, a value with one content byte changed does not.
#[test]
fn fx_verify_compares_supported_attrs_and_filehandle_by_value() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"x")?;
    let mut p = f.caller(true)?;
    for attr in [0_u32, 19] {
        let reply = f.at(&mut p, Place::Child(b"f"), &getattr_bits([1 << attr, 0]))?;
        assert_eq!(reply.status, 0, "GETATTR {attr}");
        let own = attrs_of(&mut Input(&reply.results))?.to_vec();
        // Both values start with a length word; the last content byte is last.
        let mut other = own.clone();
        *other.last_mut().ok_or(BAD_XDR)? ^= 1;
        let mut status = |code: u32, value: &[u8]| -> Result<u32> {
            let mut a = Output::default();
            a.words(&[code, 1, 1 << attr]);
            a.opaque(value)?;
            Ok(f.at(&mut p, Place::Child(b"f"), &a)?.status)
        };
        assert_eq!(status(OP_VERIFY, &own)?, 0, "VERIFY own {attr}");
        //= rfc8881.txt#section-18.31.3
        //= type=test
        //# The VERIFY operation is used to verify that attributes have the value
        //# assumed by the client before proceeding with the following operations
        //# in the COMPOUND request.  If any of the attributes do not match, then
        //# the error NFS4ERR_NOT_SAME must be returned.  The current filehandle
        //# retains its value after successful completion of the operation.
        assert_eq!(
            status(OP_VERIFY, &other)?,
            NOT_SAME.0,
            "VERIFY other {attr}"
        );
        assert_eq!(status(OP_NVERIFY, &other)?, 0, "NVERIFY other {attr}");
        //= rfc8881.txt#section-18.15.3
        //= type=test
        //# If all the attributes match, then the error NFS4ERR_SAME
        //# MUST be returned.
        assert_eq!(status(OP_NVERIFY, &own)?, SAME.0, "NVERIFY own {attr}");
    }
    Ok(())
}

// NC-27, NC-38, NC-54. While a file is open, LINK, RENAME and REMOVE of it
// either happen or are refused FILE_OPEN, and a refusal changes nothing.
//= rfc8881.txt#section-15.1.4.5
//= type=test
//# The operation is not allowed because a file involved in the operation
//# is currently open.  Servers may, but are not required to, disallow
//# linking-to, removing, or renaming open files.
#[test]
fn fx_link_rename_and_remove_of_an_open_file_succeed_or_are_file_open() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"x")?;
    let mut p = f.caller(true)?;
    let open = open_named(1, 0, b"owner", &[0, 0], b"f")?;
    assert_eq!(f.at(&mut p, Place::Root, &open)?.status, 0, "OPEN");
    let save = raw(OP_SAVEFH, &[]);
    let allowed = |got: u32, done: bool, what: &str| {
        assert!(got == 0 || got == FILE_OPEN.0, "{what}: {got}");
        assert_eq!(done, got == 0, "{what} answered {got}");
    };
    let to_export = [raw(OP_PUTROOTFH, &[]), named(OP_LOOKUP, b"v000")?];
    let [root, export] = &to_export;
    let link = named(OP_LINK, b"linked")?;
    let got = f
        .at_all(&mut p, Place::Child(b"f"), &[&save, root, export, &link])?
        .status;
    allowed(got, f.root.join("linked").exists(), "LINK");
    let mut rename = named(OP_RENAME, b"f")?;
    rename.opaque(b"g")?;
    let got = f.at_all(&mut p, Place::Root, &[&save, &rename])?.status;
    allowed(got, f.root.join("g").exists(), "RENAME");
    let name: &[u8] = if got == 0 { b"g" } else { b"f" };
    let got = f.at(&mut p, Place::Root, &named(OP_REMOVE, name)?)?.status;
    let gone = !f.root.join(std::ffi::OsStr::from_bytes(name)).exists();
    allowed(got, gone, "REMOVE");
    Ok(())
}

// NN-03. A valid UTF-8 name the server takes is found by exactly its bytes; one
// it does not take is BADCHAR or BADNAME and makes nothing.
//= rfc8881.txt#section-14.5
//= type=test
//# Where the client-supplied string is valid UTF-8 but contains
//# characters that are not supported by the server as a value for that
//# string (e.g., names containing characters outside of Unicode plane 0
//# on file systems that fail to support such characters despite their
//# presence in the Unicode standard), the server should return
//# NFS4ERR_BADCHAR.
#[test]
fn fx_an_unusual_utf8_name_is_kept_exactly_or_refused_badchar_or_badname() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    let mut taken = 0;
    // A control character, a noncharacter, the last code point, and the two
    // forms of one accented letter, which stay two names.
    for name in ["\u{1}", "\u{fffe}", "\u{10ffff}", "a\u{301}", "\u{e1}"] {
        let mut create = Output::default();
        create.words(&[6, 2]); // CREATE, NF4DIR
        create.opaque(name.as_bytes())?;
        create.words(&[0, 0]);
        let got = f.at(&mut p, Place::Root, &create)?.status;
        if got == 0 {
            taken += 1;
            let found = named(OP_LOOKUP, name.as_bytes())?;
            assert_eq!(f.at(&mut p, Place::Root, &found)?.status, 0, "{name:?}");
        } else {
            assert!([BADCHAR, BADNAME.0].contains(&got), "{name:?}: {got}");
        }
        assert_eq!(f.root.join(name).is_dir(), got == 0, "{name:?}");
        assert_eq!(fs::read_dir(&f.root)?.count(), taken, "{name:?}");
    }
    Ok(())
}
