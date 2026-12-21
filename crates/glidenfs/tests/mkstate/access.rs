//! ACCESS (RFC 8881 §18.1) against real permission bits.
use crate::{
    ops::exec,
    util::{lookup_fh, mkdir},
    wire::{Client, Dec, Enc, Res, fail, nfs},
};
use std::{os::unix::fs::PermissionsExt, path::Path};

const READ: u32 = 0x01;
const LOOKUP: u32 = 0x02;
const MODIFY: u32 = 0x04;
const EXTEND: u32 = 0x08;
const DELETE: u32 = 0x10;
const EXECUTE: u32 = 0x20;
const ALL: u32 = 0x3f;

fn chmod(path: &Path, mode: u32) -> Res<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}

/// ACCESS on `fh` asking for `want`: (status, supported, access).
fn access(c: &mut Client, fh: &[u8], want: u32) -> Res<(u32, u32, u32)> {
    let mut a = Enc::default();
    a.word(want);
    let (status, body) = exec(c, fh, nfs::ACCESS, &a)?;
    if status != nfs::OK {
        return Ok((status, 0, 0));
    }
    let mut d = Dec(&body);
    Ok((status, d.word()?, d.word()?))
}

// RFC 8881 §18.1.3: "ACCESS4_READ Read data from file or read a directory.
// ACCESS4_LOOKUP Look up a name in a directory (no meaning for non-directory
// objects). ACCESS4_MODIFY Rewrite existing file data or modify existing
// directory entries. ACCESS4_EXTEND Write new data or add directory entries to
// a directory. ACCESS4_DELETE Delete an existing directory entry.
// ACCESS4_EXECUTE Execute a regular file (no meaning for a directory)."
// "supported" is the subset of the request the server can evaluate for the
// object, "access" the subset that is allowed. A client that holds the bits
// 0o400 may read but not write or execute, and so on per permission bit.
#[test]
fn a1_a_regular_file_is_evaluated_per_permission_bit() -> Res<()> {
    let mut c = Client::new(2)?;
    let file = c.open(3, 0, b"o", crate::wire::How::Create(b"f"))?;
    let path = c.host_dir().join("f");
    let fh = lookup_fh(&mut c, b"f")?;
    let supported = READ | MODIFY | EXTEND | EXECUTE;
    for (mode, granted) in [
        (0o400, READ),
        (0o200, MODIFY | EXTEND),
        (0o100, EXECUTE),
        (0o600, READ | MODIFY | EXTEND),
        (0o700, supported),
        (0o000, 0),
    ] {
        chmod(&path, mode)?;
        let got = access(&mut c, &fh, ALL)?;
        assert_eq!(got, (nfs::OK, supported, granted), "file mode {mode:o}");
    }
    // Only the asked-for bits are evaluated.
    chmod(&path, 0o700)?;
    assert_eq!(
        access(&mut c, &fh, READ | LOOKUP)?,
        (nfs::OK, READ, READ),
        "LOOKUP means nothing for a file"
    );
    c.close(&file)?;
    Ok(())
}

// RFC 8881 §18.1.3 as above; a directory's search bit gives LOOKUP, and
// ACCESS4_EXECUTE "has no meaning for a directory". Changing a directory's
// entries (MODIFY, EXTEND, DELETE) needs write and search permission (§18.1.3:
// the bits are "the access the server would allow the operation"), so a
// directory that can be written but not searched allows none of them.
#[test]
fn a2_a_directory_is_evaluated_per_permission_bit() -> Res<()> {
    let mut c = Client::new(2)?;
    let fh = mkdir(&mut c, b"d")?;
    let path = c.host_dir().join("d");
    let supported = READ | LOOKUP | MODIFY | EXTEND | DELETE;
    let entries = MODIFY | EXTEND | DELETE;
    for (mode, granted) in [
        (0o500, READ | LOOKUP),
        (0o300, LOOKUP | entries),
        (0o700, supported),
        (0o400, READ),
        (0o200, 0),
        (0o100, LOOKUP),
        (0o000, 0),
    ] {
        chmod(&path, mode)?;
        let got = access(&mut c, &fh, ALL)?;
        assert_eq!(
            got,
            (nfs::OK, supported, granted),
            "directory mode {mode:o}"
        );
    }
    chmod(&path, 0o700)?;
    Ok(())
}

// RFC 8881 §18.1.3: the ACCESS4_* bits are defined for six values; §15.1.1.4
// NFS4ERR_INVAL is "The arguments are invalid". A bit outside the six is
// refused rather than silently ignored.
#[test]
fn a3_an_undefined_access_bit_is_invalid() -> Res<()> {
    let mut c = Client::new(2)?;
    let fh = mkdir(&mut c, b"d")?;
    assert_eq!(access(&mut c, &fh, 0x40)?.0, nfs::INVAL);
    assert_eq!(access(&mut c, &fh, READ | 0x80)?.0, nfs::INVAL);
    Ok(())
}

// RFC 8881 §16.2.3.1.1 and §18.1: the root of the pseudo-filesystem is a
// read-only directory; ACCESS4_READ and ACCESS4_LOOKUP are allowed and
// "supported" covers the directory bits requested.
#[test]
fn a4_the_pseudo_root_allows_only_read_and_lookup() -> Res<()> {
    let mut c = Client::new(2)?;
    let mut ops = Enc::default();
    ops.word(nfs::PUTROOTFH).word(nfs::ACCESS).word(ALL);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTROOTFH)?;
    d.ok(nfs::ACCESS)?;
    let (supported, granted) = (d.word()?, d.word()?);
    if supported != READ | LOOKUP | MODIFY | EXTEND | DELETE || granted != READ | LOOKUP {
        return fail(format!(
            "pseudo root: supported {supported:#x}, access {granted:#x}"
        ));
    }
    Ok(())
}
