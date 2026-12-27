//! Namespace and filehandle rows through COMPOUND (RFC 8881 §4, §18).
use super::*;
use crate::status::{BAD_XDR as BADXDR, BADHANDLE, NO_FH};

// RFC 8881 §18.45.3: "If SECINFO_STYLE4_PARENT is specified and there is no
// parent directory, SECINFO_NO_NAME MUST return NFS4ERR_NOENT." and "On
// success, the current filehandle is consumed ... that operation will fail
// with the status NFS4ERR_NOFILEHANDLE." (PARENT of a subdirectory succeeds.)
#[test]
fn sn_01_secinfo_no_name_parent_of_a_subdirectory_consumes_the_handle() -> Result<()> {
    let f = Fixture::new()?;
    fs::create_dir(f.root.join("d"))?;
    let mut p = f.caller(true)?;
    let mut secinfo = Output::default();
    secinfo.words(&[52, 1]); // SECINFO_NO_NAME, SECINFO_STYLE4_PARENT
    let reply = f.expect(&mut p, b"d", &secinfo, 0, "SECINFO_NO_NAME")?;
    assert!(Input(&reply.body).word()? >= 1, "no flavors offered");
    let mut getfh = Output::default();
    getfh.word(10);
    let reply = f.at_all(&mut p, Place::Child(b"d"), &[&secinfo, &getfh])?;
    assert_eq!(reply.status, NO_FH.0, "GETFH after SECINFO_NO_NAME");
    Ok(())
}

// RFC 8881 4.2.1 and 4.2.2: a filehandle is opaque up to NFS4_FHSIZE (128)
// bytes, and "a server ... MUST return NFS4ERR_BADHANDLE" for one it did not
// issue. This server issues 16-byte handles and takes an 8-byte one (inode and
// generation, from its own client), so every other length up to 128 is
// BADHANDLE. XDR: nfs_fh4 is opaque<128>, so
// 129 bytes is malformed (BADXDR, 15.1.1.1), whatever its content. A handle
// the server issued is accepted.
#[test]
fn putfh_rejects_impossible_handle_lengths() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    let mut getfh = Output::default();
    getfh.word(10);
    let pseudo = Input(&f.at(&mut p, Place::Pseudo, &getfh)?.body)
        .opaque(128)?
        .to_vec();
    let root = f.handle_of(&mut p, b"")?;
    let mut noop = Output::default();
    noop.word(10); // GETFH: any operation that needs the filehandle
    for len in [0, 3, 7, 9, 12, 15, 17, 128] {
        let got = f.at(&mut p, Place::Handle(&vec![0; len]), &noop)?.status;
        assert_eq!(got, BADHANDLE.0, "length {len}");
    }
    assert_eq!(
        f.at(&mut p, Place::Handle(&[7; 129]), &noop)?.status,
        BADXDR.0,
        "length 129"
    );
    for issued in [&pseudo, &root] {
        let got = f.at(&mut p, Place::Handle(issued), &noop)?.status;
        assert_eq!(got, 0, "an issued handle");
    }
    Ok(())
}

use crate::status::{INVAL, NOENT, NOTDIR, NOTSUPP, ROFS, STALE};

/// A file `f`, a directory `d` holding `sub`, a symlink `l` to `f` and a FIFO
/// `p`: one object of each type a name operation meets.
pub(super) fn typed_tree(f: &Fixture) -> Result<()> {
    fs::write(f.root.join("f"), b"x")?;
    fs::create_dir_all(f.root.join("d/sub"))?;
    std::os::unix::fs::symlink("f", f.root.join("l"))?;
    let status = std::process::Command::new("mkfifo")
        .arg(f.root.join("p"))
        .status()?;
    assert!(status.success(), "mkfifo");
    Ok(())
}

/// One operation: its opcode, then `args` already XDR-encoded.
pub(super) fn raw(code: u32, args: &[u8]) -> Output {
    let mut a = Output::default();
    a.word(code);
    a.0.extend_from_slice(args);
    a
}

/// `name` as an XDR opaque.
pub(super) fn opaque_bytes(name: &[u8]) -> Result<Vec<u8>> {
    let mut a = Output::default();
    a.opaque(name)?;
    Ok(a.0)
}

/// The (supported, access) words of an ACCESS reply.
fn access_pair(reply: &Reply) -> Result<(u32, u32)> {
    assert_eq!(reply.status, 0, "ACCESS");
    match reply.words()[..] {
        [supported, access] => Ok((supported, access)),
        _ => Err(BADXDR),
    }
}

pub(super) fn named(code: u32, name: &[u8]) -> Result<Output> {
    let mut a = Output::default();
    a.word(code);
    a.opaque(name)?;
    Ok(a)
}

/// GETATTR of the attributes in `bitmap` (two words).
pub(super) fn getattr_bits(bitmap: [u32; 2]) -> Output {
    let mut a = Output::default();
    a.words(&[OP_GETATTR, 2, bitmap[0], bitmap[1]]);
    a
}

/// READDIR from cookie 0 with no attributes requested.
pub(super) fn readdir_all(dircount: u32, maxcount: u32) -> Output {
    let mut a = Output::default();
    a.word(26);
    a.quad(0);
    a.quad(0);
    a.words(&[dircount, maxcount, 0]);
    a
}

/// The attribute values of a GETATTR result inside `Reply::results`, then
/// the reader positioned after it.
pub(super) fn attrs_of<'a>(x: &mut Input<'a>) -> Result<&'a [u8]> {
    x.word()?; // opcode
    assert_eq!(x.word()?, 0, "GETATTR status");
    let words = x.word()?;
    for _ in 0..words {
        x.word()?;
    }
    Ok(x.opaque(1 << 16)?)
}

// RFC 8881 §15.1.2.5: "NFS4ERR_NOFILEHANDLE: The logical current or saved
// filehandle value is required by the current operation and is not set." One
// COMPOUND per operation with no filehandle set and well-formed arguments, so
// the error cannot come from decoding; LINK needs both handles, so it also
// runs with only the saved one (SECINFO_NO_NAME consumes the current handle,
// RFC 8881 §18.45.3).
#[test]
fn ns_every_operation_needing_a_current_filehandle_reports_nofilehandle() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    let mask = |attr: u32| -> Vec<u8> {
        let mut m = Output::default();
        m.words(&[1, 1 << attr, 4, 1]);
        m.0
    };
    let mut create = Output::default();
    create.word(2);
    create.opaque(b"n")?;
    create.words(&[0, 0]);
    let mut setattr = vec![0; 16];
    let mut mode = Output::default();
    mode.words(&[2, 0, 1 << 1, 4, 0o600]);
    setattr.extend_from_slice(&mode.0);
    let mut rename = Output::default();
    rename.opaque(b"a")?;
    rename.opaque(b"b")?;
    let mut readdir = Output::default();
    readdir.quad(0);
    readdir.quad(0);
    readdir.words(&[4096, 4096, 0]);
    let table: [(&str, u32, Vec<u8>); 15] = [
        ("GETFH", 10, vec![]),
        ("LOOKUP", 15, opaque_bytes(b"f")?),
        ("LOOKUPP", 16, vec![]),
        ("GETATTR", 9, vec![0, 0, 0, 1, 0, 0, 0, 2]),
        ("VERIFY", 37, mask(1)),
        ("NVERIFY", 17, mask(1)),
        ("READDIR", 26, readdir.0),
        ("READLINK", 27, vec![]),
        ("ACCESS", 3, 1_u32.to_be_bytes().to_vec()),
        ("CREATE", 6, create.0),
        ("REMOVE", 28, opaque_bytes(b"f")?),
        ("SETATTR", 34, setattr),
        ("SAVEFH", 32, vec![]),
        ("RESTOREFH", 31, vec![]),
        ("RENAME", 29, rename.0),
    ];
    for (label, code, args) in table {
        let reply = f.at(&mut p, Place::Nothing, &raw(code, &args))?;
        assert_eq!(reply.status, NO_FH.0, "{label}");
    }
    let link = named(11, b"x")?;
    let reply = f.at(&mut p, Place::Nothing, &link)?;
    assert_eq!(reply.status, NO_FH.0, "LINK, no handle");
    let mut secinfo = Output::default();
    secinfo.words(&[52, 0]); // SECINFO_STYLE4_CURRENT_FH
    let savefh = raw(32, &[]);
    let reply = f.at_all(&mut p, Place::Child(b"f"), &[&savefh, &secinfo, &link])?;
    assert_eq!(reply.status, NO_FH.0, "LINK, saved handle only");
    Ok(())
}

// RFC 8881 §18.13.3 (LOOKUP of a name the directory does not hold is
// NFS4ERR_NOENT), §15.2 (CREATE and REMOVE answer NFS4ERR_ROFS on a read-only
// file system), §18.23.3 (READDIR: "cookie values of zero, 1, and 2 SHOULD NOT
// be returned"; an all-zero verifier is accepted for cookie 0) and §18.1.3
// (ACCESS "supported" and "access" never carry bits outside the request): the
// pseudo-root lists only v000.
#[test]
fn ns_the_pseudo_root_is_read_only_and_lists_only_v000() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    for name in [&b"f"[..], b"d"] {
        let got = f.at(&mut p, Place::Pseudo, &named(15, name)?)?.status;
        assert_eq!(got, NOENT.0, "LOOKUP {name:?}");
    }
    let mut create = Output::default();
    create.words(&[6, 2]);
    create.opaque(b"n")?;
    create.words(&[0, 0]);
    assert_eq!(
        f.at(&mut p, Place::Pseudo, &create)?.status,
        ROFS.0,
        "CREATE"
    );
    let got = f.at(&mut p, Place::Pseudo, &named(28, b"v000")?)?.status;
    assert_eq!(got, ROFS.0, "REMOVE");
    let reply = f.at(&mut p, Place::Pseudo, &readdir_all(0, 4096))?;
    assert_eq!(reply.status, 0, "READDIR");
    let mut x = Input(&reply.body);
    assert_eq!(x.quad()?, 0, "verifier of the pseudo-root");
    assert_eq!(x.word()?, 1);
    let cookie = x.quad()?;
    assert!(cookie >= 3, "cookie {cookie}");
    assert_eq!(x.opaque(usize::MAX)?, b"v000");
    assert_eq!((x.word()?, x.word()?), (0, 0), "no attributes requested");
    assert_eq!((x.word()?, x.word()?), (0, 1), "end of list, eof");
    for mask in 0..64_u32 {
        let reply = f.at(&mut p, Place::Pseudo, &raw(3, &mask.to_be_bytes()))?;
        let (supported, access) = access_pair(&reply)?;
        assert_eq!(supported & !mask, 0, "pseudo supported {mask:#x}");
        assert_eq!(access & !supported, 0, "pseudo access {mask:#x}");
    }
    Ok(())
}

// RFC 8881 §18.1.3: "supported" and "access" never carry bits outside the
// request, and access is a subset of supported; §18.1.4: ACCESS4_DELETE is
// meaningful for a directory only, so no other type supports it. Every object
// type, every 6-bit request.
#[test]
fn ns_access_replies_are_subsets_of_the_request_for_every_object_type() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    for object in [&b"f"[..], b"d", b"l", b"p"] {
        for mask in 0..64_u32 {
            let reply = f.on(&mut p, object, &raw(3, &mask.to_be_bytes()))?;
            let (supported, access) = access_pair(&reply)?;
            assert_eq!(supported & !mask, 0, "{object:?} supported {mask:#x}");
            assert_eq!(access & !supported, 0, "{object:?} access {mask:#x}");
            if object != b"d" {
                assert_eq!(supported & 0x10, 0, "{object:?} DELETE is for directories");
            }
        }
    }
    Ok(())
}

// RFC 8881 §18.13.4: LOOKUP does not follow a symbolic link; the filehandle
// is the link itself (type NF4LNK = 5, §5.8.1.2), and READLINK returns its
// text (§18.24.3).
#[test]
fn ns_lookup_of_a_symlink_names_the_link_not_its_target() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    let reply = f.at_all(
        &mut p,
        Place::Child(b"l"),
        &[&getattr_bits([1 << 1, 0]), &raw(27, &[])],
    )?;
    assert_eq!(reply.status, 0);
    let mut x = Input(&reply.results);
    assert_eq!(attrs_of(&mut x)?, 5_u32.to_be_bytes(), "type");
    assert_eq!((x.word()?, x.word()?), (27, 0), "READLINK");
    assert_eq!(x.opaque(usize::MAX)?, b"f");
    Ok(())
}

// RFC 8881 §5.8.1.13: "The filehandle attribute ... the filehandle of the
// object"; it is the value GETFH returns for the same object. Every object
// type and the pseudo-root.
#[test]
fn ns_the_filehandle_attribute_equals_getfh_for_every_object_type() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    let places = [
        (Place::Child(b"f"), "f"),
        (Place::Child(b"d"), "d"),
        (Place::Child(b"l"), "l"),
        (Place::Child(b"p"), "p"),
        (Place::Pseudo, "pseudo-root"),
    ];
    for (place, label) in places {
        let reply = f.at_all(&mut p, place, &[&getattr_bits([1 << 19, 0]), &raw(10, &[])])?;
        assert_eq!(reply.status, 0, "{label}");
        let mut x = Input(&reply.results);
        let attr = attrs_of(&mut x)?.to_vec();
        assert_eq!((x.word()?, x.word()?), (10, 0), "GETFH");
        assert_eq!(
            Input(&attr).opaque(usize::MAX)?,
            x.opaque(usize::MAX)?,
            "{label}"
        );
    }
    Ok(())
}

// RFC 8881 §5.8.2.23: mounted_on_fileid of a file system root is "the fileid
// of the directory on which the file system is mounted", and the export is
// mounted on the pseudo-fs, whose directory has its own fileid (§5.8.1.7);
// everywhere else it equals fileid.
#[test]
fn ns_mounted_on_fileid_of_the_export_root_is_the_pseudo_fs_directory_fileid() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    let fileid = getattr_bits([1 << 20, 0]);
    let mounted_on = getattr_bits([0, 1 << 23]);
    let one = |f: &Fixture, p: &mut Peer, at: Place<'_>, op: &Output| -> Result<Vec<u8>> {
        let reply = f.at(p, at, op)?;
        assert_eq!(reply.status, 0);
        let mut x = Input(&reply.results);
        Ok(attrs_of(&mut x)?.to_vec())
    };
    let pseudo = one(&f, &mut p, Place::Pseudo, &fileid)?;
    assert_eq!(
        one(&f, &mut p, Place::Root, &mounted_on)?,
        pseudo,
        "export root"
    );
    for object in [&b"f"[..], b"d", b"l", b"p"] {
        assert_eq!(
            one(&f, &mut p, Place::Child(object), &mounted_on)?,
            one(&f, &mut p, Place::Child(object), &fileid)?,
            "{object:?}"
        );
    }
    Ok(())
}

// RFC 8881 §18.9.3: "The LINK operation creates an additional newname for the
// file represented by the saved filehandle, as set by the SAVEFH operation,
// in the directory represented by the current filehandle." The saved
// filehandle of a symbolic link represents the link, so the new name is that
// link: it is not followed, whether or not its target exists (tar and cp -a
// make such names).
#[test]
fn ns_link_of_a_symlink_names_the_link_itself() -> Result<()> {
    use std::os::unix::fs::{MetadataExt, symlink};
    let f = Fixture::new()?;
    std::fs::write(f.root.join("there"), b"x")?;
    let mut p = f.caller(true)?;
    for (link, target) in [("dangling", "nowhere"), ("live", "there")] {
        symlink(target, f.root.join(link))?;
        let name = format!("{link}2");
        let ops = [
            raw(32, &[]),
            raw(24, &[]),
            raw(15, &[0, 0, 0, 4, 0x76, 0x30, 0x30, 0x30]),
            named(11, name.as_bytes())?,
        ];
        let at = Place::Child(link.as_bytes());
        let reply = f.at_all(&mut p, at, &ops.iter().collect::<Vec<_>>())?;
        assert_eq!(reply.status, 0, "{link}");
        let made = std::fs::symlink_metadata(f.root.join(&name))?;
        let source = std::fs::symlink_metadata(f.root.join(link))?;
        assert!(made.is_symlink(), "{link}");
        assert_eq!((made.ino(), made.nlink()), (source.ino(), 2), "{link}");
        assert_eq!(std::fs::read_link(f.root.join(&name))?.as_os_str(), target);
    }
    assert_eq!(std::fs::metadata(f.root.join("there"))?.nlink(), 1);
    Ok(())
}

// RFC 8881 §18.23.3: "cookie values of zero, 1, and 2 SHOULD NOT be returned"
// and "a dircount of zero is no hint": the page is bounded by maxcount alone,
// so 20 entries arrive in one page with eof.
#[test]
fn ns_readdir_cookies_start_above_two_and_dircount_zero_is_no_hint() -> Result<()> {
    let f = Fixture::new()?;
    for i in 0..20 {
        fs::write(f.root.join(format!("n{i}")), b"")?;
    }
    let mut p = f.caller_sized(true, 8192, 60_000)?;
    let reply = f.at(&mut p, Place::Root, &readdir_all(0, 50_000))?;
    assert_eq!(reply.status, 0);
    let mut x = Input(&reply.body);
    x.quad()?;
    let mut seen = 0;
    while x.word()? == 1 {
        assert!(x.quad()? >= 3);
        x.opaque(usize::MAX)?;
        assert_eq!((x.word()?, x.word()?), (0, 0));
        seen += 1;
    }
    assert_eq!((seen, x.word()?), (20, 1), "all entries in one page, eof");
    Ok(())
}

/// PUTROOTFH, LOOKUP v000: the export root as the current filehandle.
pub(super) fn to_export_root() -> Result<[Output; 2]> {
    Ok([raw(24, &[]), named(15, b"v000")?])
}

/// A COMPOUND of GETFH, an operation, GETFH: the second GETFH is the
/// first's result byte for byte, so the operation kept the current filehandle.
pub(super) fn assert_keeps_the_handle(
    f: &Fixture,
    p: &mut Peer,
    at: &[u8],
    op: &Output,
    label: &str,
) -> Result<()> {
    let getfh = raw(10, &[]);
    let reply = f.at_all(p, Place::Child(at), &[&getfh, op, &getfh])?;
    assert_eq!(reply.status, 0, "{label}");
    let mut x = Input(&reply.results);
    assert_eq!((x.word()?, x.word()?), (10, 0), "{label}: first GETFH");
    let fh = x.opaque(128)?;
    let tail = reply
        .results
        .len()
        .checked_sub(8 + 4 + fh.len())
        .ok_or(BADXDR)?;
    let mut last = Input(reply.results.get(tail..).ok_or(BADXDR)?);
    assert_eq!(
        (last.word()?, last.word()?),
        (10, 0),
        "{label}: second GETFH"
    );
    assert_eq!(
        last.opaque(128)?,
        fh,
        "{label} keeps the current filehandle"
    );
    Ok(())
}

// RFC 8881 §18.4.3 (CREATE: "NFS4ERR_NOTDIR: The current filehandle is not a
// directory"), §18.25.3 (REMOVE) and §18.23.3 (READDIR) the same; §18.25.3:
// removing an absent name is NFS4ERR_NOENT; §18.25.3 and §18.23.3 and
// §18.24.3: on success "the current filehandle retains its value" (REMOVE,
// READDIR, READLINK); §18.4.3: an attribute that is invalid for the type
// ("size" of a directory) is NFS4ERR_INVAL and makes nothing; §18.26.3:
// RENAME of a directory into its own subtree is NFS4ERR_INVAL.
#[test]
fn ns_namespace_errors_and_retained_filehandles() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    let mut create = Output::default();
    create.words(&[6, 2]);
    create.opaque(b"n")?;
    create.words(&[0, 0]);
    let in_a_file = [
        ("CREATE", create),
        ("REMOVE", named(28, b"x")?),
        ("READDIR", readdir_all(0, 4096)),
    ];
    for (label, op) in &in_a_file {
        let got = f.on(&mut p, b"f", op)?.status;
        assert_eq!(got, NOTDIR.0, "{label} in a file");
    }
    assert_eq!(f.on(&mut p, b"d", &named(28, b"absent")?)?.status, NOENT.0);
    fs::write(f.root.join("d/gone"), b"")?;
    for (label, op, place) in [
        ("REMOVE", named(28, b"gone")?, b"d"),
        ("READDIR", readdir_all(0, 4096), b"d"),
        ("READLINK", raw(27, &[]), b"l"),
    ] {
        assert_keeps_the_handle(&f, &mut p, place, &op, label)?;
    }
    assert!(!f.root.join("d/gone").exists());
    let mut sized = Output::default();
    sized.words(&[6, 2]);
    sized.opaque(b"sized")?;
    sized.words(&[1, 1 << 4]);
    sized.opaque(&0_u64.to_be_bytes())?;
    assert_eq!(
        f.on(&mut p, b"", &sized)?.status,
        INVAL.0,
        "size on a directory"
    );
    assert!(!f.root.join("sized").exists());
    let mut rename = Output::default();
    rename.word(29);
    rename.opaque(b"d")?;
    rename.opaque(b"inside")?;
    let lookup_d = named(15, b"d")?;
    let reply = f.at_all(&mut p, Place::Root, &[&raw(32, &[]), &lookup_d, &rename])?;
    assert_eq!(reply.status, INVAL.0, "RENAME into itself");
    // §18.39: GET_DIR_DELEGATION is optional, and a server that offers none
    // says so with NFS4ERR_NOTSUPP (§15.2).
    let got = f.on(&mut p, b"", &raw(46, &[0; 24]))?.status;
    assert_eq!(got, NOTSUPP.0, "GET_DIR_DELEGATION");
    Ok(())
}

// RFC 8881 §4.2.2 and §15.1.2.7: a filehandle for a deleted object is
// NFS4ERR_STALE, including a directory removed by REMOVE, and a saved handle
// used after its object was removed later in the same COMPOUND (STALE is in
// RESTOREFH's error list, §15.2). NF-10.
#[test]
fn ns_a_removed_object_is_stale_for_a_fresh_and_a_saved_filehandle() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    fs::remove_dir(f.root.join("d/sub"))?;
    let dir = f.handle_of(&mut p, b"d")?;
    f.expect(&mut p, b"", &named(28, b"d")?, 0, "REMOVE d")?;
    let got = f.at(&mut p, Place::Handle(&dir), &raw(10, &[]))?.status;
    assert_eq!(got, STALE.0, "PUTFH of a removed directory");
    let [to_root, v000] = to_export_root()?;
    let ops = [raw(32, &[]), to_root, v000, named(28, b"f")?, raw(31, &[])];
    let reply = f.at_all(&mut p, Place::Child(b"f"), &ops.iter().collect::<Vec<_>>())?;
    assert_eq!(reply.status, STALE.0, "RESTOREFH of a removed file");
    Ok(())
}

// RFC 8881 §18.9.3: LINK adds a name for "the object identified by the saved
// filehandle"; an object with no remaining names is gone, so the saved handle
// is NFS4ERR_STALE (§15.1.2.7) and no name appears.
#[test]
fn ns_link_of_an_unlinked_object_is_stale() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    let [to_root, v000] = to_export_root()?;
    let ops = [
        raw(32, &[]),
        to_root,
        v000,
        named(28, b"f")?,
        named(11, b"again")?,
    ];
    let reply = f.at_all(&mut p, Place::Child(b"f"), &ops.iter().collect::<Vec<_>>())?;
    assert_eq!(reply.status, STALE.0);
    assert!(!f.root.join("again").exists());
    Ok(())
}

// RFC 8881 §6.2.4 defines MODE4_SUID and MODE4_SGID: a SETATTR for them is
// honoured, the reply's attrset names mode as set and the file shows both
// bits. §18.30.3: the stateid "MAY be zero" when size is not set, so a bogus
// one is ignored for a mode-only SETATTR.
#[test]
fn ns_setattr_mode_grants_set_id_and_ignores_the_stateid_without_size() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    let mut set = Output::default();
    set.word(34);
    set.words(&[0xeeee_eeee; 4]);
    set.words(&[2, 0, 1 << 1, 4, 0o6755]);
    let reply = f.on(&mut p, b"f", &set)?;
    assert_eq!(reply.status, 0);
    assert_eq!(reply.words(), [2, 0, 1 << 1], "attrset names mode");
    let mode = std::os::unix::fs::MetadataExt::mode(&fs::metadata(f.root.join("f"))?);
    assert_eq!(mode & 0o7000, 0o6000);
    Ok(())
}

// RFC 8881 §10.8.1: a client keeps its cache of a directory when
// change_info4.before is the change attribute it holds, and what it looked up
// belongs to a value only when GETATTR gave that value before and after. A read
// that runs beside a RENAME cannot know which names it saw, so it has a value
// of its own (§5.8.1.4): never one reported with the old names, and none above
// change_info4.after. The read here runs after the names moved.
#[test]
fn a_rename_read_while_it_runs_reports_the_change_it_started_from() -> Result<()> {
    let f = std::sync::Arc::new(Fixture::new()?);
    fs::write(f.root.join("item"), b"")?;
    let (mut p, mut observer) = (f.caller(true)?, f.caller(true)?);
    let read = |f: &Fixture, p: &mut Peer| change_of(&f.at(p, Place::Root, &getattr_change())?);
    let finds = |f: &Fixture, p: &mut Peer, name: &[u8]| -> Result<u32> {
        let mut lookup = Output::default();
        lookup.word(15); // LOOKUP
        lookup.opaque(name)?;
        Ok(f.at(p, Place::Root, &lookup)?.status)
    };
    let before = read(&f, &mut p)?;
    let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
    let (server, saw) = (std::sync::Arc::clone(&f), std::sync::Arc::clone(&seen));
    let _armed = crate::seam::arm_during_rename(move || {
        let mut look = || -> Result<_> {
            let opened = read(&server, &mut observer)?;
            let moved = finds(&server, &mut observer, b"moved")?;
            let item = finds(&server, &mut observer, b"item")?;
            Ok((opened, [moved, item], read(&server, &mut observer)?))
        };
        if let (Ok(mut saw), Ok(look)) = (saw.lock(), look()) {
            *saw = Some(look);
        }
    });
    let mut save = Output::default();
    save.word(32); // SAVEFH
    let mut rename = Output::default();
    rename.word(29);
    rename.opaque(b"item")?;
    rename.opaque(b"moved")?;
    let reply = f.at_all(&mut p, Place::Root, &[&save, &rename])?;
    assert_eq!(reply.status, 0, "RENAME");
    // RENAME's opcode and status, then source_cinfo's atomic, before, after.
    let mut x = Input(&reply.body);
    x.take(12)?;
    assert_eq!(x.quad()?, before, "change_info4.before");
    let after = x.quad()?;
    let saw = seen.lock().ok().and_then(|mut s| s.take());
    let (opened, names, closed) = saw.ok_or(crate::status::SERVERFAULT)?;
    assert_eq!(names, [0, NOENT.0], "moved is found and item is not");
    assert!(before <= opened && opened <= closed && closed <= after);
    assert!(
        opened != closed || opened != before,
        "one change value, two directory contents"
    );
    assert!(before < after);
    let now = read(&f, &mut p)?;
    assert_eq!(now, after, "the directory once the reply is out");
    Ok(())
}
