//! Independent dispatcher tests for the gap rows of `verify/audit/namespace.md`.
//! Every expectation is derived from the RFC 8881 text cited at the test,
//! never from what the code returns.
#![allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    reason = "test tables on small known sizes"
)]
use super::*;
use crate::status::{ACCESS, ATTRNOTSUPP, INVAL, NOTSUPP, PERM, SAME};

pub(super) struct Tree(pub(super) std::path::PathBuf);
impl Tree {
    fn new() -> Result<Self> {
        let p = std::env::temp_dir().join(format!(
            "glidenfs-nsgap-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&p)?;
        Ok(Self(p))
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) fn op(ops: &mut Files<'_>, code: u32, args: &[u8]) -> Result<Vec<u8>> {
    let mut out = Output::default();
    ops.operation(code, &mut Input(args), &mut out, Budget::UNLIMITED)?;
    Ok(out.0)
}
pub(super) fn name(n: &[u8]) -> Result<Vec<u8>> {
    let mut w = Output::default();
    w.opaque(n)?;
    Ok(w.0)
}
// CREATE4args: type, name, createattrs (bitmap4 + attrlist4).
pub(super) fn create_dir(
    ops: &mut Files<'_>,
    n: &[u8],
    bitmap: &[u32],
    attrs: &[u8],
) -> Result<Vec<u8>> {
    let mut a = Output::default();
    a.word(2);
    a.opaque(n)?;
    a.word(u32::try_from(bitmap.len()).map_err(|_| INVAL)?);
    a.words(bitmap);
    a.opaque(attrs)?;
    op(ops, 6, &a.0)
}
// Attribute 54 (time_modify_set) is bit 22 of word 1; SET_TO_CLIENT_TIME4 is 1.
fn client_time(sec: i64) -> Vec<u8> {
    let mut t = Output::default();
    t.word(1);
    t.quad(u64::try_from(sec).unwrap_or(0));
    t.word(0);
    t.0
}

// RFC 8881 §18.4.3: createattrs "may include any writable attribute valid for
// the object type"; Table 5 lists time_access_set and time_modify_set as
// writable (W). The reply's attrset reports what was applied.
#[test]
fn create_applies_client_set_times() -> Result<()> {
    const T: i64 = 1_000_000_000;
    for (bit, access) in [(22, false), (16, true)] {
        let tree = Tree::new()?;
        let volume = Volume::new(&tree.0)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        let reply = create_dir(&mut ops, b"d", &[0, 1 << bit], &client_time(T))?;
        // change_info4 (bool + 2 quads), then attrset bitmap4.
        let mut x = Input(&reply);
        x.word()?;
        x.quad()?;
        x.quad()?;
        assert_eq!(x.word()?, 2);
        assert_eq!((x.word()?, x.word()?), (0, 1 << bit), "attrset");
        let m = std::fs::metadata(tree.0.join("d"))?;
        let got = if access { m.atime() } else { m.mtime() };
        assert_eq!(got, T);
    }
    Ok(())
}

// OPEN4_CREATE UNCHECKED4 of `name` with createattrs, as the dispatcher decodes it.
fn open_create(ops: &mut Files<'_>, name: &[u8], bitmap: &[u32], attrs: &[u8]) -> Result<Vec<u8>> {
    let mut a = Output::default();
    a.words(&[0, 1, 0]); // seqid, share_access READ, share_deny NONE
    a.quad(0);
    a.opaque(b"owner")?;
    a.words(&[1, 0]); // OPEN4_CREATE, UNCHECKED4
    a.word(u32::try_from(bitmap.len()).map_err(|_| INVAL)?);
    a.words(bitmap);
    a.opaque(attrs)?;
    a.word(0); // CLAIM_NULL
    a.opaque(name)?;
    let mut out = Output::default();
    ops.reclaimed()?;
    ops.open(&mut Input(&a.0), &mut out, Budget::UNLIMITED)?;
    Ok(out.0)
}

// RFC 8881 §18.16.3: OPEN4_CREATE UNCHECKED4/GUARDED4 take createattrs with the
// same rule; the new file's time_modify is the client's value. §18.16.2
// (OPEN4resok): attrset "indicates which attributes were" set, so it names
// time_modify_set, as CREATE's does.
#[test]
fn open_create_applies_client_set_times() -> Result<()> {
    const T: i64 = 1_000_000_000;
    let tree = Tree::new()?;
    let volume = Volume::new(&tree.0)?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    let reply = open_create(&mut ops, b"f", &[0, 1 << 22], &client_time(T))?;
    assert_eq!(std::fs::metadata(tree.0.join("f"))?.mtime(), T);
    let mut x = Input(&reply);
    x.take(16)?; // stateid
    x.word()?;
    x.quad()?;
    x.quad()?; // change_info4
    x.word()?; // rflags
    assert_eq!(x.word()?, 2, "attrset bitmap length");
    assert_eq!((x.word()?, x.word()?), (0, 1 << 22), "attrset");
    Ok(())
}

// RFC 8881 §18.16.3: createattrs may carry owner (attribute 36). The server
// does not transfer ownership (ARCHITECTURE.md "Whose files are these"): the
// new file belongs to the caller, so naming another user is NFS4ERR_PERM
// (15.2 lists PERM for OPEN) before the file is published, and naming the
// caller's own id is applied.
#[test]
fn open_create_naming_another_owner_is_perm_and_publishes_nothing() -> Result<()> {
    let tree = Tree::new()?;
    let mine = std::fs::metadata(&tree.0)?.uid();
    let attr = |uid: u32| -> Result<Vec<u8>> {
        let mut v = Output::default();
        v.opaque(uid.to_string().as_bytes())?;
        Ok(v.0)
    };
    let volume = Volume::new(&tree.0)?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    let other = open_create(&mut ops, b"f", &[0, 1 << 4], &attr(mine.wrapping_add(1))?);
    assert_eq!(other.err(), Some(PERM));
    assert!(!tree.0.join("f").try_exists()?);
    ops.set(Handle::Real(volume.root.clone()));
    open_create(&mut ops, b"f", &[0, 1 << 4], &attr(mine)?)?;
    assert_eq!(std::fs::metadata(tree.0.join("f"))?.uid(), mine);
    Ok(())
}

// A real mount point inside the export. `/dev/shm` is a tmpfs mount on every
// Linux; the export is `/dev`, so no privilege is needed to create one.
fn dev_with_a_mount() -> Result<Volume> {
    let mount = std::fs::read_to_string("/proc/self/mountinfo")?;
    assert!(
        mount
            .lines()
            .any(|l| l.split(' ').nth(4) == Some("/dev/shm")),
        "environment lacks a /dev/shm mount"
    );
    Ok(Volume::new(Path::new("/dev"))?)
}

// RFC 8881 §15.2: LOOKUP, REMOVE and READDIR have no NFS4ERR_XDEV. GlideNFS
// never crosses a mount point in an export (docs: ARCHITECTURE.md), and says
// so with a listed status, ACCESS.
#[test]
fn a_mount_point_in_the_export_is_refused_with_a_listed_status() -> Result<()> {
    let volume = dev_with_a_mount()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    assert_eq!(op(&mut ops, 15, &name(b"shm")?).err(), Some(ACCESS));
    ops.set(Handle::Real(volume.root.clone()));
    assert_eq!(op(&mut ops, 28, &name(b"shm")?).err(), Some(ACCESS));
    Ok(())
}

pub(super) fn readdir(ops: &mut Files<'_>, words: &[u32]) -> Result<Vec<u8>> {
    let mut a = Output::default();
    a.quad(0);
    a.quad(0);
    a.words(&[1 << 20, 1 << 20, words.len() as u32]);
    a.words(words);
    op(ops, 26, &a.0)
}

// RFC 8881 §18.23.3: "Instead of returning an error for the entire READDIR
// operation, the server can instead return the attribute rdattr_error ... If
// the client does not request the attribute, the server has no choice but to
// return failure for the entire READDIR operation."
#[test]
fn readdir_reports_a_failed_entry_in_rdattr_error_only_when_asked() -> Result<()> {
    let volume = dev_with_a_mount()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    // Without rdattr_error: the whole READDIR fails.
    assert!(readdir(&mut ops, &[1 << 1]).is_err());
    // With it: the entry "shm" carries only rdattr_error.
    let reply = readdir(&mut ops, &[(1 << 11) | (1 << 1)])?;
    let mut x = Input(&reply);
    x.quad()?;
    let mut found = false;
    while x.word()? == 1 {
        x.quad()?;
        let entry = x.opaque(usize::MAX)?.to_vec();
        let n = x.word()?;
        let bits: Vec<u32> = (0..n).map(|_| x.word()).collect::<Result<_>>()?;
        let list = x.opaque(usize::MAX)?;
        if entry == b"shm" {
            assert_eq!(bits, [1 << 11]);
            assert_eq!(list, 13_u32.to_be_bytes());
            found = true;
        }
    }
    assert!(found, "entry shm is listed with its error");
    Ok(())
}

// RFC 8881 §14 / §15.1.7 and the per-operation text: a zero-length component is
// NFS4ERR_INVAL (§18.13.3, §18.25.3), a component over the server's maxname is
// NAMETOOLONG (§15.1.7.3), and a valid string the file system cannot use as a
// name is BADNAME (§15.1.7.2): "." and ".." (§18.9.4, §18.26.4) and, as the
// path separator and terminator of the backing file system, "/" and NUL.
// The same table applies to every operation that takes a component4.
#[test]
fn component_name_validity_table_holds_for_every_name_operation() -> Result<()> {
    let long = vec![b'a'; 256];
    let table: [(&[u8], u32); 6] = [
        (b"", 22),
        (b".", 10041),
        (b"..", 10041),
        (b"a/b", 10041),
        (b"a\0b", 10041),
        (&long, 63),
    ];
    let tree = Tree::new()?;
    std::fs::write(tree.0.join("src"), b"x")?;
    let volume = Volume::new(&tree.0)?;
    let root = Handle::Real(volume.root.clone());
    let src = Handle::Real(volume.open_child(&volume.root, b"src")?);
    for (bad, want) in table {
        let mut ops = volume.compound(ClientId(1));
        let at_root = |ops: &mut Files<'_>| ops.set(root.clone());
        let mut both = Output::default();
        both.opaque(b"src")?;
        both.opaque(bad)?;
        let mut rename_old = Output::default();
        rename_old.opaque(bad)?;
        rename_old.opaque(b"ok")?;
        let mut create = Output::default();
        create.word(2);
        create.opaque(bad)?;
        create.words(&[0, 0]);
        at_root(&mut ops);
        assert_eq!(
            op(&mut ops, 15, &name(bad)?).err(),
            Some(Status(want)),
            "LOOKUP {bad:?}"
        );
        at_root(&mut ops);
        assert_eq!(
            op(&mut ops, 28, &name(bad)?).err(),
            Some(Status(want)),
            "REMOVE {bad:?}"
        );
        at_root(&mut ops);
        assert_eq!(
            op(&mut ops, 33, &name(bad)?).err(),
            Some(Status(want)),
            "SECINFO {bad:?}"
        );
        at_root(&mut ops);
        assert_eq!(
            op(&mut ops, 6, &create.0).err(),
            Some(Status(want)),
            "CREATE {bad:?}"
        );
        at_root(&mut ops);
        assert_eq!(
            op(&mut ops, 29, &rename_old.0).err(),
            Some(Status(want)),
            "RENAME old {bad:?}"
        );
        // RENAME newname, with a valid oldname, from root to root.
        ops.saved = Some((root.clone(), None));
        at_root(&mut ops);
        assert_eq!(
            op(&mut ops, 29, &both.0).err(),
            Some(Status(want)),
            "RENAME new {bad:?}"
        );
        // LINK newname: saved is the source file, current the directory.
        ops.saved = Some((src.clone(), None));
        at_root(&mut ops);
        assert_eq!(
            op(&mut ops, 11, &name(bad)?).err(),
            Some(Status(want)),
            "LINK {bad:?}"
        );
    }
    // Nothing was created or removed by any refused request.
    assert_eq!(std::fs::read_dir(&tree.0)?.count(), 1);
    Ok(())
}

// RFC 8881 §5.6/§5.7 Tables 4 and 5, column Acc. W is write-only (SETATTR may
// set, GETATTR may not retrieve); RW is read/write; everything else is R.
const WRITE_ONLY: [u32; 6] = [48, 54, 63, 70, 72, 74];
const READ_WRITE: [u32; 14] = [4, 12, 14, 25, 32, 33, 36, 37, 46, 49, 50, 58, 59, 73];
// REQUIRED attributes (§5.6 Table 4, including suppattr_exclcreat 75): every
// server MUST support them.
const REQUIRED: [u32; 14] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 19, 75];

pub(super) fn bitmap_of(n: u32) -> Vec<u32> {
    let mut words = vec![0; (n / 32 + 1) as usize];
    words[(n / 32) as usize] = 1 << (n % 32);
    words
}
pub(super) fn mask_args(n: u32, value: &[u8]) -> Result<Vec<u8>> {
    let words = bitmap_of(n);
    let mut a = Output::default();
    a.word(words.len() as u32);
    a.words(&words);
    a.opaque(value)?;
    Ok(a.0)
}
// GETATTR of one attribute: (bits in the reply bitmap, attribute data).
pub(super) fn getattr_one(ops: &mut Files<'_>, n: u32) -> Result<(Vec<u32>, Vec<u8>)> {
    let words = bitmap_of(n);
    let mut a = Output::default();
    a.word(words.len() as u32);
    a.words(&words);
    let reply = op(ops, 9, &a.0)?;
    let mut x = Input(&reply);
    let count = x.word()?;
    let mut bits = Vec::new();
    for w in 0..count {
        let word = x.word()?;
        bits.extend((0..32).filter(|b| word & (1 << b) != 0).map(|b| w * 32 + b));
    }
    Ok((bits, x.opaque(usize::MAX)?.to_vec()))
}

// The attribute table: every id against GETATTR, SETATTR, VERIFY and NVERIFY,
// with the expected status derived from the RFC's access column and the
// server's own supported_attrs.
#[test]
fn attribute_table_against_getattr_setattr_verify_and_nverify() -> Result<()> {
    let tree = Tree::new()?;
    std::fs::write(tree.0.join("f"), b"x")?;
    let volume = Volume::new(&tree.0)?;
    let mut ops = volume.compound(ClientId(1));
    let file = Handle::Real(volume.open_child(&volume.root, b"f")?);
    ops.set(file.clone());
    let (_, list) = getattr_one(&mut ops, 0)?;
    let mut x = Input(&list);
    let count = x.word()?;
    let mut supported = Vec::new();
    for w in 0..count {
        let word = x.word()?;
        supported.extend((0..32).filter(|b| word & (1 << b) != 0).map(|b| w * 32 + b));
    }
    for n in REQUIRED {
        assert!(
            supported.contains(&n),
            "REQUIRED attribute {n} is advertised"
        );
    }
    for n in 0..=80_u32 {
        let write_only = WRITE_ONLY.contains(&n);
        let writable = write_only || READ_WRITE.contains(&n);
        let has = supported.contains(&n);
        // GETATTR: supported and readable -> returned; otherwise omitted, OK.
        ops.set(file.clone());
        // A write-only id is "not retrievable" (Table 4 legend); the RFC does
        // not say whether GETATTR fails or omits it, so either is accepted,
        // but the value must never be returned.
        let (bits, data) = match getattr_one(&mut ops, n) {
            Err(e) if write_only => {
                assert_eq!(e, INVAL, "GETATTR write-only {n}");
                (vec![], vec![])
            }
            other => other?,
        };
        let expect = if has && !write_only { vec![n] } else { vec![] };
        assert_eq!(bits, expect, "GETATTR {n}");
        // SETATTR with a read-only id: INVAL; an unsupported writable id:
        // ATTRNOTSUPP (§18.30.4).
        let mut set = Output::default();
        set.0.extend_from_slice(&[0; 16]);
        set.0.extend_from_slice(&mask_args(n, &[])?);
        ops.set(file.clone());
        let got = op(&mut ops, 34, &set.0).err();
        if !writable && n <= 76 {
            assert_eq!(got, Some(INVAL), "SETATTR read-only {n}");
        } else if !has && n != 74 {
            // 74 (mode_set_masked) decodes a body first: masked_mode_validity_precedes_support.
            assert_eq!(got, Some(ATTRNOTSUPP), "SETATTR unsupported {n}");
        }
        // VERIFY / NVERIFY (§18.15.4, §18.31.4): rdattr_error and set-only ids
        // are INVAL; an unsupported attribute is ATTRNOTSUPP; a supported one
        // compares by value, so its own GETATTR value is SAME / matches.
        for (code, same) in [(37, Ok::<(), Status>(())), (17, Err(SAME))] {
            ops.set(file.clone());
            let got = op(&mut ops, code, &mask_args(n, &data)?).map(drop);
            let want = if n == 11 || write_only {
                Err(INVAL)
            } else if !has {
                Err(ATTRNOTSUPP)
            } else {
                same
            };
            // Filesystem-wide counters (files_*, space_*) move with other
            // processes' activity on the same filesystem; only their
            // comparison outcome may differ, never the error class.
            let volatile = matches!(n, 21..=23 | 42..=44) && has;
            if volatile {
                let mismatch = Status(if code == 37 { 10027 } else { 0 });
                assert!(
                    got.is_ok() || got == Err(mismatch) || got == Err(SAME),
                    "op {code} attribute {n}: {got:?}"
                );
            } else {
                assert_eq!(got, want, "op {code} attribute {n}");
            }
        }
    }
    Ok(())
}

// NB-10, a documented server policy (ARCHITECTURE.md): a directory mode without
// owner r-x is refused with ACCESS by CREATE and SETATTR, because the startup
// scans and the catalog traverse every directory as the server's own user.
// ACCESS is in both operations' error lists (RFC 8881 §15.2).
#[test]
fn a_directory_mode_without_owner_read_and_search_is_refused_with_access() -> Result<()> {
    let tree = Tree::new()?;
    let volume = Volume::new(&tree.0)?;
    let mut ops = volume.compound(ClientId(1));
    for (mode, ok) in [
        (0o000_u32, false),
        (0o300, false),
        (0o100, false),
        (0o400, false),
        (0o500, true),
        (0o700, true),
    ] {
        let value = mode.to_be_bytes();
        ops.set(Handle::Real(volume.root.clone()));
        let made = create_dir(&mut ops, b"m", &[0, 1 << 1], &value).map(drop);
        assert_eq!(made.err(), (!ok).then_some(ACCESS), "CREATE mode {mode:o}");
        std::fs::create_dir_all(tree.0.join("m"))?;
        let dir = Handle::Real(volume.open_child(&volume.root, b"m")?);
        ops.set(dir);
        let mut set = Output::default();
        set.0.extend_from_slice(&[0; 16]);
        set.0.extend_from_slice(&mask_args(33, &value)?);
        let changed = op(&mut ops, 34, &set.0).map(drop);
        assert_eq!(
            changed.err(),
            (!ok).then_some(ACCESS),
            "SETATTR mode {mode:o}"
        );
        std::fs::set_permissions(
            tree.0.join("m"),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )?;
        std::fs::remove_dir(tree.0.join("m"))?;
    }
    Ok(())
}

// NB-3 (documented limit): LINK of a symlink is NFS4ERR_NOTSUPP. linkat through
// the pinned descriptor would follow the link and AT_EMPTY_PATH needs
// CAP_DAC_READ_SEARCH, which the server does not hold and will not be given.
#[test]
fn link_of_a_symlink_is_not_supported_and_makes_no_name() -> Result<()> {
    let tree = Tree::new()?;
    std::os::unix::fs::symlink("target", tree.0.join("s"))?;
    let volume = Volume::new(&tree.0)?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.open_child(&volume.root, b"s")?));
    op(&mut ops, 32, &[])?;
    ops.set(Handle::Real(volume.root.clone()));
    assert_eq!(op(&mut ops, 11, &name(b"s2")?).err(), Some(NOTSUPP));
    assert!(!tree.0.join("s2").exists() && std::fs::symlink_metadata(tree.0.join("s2")).is_err());
    Ok(())
}

pub(super) fn fixture() -> Result<(Tree, Volume)> {
    let tree = Tree::new()?;
    std::fs::write(tree.0.join("f"), b"x")?;
    std::fs::create_dir(tree.0.join("d"))?;
    std::fs::create_dir(tree.0.join("d/sub"))?;
    std::os::unix::fs::symlink("f", tree.0.join("l"))?;
    fs::mknodat(
        fs::CWD,
        tree.0.join("p"),
        fs::FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )?;
    let volume = Volume::new(&tree.0)?;
    Ok((tree, volume))
}
pub(super) fn handle(volume: &Volume, n: &[u8]) -> Result<Handle> {
    Ok(Handle::Real(volume.open_child(&volume.root, n)?))
}
pub(super) fn status_of(r: Result<Vec<u8>>) -> Option<u32> {
    r.err().map(|s| s.0)
}

// RFC 8881 §15.1.2.5: NFS4ERR_NOFILEHANDLE when the operation needs a current
// (or saved) filehandle and none is set. One request per operation, each with
// well-formed arguments, so the error cannot come from decoding.
#[test]
fn every_operation_needing_a_current_filehandle_reports_nofilehandle() -> Result<()> {
    let (_t, volume) = fixture()?;
    let attrs = {
        let mut a = Output::default();
        a.words(&[1, 1 << 1]);
        a
    };
    let verify = mask_args(1, &1_u32.to_be_bytes())?;
    let mut create = Output::default();
    create.word(2);
    create.opaque(b"n")?;
    create.words(&[0, 0]);
    let mut readdir = Output::default();
    readdir.quad(0);
    readdir.quad(0);
    readdir.words(&[4096, 4096, 0]);
    let mut setattr = Output::default();
    setattr.0.extend_from_slice(&[0; 16]);
    setattr
        .0
        .extend_from_slice(&mask_args(33, &0o600_u32.to_be_bytes())?);
    let mut rename = Output::default();
    rename.opaque(b"a")?;
    rename.opaque(b"b")?;
    let table: [(&str, u32, Vec<u8>); 15] = [
        ("GETFH", 10, vec![]),
        ("LOOKUP", 15, name(b"f")?),
        ("LOOKUPP", 16, vec![]),
        ("GETATTR", 9, attrs.0.clone()),
        ("VERIFY", 37, verify.clone()),
        ("NVERIFY", 17, verify),
        ("READDIR", 26, readdir.0),
        ("READLINK", 27, vec![]),
        ("ACCESS", 3, 1_u32.to_be_bytes().to_vec()),
        ("CREATE", 6, create.0),
        ("REMOVE", 28, name(b"f")?),
        ("SETATTR", 34, setattr.0),
        ("SAVEFH", 32, vec![]),
        ("RESTOREFH", 31, vec![]),
        ("RENAME", 29, rename.0),
    ];
    for (label, code, args) in table {
        let mut ops = volume.compound(ClientId(1));
        assert_eq!(status_of(op(&mut ops, code, &args)), Some(10020), "{label}");
    }
    // LINK needs both: neither set, then only the saved one.
    let mut ops = volume.compound(ClientId(1));
    assert_eq!(
        status_of(op(&mut ops, 11, &name(b"x")?)),
        Some(10020),
        "LINK"
    );
    ops.saved = Some((handle(&volume, b"f")?, None));
    assert_eq!(
        status_of(op(&mut ops, 11, &name(b"x")?)),
        Some(10020),
        "LINK saved only"
    );
    Ok(())
}

// §18.28.3 SAVEFH saves the current filehandle and stateid, replacing any
// previous one; §18.27.3 RESTOREFH restores both; §18.19.3, §18.20.3, §18.21.3
// say PUTFH, PUTPUBFH and PUTROOTFH clear the current stateid, and LOOKUP,
// LOOKUPP and CREATE set a new current filehandle with no stateid (§16.2.3.1.2).
#[test]
fn savefh_restorefh_carry_the_stateid_and_namespace_operations_clear_it() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    let f = handle(&volume, b"f")?;
    let d = handle(&volume, b"d")?;
    let (first, second) = (StateId::new([0; 4], 1)?, StateId::new([0; 4], 2)?);
    ops.set(f.clone());
    ops.state = Some(first);
    op(&mut ops, 32, &[])?;
    ops.set(d.clone());
    assert!(ops.state.is_none());
    ops.state = Some(second);
    op(&mut ops, 32, &[])?; // overwrites the first save
    assert!(
        matches!(&ops.saved, Some((Handle::Real(n), Some(_))) if matches!(&d, Handle::Real(m) if Arc::ptr_eq(n, m)))
    );
    ops.set(f.clone());
    op(&mut ops, 31, &[])?;
    assert!(
        matches!(&ops.current, Some(Handle::Real(n)) if matches!(&d, Handle::Real(m) if Arc::ptr_eq(n, m)))
    );
    assert_eq!(
        ops.state.map(|s| s.other),
        Some(second.other),
        "RESTOREFH restores the saved stateid"
    );
    let putfh = {
        let mut w = Output::default();
        w.opaque(&volume.pseudo)?;
        w.0
    };
    let mut create = Output::default();
    create.word(2);
    create.opaque(b"made")?;
    create.words(&[0, 0]);
    for (label, code, args, from) in [
        ("PUTFH", 22, putfh, d.clone()),
        ("PUTROOTFH", 24, vec![], d.clone()),
        ("PUTPUBFH", 23, vec![], d.clone()),
        ("LOOKUP", 15, name(b"sub")?, d.clone()),
        ("LOOKUPP", 16, vec![], d.clone()),
        ("CREATE", 6, create.0, d.clone()),
    ] {
        ops.set(from);
        ops.state = Some(first);
        op(&mut ops, code, &args)?;
        assert!(ops.state.is_none(), "{label} clears the current stateid");
    }
    Ok(())
}

// XDR: nfs_fh4 is opaque<NFS4_FHSIZE = 128>; 129 bytes is malformed (§4.2 / XDR).
#[test]
fn a_filehandle_over_128_bytes_is_badxdr() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    assert_eq!(status_of(op(&mut ops, 22, &name(&[7; 129])?)), Some(10036));
    assert_eq!(status_of(op(&mut ops, 22, &name(&[7; 128])?)), Some(10001));
    Ok(())
}

// The pseudo-root: LOOKUP of anything but v000 is NOENT (§18.13.3), CREATE and
// REMOVE are ROFS (§15.2), READDIR lists v000 with a cookie above 2 (§18.23.3)
// and an all-zero verifier is accepted for cookie 0; ACCESS answers and never
// grants more than requested (§18.1.3).
#[test]
fn the_pseudo_root_is_read_only_and_lists_only_v000() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Pseudo);
    assert_eq!(status_of(op(&mut ops, 15, &name(b"f")?)), Some(2));
    assert_eq!(status_of(op(&mut ops, 15, &name(b"d")?)), Some(2));
    let mut create = Output::default();
    create.word(2);
    create.opaque(b"n")?;
    create.words(&[0, 0]);
    assert_eq!(status_of(op(&mut ops, 6, &create.0)), Some(30));
    assert_eq!(status_of(op(&mut ops, 28, &name(b"v000")?)), Some(30));
    let reply = readdir(&mut ops, &[])?;
    let mut x = Input(&reply);
    assert_eq!(x.quad()?, 0, "verifier of the pseudo-root");
    assert_eq!(x.word()?, 1);
    let cookie = x.quad()?;
    assert!(cookie >= 3, "cookie {cookie}");
    assert_eq!(x.opaque(usize::MAX)?, b"v000");
    assert_eq!((x.word()?, x.word()?), (0, 0), "no attributes requested");
    assert_eq!((x.word()?, x.word()?), (0, 1), "end of list, eof");
    for mask in 0..64_u32 {
        let reply = op(&mut ops, 3, &mask.to_be_bytes())?;
        let mut x = Input(&reply);
        let (supported, access) = (x.word()?, x.word()?);
        assert_eq!(supported & !mask, 0, "pseudo supported {mask:#x}");
        assert_eq!(access & !supported, 0, "pseudo access {mask:#x}");
    }
    Ok(())
}

// §18.1.3: "supported" and "access" never carry bits outside the request, and
// access is a subset of supported; §18.1.4: DELETE is not supported on a
// non-directory. Every object type, every 6-bit request.
#[test]
fn access_replies_are_subsets_of_the_request_for_every_object_type() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    for object in [&b"f"[..], b"d", b"l", b"p"] {
        for mask in 0..64_u32 {
            ops.set(handle(&volume, object)?);
            let reply = op(&mut ops, 3, &mask.to_be_bytes())?;
            let mut x = Input(&reply);
            let (supported, access) = (x.word()?, x.word()?);
            assert_eq!(supported & !mask, 0, "{object:?} supported {mask:#x}");
            assert_eq!(access & !supported, 0, "{object:?} access {mask:#x}");
            if object != b"d" {
                assert_eq!(supported & 0x10, 0, "{object:?} DELETE is for directories");
            }
        }
    }
    Ok(())
}

// §15.2 and §18.4.3, §18.23.3, §18.24.3, §18.25.3: error statuses and the
// "current filehandle retains its value" clauses.
#[test]
fn namespace_errors_and_retained_filehandles() -> Result<()> {
    let (t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    let mut create = Output::default();
    create.word(2);
    create.opaque(b"n")?;
    create.words(&[0, 0]);
    // CREATE under a non-directory (§18.4.3): NOTDIR.
    ops.set(handle(&volume, b"f")?);
    assert_eq!(
        status_of(op(&mut ops, 6, &create.0)),
        Some(20),
        "CREATE in a file"
    );
    // REMOVE and READDIR under a non-directory: NOTDIR.
    ops.set(handle(&volume, b"f")?);
    assert_eq!(
        status_of(op(&mut ops, 28, &name(b"x")?)),
        Some(20),
        "REMOVE in a file"
    );
    ops.set(handle(&volume, b"f")?);
    assert_eq!(
        status_of(readdir(&mut ops, &[])),
        Some(20),
        "READDIR of a file"
    );
    // REMOVE of an absent name: NOENT; the current handle is kept on success.
    let dir = handle(&volume, b"d")?;
    ops.set(dir.clone());
    assert_eq!(status_of(op(&mut ops, 28, &name(b"absent")?)), Some(2));
    ops.set(dir.clone());
    std::fs::write(t.0.join("d/gone"), b"")?;
    op(&mut ops, 28, &name(b"gone")?)?;
    assert!(
        matches!((&ops.current, &dir), (Some(Handle::Real(a)), Handle::Real(b)) if Arc::ptr_eq(a, b))
    );
    // READDIR retains the current filehandle; dircount 0 means "no hint".
    let before = ops.current.clone();
    readdir(&mut ops, &[])?;
    assert!(
        matches!((&ops.current, &before), (Some(Handle::Real(a)), Some(Handle::Real(b))) if Arc::ptr_eq(a, b))
    );
    // READLINK retains it too.
    ops.set(handle(&volume, b"l")?);
    let link = ops.current.clone();
    op(&mut ops, 27, &[])?;
    assert!(
        matches!((&ops.current, &link), (Some(Handle::Real(a)), Some(Handle::Real(b))) if Arc::ptr_eq(a, b))
    );
    // size in createattrs on a directory is invalid for the type (§18.4.3).
    ops.set(Handle::Real(volume.root.clone()));
    let mut sized = Output::default();
    sized.word(2);
    sized.opaque(b"sized")?;
    sized.words(&[1, 1 << 4]);
    sized.opaque(&0_u64.to_be_bytes())?;
    assert_eq!(status_of(op(&mut ops, 6, &sized.0)), Some(22));
    assert!(!t.0.join("sized").exists());
    // RENAME of a directory into its own subtree: INVAL.
    ops.set(Handle::Real(volume.root.clone()));
    op(&mut ops, 32, &[])?;
    ops.set(handle(&volume, b"d")?);
    let mut rename = Output::default();
    rename.opaque(b"d")?;
    rename.opaque(b"inside")?;
    assert_eq!(
        status_of(op(&mut ops, 29, &rename.0)),
        Some(22),
        "RENAME into itself"
    );
    // GET_DIR_DELEGATION is not offered (§18.39 lets a server say NOTSUPP).
    ops.set(Handle::Real(volume.root.clone()));
    assert!(op(&mut ops, 46, &[0; 24]).is_err());
    Ok(())
}

pub(super) fn getfh(ops: &mut Files<'_>) -> Result<Vec<u8>> {
    let reply = op(ops, 10, &[])?;
    Ok(Input(&reply).opaque(usize::MAX)?.to_vec())
}

// §4.2.2 and §15.1.2.7: a filehandle for a deleted object is STALE, including
// a directory removed by REMOVE and a saved handle used after its object was
// removed later in the same COMPOUND.
#[test]
fn a_removed_object_is_stale_for_a_fresh_and_a_saved_filehandle() -> Result<()> {
    let (t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    // A removed directory.
    ops.set(Handle::Real(volume.root.clone()));
    op(&mut ops, 15, &name(b"d")?)?;
    let id = getfh(&mut ops)?;
    ops.set(Handle::Real(volume.open_child(&volume.root, b"d")?));
    ops.current = Some(Handle::Real(volume.open_child(&volume.root, b"d")?));
    std::fs::remove_dir(t.0.join("d/sub"))?;
    ops.set(Handle::Real(volume.root.clone()));
    op(&mut ops, 28, &name(b"d")?)?;
    assert_eq!(
        status_of(op(&mut ops, 22, &name(&id)?)),
        Some(70),
        "PUTFH of a removed directory"
    );
    // A saved file removed later in the compound: its next use is STALE.
    ops.set(handle(&volume, b"f")?);
    op(&mut ops, 32, &[])?;
    ops.set(Handle::Real(volume.root.clone()));
    op(&mut ops, 28, &name(b"f")?)?;
    // STALE is in RESTOREFH's own error list (§15.2); it must not hand the
    // dead object to the next operation.
    assert_eq!(
        status_of(op(&mut ops, 31, &[])),
        Some(70),
        "RESTOREFH of a removed file"
    );
    Ok(())
}

// §18.9.4: LINK of an object with no remaining names cannot succeed; the
// handle is STALE (§15.1.2.7), and no name appears.
#[test]
fn link_of_an_unlinked_object_is_stale() -> Result<()> {
    let (t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    let file = handle(&volume, b"f")?;
    ops.set(file);
    op(&mut ops, 32, &[])?;
    std::fs::remove_file(t.0.join("f"))?;
    ops.set(Handle::Real(volume.root.clone()));
    assert_eq!(status_of(op(&mut ops, 11, &name(b"again")?)), Some(70));
    assert!(!t.0.join("again").exists());
    Ok(())
}

// §5.8.2.23: mounted_on_fileid of a file system root is the fileid of the
// directory it is mounted on, and the export root is mounted on the
// pseudo-fs; the reply of the pseudo-fs directory's own fileid (§5.8.2.7)
// is the expected value. Everywhere else it equals fileid.
#[test]
fn mounted_on_fileid_of_the_export_root_is_the_pseudo_fs_directory_fileid() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Pseudo);
    let (_, pseudo_fileid) = getattr_one(&mut ops, 20)?;
    ops.set(Handle::Real(volume.root.clone()));
    let (_, mounted_on) = getattr_one(&mut ops, 55)?;
    assert_eq!(mounted_on, pseudo_fileid, "export root");
    for object in [&b"f"[..], b"d", b"l", b"p"] {
        ops.set(handle(&volume, object)?);
        assert_eq!(
            getattr_one(&mut ops, 55)?.1,
            getattr_one(&mut ops, 20)?.1,
            "{object:?}"
        );
    }
    Ok(())
}

// §5.8.1.13: the filehandle attribute equals GETFH for the same object.
#[test]
fn the_filehandle_attribute_equals_getfh_for_every_object_type() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    for object in [&b"f"[..], b"d", b"l", b"p"] {
        ops.set(handle(&volume, object)?);
        let (bits, data) = getattr_one(&mut ops, 19)?;
        assert_eq!(bits, [19]);
        assert_eq!(
            Input(&data).opaque(usize::MAX)?,
            getfh(&mut ops)?,
            "{object:?}"
        );
    }
    ops.set(Handle::Pseudo);
    let (_, data) = getattr_one(&mut ops, 19)?;
    assert_eq!(
        Input(&data).opaque(usize::MAX)?,
        getfh(&mut ops)?,
        "pseudo-root"
    );
    Ok(())
}

// §18.13.4: LOOKUP does not follow symlinks; the handle is the link itself
// (type NF4LNK = 5), and READLINK returns its text.
#[test]
fn lookup_of_a_symlink_names_the_link_not_its_target() -> Result<()> {
    let (_t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    op(&mut ops, 15, &name(b"l")?)?;
    let (_, kind) = getattr_one(&mut ops, 1)?;
    assert_eq!(kind, 5_u32.to_be_bytes());
    assert_eq!(Input(&op(&mut ops, 27, &[])?).opaque(usize::MAX)?, b"f");
    Ok(())
}

// §18.23.3: "cookie values of zero, 1, and 2 SHOULD NOT be returned", and a
// dircount of zero is "no hint": the page is bounded by maxcount alone.
#[test]
fn readdir_cookies_start_above_two_and_dircount_zero_is_no_hint() -> Result<()> {
    let tree = Tree::new()?;
    for i in 0..20 {
        std::fs::write(tree.0.join(format!("n{i}")), b"")?;
    }
    let volume = Volume::new(&tree.0)?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    let mut a = Output::default();
    a.quad(0);
    a.quad(0);
    a.words(&[0, 1 << 20, 0]);
    let reply = op(&mut ops, 26, &a.0)?;
    let mut x = Input(&reply);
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

// §6.2.4: set-ID bits are never granted; a request for them is not an error
// and the reply's attrset names mode as set, while the file shows no set-ID.
// §18.30.3: the stateid "MAY be zero" when size is not set, so a bogus one is
// ignored for a mode-only SETATTR.
#[test]
fn setattr_mode_never_grants_set_id_and_ignores_the_stateid_without_size() -> Result<()> {
    let (t, volume) = fixture()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(handle(&volume, b"f")?);
    let mut set = Output::default();
    set.0.extend_from_slice(&[0xee; 16]);
    set.0
        .extend_from_slice(&mask_args(33, &0o6755_u32.to_be_bytes())?);
    let reply = op(&mut ops, 34, &set.0)?;
    let mut x = Input(&reply);
    assert_eq!(
        (x.word()?, x.word()?, x.word()?),
        (2, 0, 1 << 1),
        "attrset names mode"
    );
    assert_eq!(std::fs::metadata(t.0.join("f"))?.mode() & 0o7000, 0);
    Ok(())
}
