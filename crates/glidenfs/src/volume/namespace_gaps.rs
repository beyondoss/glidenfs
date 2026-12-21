//! Independent dispatcher tests for the gap rows of `verify/audit/namespace.md`.
//! Every expectation is derived from the RFC 8881 text cited at the test,
//! never from what the code returns.
#![allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    reason = "test tables on small known sizes"
)]
use super::*;
use crate::status::{ACCESS, ATTRNOTSUPP, INVAL, PERM, SAME};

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
// §18.16.3: OPEN4_CREATE UNCHECKED4/GUARDED4 take createattrs with the same
// rule; the new file's time_modify is the client's value, and OPEN4resok's
// attrset (§18.16.2) names time_modify_set, as CREATE's does.
#[test]
fn create_applies_client_set_times() -> Result<()> {
    const T: i64 = 1_000_000_000;
    // (OPEN4_CREATE rather than CREATE, attribute bit, atime rather than mtime)
    for (open, bit, access) in [(false, 22, false), (false, 16, true), (true, 22, false)] {
        let tree = Tree::new()?;
        let volume = Volume::new(&tree.0)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        let (reply, name) = if open {
            (
                open_create(&mut ops, b"f", &[0, 1 << bit], &client_time(T))?,
                "f",
            )
        } else {
            (
                create_dir(&mut ops, b"d", &[0, 1 << bit], &client_time(T))?,
                "d",
            )
        };
        let mut x = Input(&reply);
        if open {
            // OPEN4resok: the stateid, then change_info4 and rflags (§18.16.2).
            x.take(16)?;
            x.word()?;
            x.quad()?;
            x.quad()?;
            x.word()?;
        } else {
            // change_info4 (bool + 2 quads).
            x.word()?;
            x.quad()?;
            x.quad()?;
        }
        // The reply's attrset reports what was applied (§18.4.2, §18.16.2).
        assert_eq!(x.word()?, 2, "attrset bitmap length, open {open}");
        assert_eq!(
            (x.word()?, x.word()?),
            (0, 1 << bit),
            "attrset, open {open}"
        );
        let m = std::fs::metadata(tree.0.join(name))?;
        let got = if access { m.atime() } else { m.mtime() };
        assert_eq!(got, T, "open {open}, bit {bit}");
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
    // NA-07: ids beyond the defined set (up to 127) are not supported either.
    for n in 0..=127_u32 {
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

pub(super) fn getfh(ops: &mut Files<'_>) -> Result<Vec<u8>> {
    let reply = op(ops, 10, &[])?;
    Ok(Input(&reply).opaque(usize::MAX)?.to_vec())
}
