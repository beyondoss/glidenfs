//! Name operations through COMPOUND: createattrs, component validity and the
//! export's mount points (RFC 8881 §15.1.7, §18.4, §18.16, §18.23).
use super::namespace::{named, opaque_bytes, raw};
use super::*;
use crate::status::{ACCESS, BADNAME, INVAL, NAMETOOLONG, PERM};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const OP_CREATE: u32 = 6;
const OP_LINK: u32 = 11;
const OP_LOOKUP: u32 = 15;
const OP_READDIR: u32 = 26;
const OP_RENAME: u32 = 29;
const OP_REMOVE: u32 = 28;
const OP_SAVEFH: u32 = 32;
const OP_SECINFO: u32 = 33;
/// RFC 8881 §5.8.1.2: NF4DIR.
const NF4DIR: u32 = 2;
/// Owner (attribute 36) is bit 4 of bitmap word 1.
const OWNER_BIT: u32 = 1 << 4;
/// time_access_set (48) and time_modify_set (54), bits of bitmap word 1.
const TIME_ACCESS_SET: u32 = 16;
const TIME_MODIFY_SET: u32 = 22;
/// RFC 8881 §3.3.2: SET_TO_CLIENT_TIME4.
const SET_TO_CLIENT_TIME: u32 = 1;
const MILLENNIUM: u64 = 1_000_000_000;

/// CREATE of a directory `name` with createattrs `bitmap` and `values`.
pub(super) fn create_dir(name: &[u8], bitmap: &[u32], values: &[u8]) -> Result<Output> {
    let mut a = Output::default();
    a.words(&[OP_CREATE, NF4DIR]);
    a.opaque(name)?;
    a.word(u32::try_from(bitmap.len()).map_err(|_| BAD_XDR)?);
    a.words(bitmap);
    a.opaque(values)?;
    Ok(a)
}

/// OPEN4_CREATE (UNCHECKED4) of `name` with createattrs, share READ.
fn open_create(name: &[u8], bitmap: &[u32], values: &[u8]) -> Result<Output> {
    let mut a = Output::default();
    a.words(&[OP_OPEN, 0, 1, 0]);
    a.quad(0);
    a.opaque(b"owner")?;
    a.words(&[1, 0]); // OPEN4_CREATE, UNCHECKED4
    a.word(u32::try_from(bitmap.len()).map_err(|_| BAD_XDR)?);
    a.words(bitmap);
    a.opaque(values)?;
    a.word(0); // CLAIM_NULL
    a.opaque(name)?;
    Ok(a)
}

/// The attribute data of a SET_TO_CLIENT_TIME4 settime4 at `seconds`.
fn client_time(seconds: u64) -> Vec<u8> {
    let mut t = Output::default();
    t.word(SET_TO_CLIENT_TIME);
    t.quad(seconds);
    t.word(0);
    t.0
}

/// The bitmap4 attrset that follows `skip` bytes of a result body must equal
/// `want`.
fn attrset_after(body: &[u8], skip: usize, want: &[u32]) -> Result<()> {
    let mut x = Input(body.get(skip..).ok_or(BAD_XDR)?);
    let len = x.word()?;
    let got: Vec<u32> = (0..len).map(|_| x.word()).collect::<Result<_>>()?;
    assert_eq!(got, want, "attrset");
    Ok(())
}

// RFC 8881 §18.4.3: createattrs "may include any writable attribute valid for
// the object type"; Table 5 lists time_access_set and time_modify_set as
// writable (W). The reply's attrset reports what was applied.
// §18.16.3: OPEN4_CREATE UNCHECKED4/GUARDED4 take createattrs with the same
// rule; the new file's time_modify is the client's value, and OPEN4resok's
// attrset (§18.16.2) names time_modify_set, as CREATE's does.
#[test]
fn ns_create_and_open_create_apply_client_set_times() -> Result<()> {
    // (OPEN4_CREATE rather than CREATE, attribute bit, atime rather than mtime)
    for (open, bit, access) in [
        (false, TIME_MODIFY_SET, false),
        (false, TIME_ACCESS_SET, true),
        (true, TIME_MODIFY_SET, false),
    ] {
        let f = Fixture::new()?;
        let mut p = f.caller(true)?;
        let bitmap = [0, 1 << bit];
        let (op, name, skip) = if open {
            // OPEN4resok: stateid (16), change_info4 (20), rflags (4).
            (
                open_create(b"n", &bitmap, &client_time(MILLENNIUM))?,
                "n",
                40,
            )
        } else {
            // CREATE4resok: change_info4.
            (
                create_dir(b"n", &bitmap, &client_time(MILLENNIUM))?,
                "n",
                20,
            )
        };
        let reply = f.at(&mut p, Place::Root, &op)?;
        assert_eq!(reply.status, 0, "open {open}, bit {bit}");
        attrset_after(&reply.body, skip, &bitmap)?;
        let m = fs::metadata(f.root.join(name))?;
        let got = if access { m.atime() } else { m.mtime() };
        assert_eq!(got.cast_unsigned(), MILLENNIUM, "open {open}, bit {bit}");
    }
    Ok(())
}

// RFC 8881 §18.16.3: createattrs may carry owner (attribute 36). The server
// does not transfer ownership (ARCHITECTURE.md "Whose files are these"): the
// new file belongs to the caller, so naming another user is NFS4ERR_PERM
// (15.2 lists PERM for OPEN) before the file is published, and naming the
// caller's own id is applied.
#[test]
fn ns_open_create_naming_another_owner_is_perm_and_publishes_nothing() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    let mine = fs::metadata(&f.root)?.uid();
    let owner = |uid: u32| opaque_bytes(uid.to_string().as_bytes());
    let bitmap = [0, OWNER_BIT];
    let refused = open_create(b"f", &bitmap, &owner(mine.wrapping_add(1))?)?;
    assert_eq!(f.at(&mut p, Place::Root, &refused)?.status, PERM.0);
    assert!(!f.root.join("f").try_exists()?, "refused OPEN published");
    let own = open_create(b"f", &bitmap, &owner(mine)?)?;
    assert_eq!(f.at(&mut p, Place::Root, &own)?.status, 0);
    assert_eq!(fs::metadata(f.root.join("f"))?.uid(), mine);
    Ok(())
}

/// A fixture whose export is `/dev`, which holds the tmpfs mount `/dev/shm`
/// on every Linux; no privilege is needed. Its `root` is a scratch directory,
/// so the fixture's drop never touches `/dev`.
fn dev_with_a_mount() -> Result<Fixture> {
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    assert!(
        mounts
            .lines()
            .any(|l| l.split(' ').nth(4) == Some("/dev/shm")),
        "environment lacks a /dev/shm mount"
    );
    let root = std::env::temp_dir().join(format!(
        "glidenfs-names-{:x}",
        u64::from_be_bytes(random()?)
    ));
    fs::create_dir(&root)?;
    Ok(Fixture {
        root,
        export: Export {
            sessions: Sessions::new()?,
            volume: Volume::new(std::path::Path::new("/dev"))?,
        },
    })
}

// RFC 8881 §15.2: LOOKUP, REMOVE and READDIR have no NFS4ERR_XDEV. GlideNFS
// never crosses a mount point in an export (docs: ARCHITECTURE.md), and says
// so with a listed status, ACCESS.
#[test]
fn ns_a_mount_point_in_the_export_is_refused_with_a_listed_status() -> Result<()> {
    let f = dev_with_a_mount()?;
    let mut p = f.caller(true)?;
    for (label, code) in [("LOOKUP", OP_LOOKUP), ("REMOVE", OP_REMOVE)] {
        let reply = f.at(&mut p, Place::Root, &named(code, b"shm")?)?;
        assert_eq!(reply.status, ACCESS.0, "{label} of the mount point");
    }
    Ok(())
}

/// READDIR from cookie 0 requesting the attributes `words` (one bitmap word).
fn readdir_attrs(words: &[u32]) -> Result<Output> {
    let mut a = Output::default();
    a.word(OP_READDIR);
    a.quad(0);
    a.quad(0);
    a.words(&[
        1 << 16,
        1 << 16,
        u32::try_from(words.len()).map_err(|_| BAD_XDR)?,
    ]);
    a.words(words);
    Ok(a)
}

// RFC 8881 §18.23.3: "Instead of returning an error for the entire READDIR
// operation, the server can instead return the attribute rdattr_error ... If
// the client does not request the attribute, the server has no choice but to
// return failure for the entire READDIR operation."
#[test]
fn ns_readdir_reports_a_failed_entry_in_rdattr_error_only_when_asked() -> Result<()> {
    const TYPE: u32 = 1 << 1;
    const RDATTR_ERROR: u32 = 1 << 11;
    let f = dev_with_a_mount()?;
    // A channel that holds all of /dev in one page.
    let mut p = f.caller_sized(true, 8192, 1 << 16)?;
    // Without rdattr_error: the whole READDIR fails.
    let refused = f.at(&mut p, Place::Root, &readdir_attrs(&[TYPE])?)?;
    assert_ne!(refused.status, 0, "READDIR without rdattr_error");
    // With it: the entry "shm" carries only rdattr_error.
    let reply = f.at(&mut p, Place::Root, &readdir_attrs(&[RDATTR_ERROR | TYPE])?)?;
    assert_eq!(reply.status, 0, "READDIR with rdattr_error");
    let mut x = Input(&reply.body);
    x.quad()?; // cookieverf
    let mut found = false;
    while x.word()? == 1 {
        x.quad()?; // cookie
        let entry = x.opaque(usize::MAX)?.to_vec();
        let n = x.word()?;
        let bits: Vec<u32> = (0..n).map(|_| x.word()).collect::<Result<_>>()?;
        let list = x.opaque(usize::MAX)?;
        if entry == b"shm" {
            assert_eq!(bits, [RDATTR_ERROR]);
            assert_eq!(list, ACCESS.0.to_be_bytes());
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
// The same table applies to every operation that takes a component4 (NL-03:
// the zero-length LOOKUP and REMOVE).
#[test]
fn ns_component_name_validity_table_holds_for_every_name_operation() -> Result<()> {
    let long = vec![b'a'; 256];
    let table: [(&[u8], Status); 6] = [
        (b"", INVAL),
        (b".", BADNAME),
        (b"..", BADNAME),
        (b"a/b", BADNAME),
        (b"a\0b", BADNAME),
        (&long, NAMETOOLONG),
    ];
    let f = Fixture::new()?;
    fs::write(f.root.join("src"), b"x")?;
    let mut p = f.caller(true)?;
    let savefh = raw(OP_SAVEFH, &[]);
    let putrootfh = raw(24, &[]);
    let lookup_export = named(OP_LOOKUP, b"v000")?;
    for (bad, want) in table {
        let mut rename_old = Output::default();
        rename_old.word(OP_RENAME);
        rename_old.opaque(bad)?;
        rename_old.opaque(b"ok")?;
        let mut rename_new = Output::default();
        rename_new.word(OP_RENAME);
        rename_new.opaque(b"src")?;
        rename_new.opaque(bad)?;
        let mut create = Output::default();
        create.words(&[OP_CREATE, NF4DIR]);
        create.opaque(bad)?;
        create.words(&[0, 0]);
        let single: [(&str, Output); 4] = [
            ("LOOKUP", named(OP_LOOKUP, bad)?),
            ("REMOVE", named(OP_REMOVE, bad)?),
            ("SECINFO", named(OP_SECINFO, bad)?),
            ("CREATE", create),
        ];
        for (label, op) in &single {
            let got = f.at(&mut p, Place::Root, op)?.status;
            assert_eq!(got, want.0, "{label} {bad:?}");
        }
        let got = f.at(&mut p, Place::Root, &rename_old)?.status;
        assert_eq!(got, want.0, "RENAME old {bad:?}");
        // RENAME newname, with a valid oldname, from the export to itself.
        let got = f
            .at_all(&mut p, Place::Root, &[&savefh, &rename_new])?
            .status;
        assert_eq!(got, want.0, "RENAME new {bad:?}");
        // LINK newname: saved is the source file, current the directory.
        let link = named(OP_LINK, bad)?;
        let ops = [&savefh, &putrootfh, &lookup_export, &link];
        let got = f.at_all(&mut p, Place::Child(b"src"), &ops)?.status;
        assert_eq!(got, want.0, "LINK {bad:?}");
    }
    // Nothing was created or removed by any refused request.
    assert_eq!(fs::read_dir(&f.root)?.count(), 1);
    Ok(())
}

/// SETATTR of the stateid-free kind: `ids` set to `values`.
fn setattr_ids(ids: &[u32], values: &[u8]) -> Result<Output> {
    let mut a = Output::default();
    a.words(&[OP_SETATTR, 0, 0, 0, 0]);
    let bitmap = bitmap_of(ids);
    a.word(u32::try_from(bitmap.len()).map_err(|_| BAD_XDR)?);
    a.words(&bitmap);
    a.opaque(values)?;
    Ok(a)
}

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

// NB-10, a documented server policy (ARCHITECTURE.md): a directory mode without
// owner r-x is refused with ACCESS by CREATE and SETATTR, because the startup
// scans and the catalog traverse every directory as the server's own user.
// ACCESS is in both operations' error lists (RFC 8881 §15.2).
#[test]
fn ns_a_directory_mode_without_owner_read_and_search_is_refused_with_access() -> Result<()> {
    const MODE: u32 = 33;
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    let bitmap = bitmap_of(&[MODE]);
    for (mode, ok) in [
        (0o000_u32, false),
        (0o300, false),
        (0o100, false),
        (0o400, false),
        (0o500, true),
        (0o700, true),
    ] {
        let value = mode.to_be_bytes();
        let want = if ok { 0 } else { ACCESS.0 };
        let made = f.at(&mut p, Place::Root, &create_dir(b"m", &bitmap, &value)?)?;
        assert_eq!(made.status, want, "CREATE mode {mode:o}");
        fs::create_dir_all(f.root.join("m"))?;
        let set = setattr_ids(&[MODE], &value)?;
        let changed = f.at(&mut p, Place::Child(b"m"), &set)?;
        assert_eq!(changed.status, want, "SETATTR mode {mode:o}");
        fs::set_permissions(f.root.join("m"), fs::Permissions::from_mode(0o700))?;
        fs::remove_dir(f.root.join("m"))?;
    }
    Ok(())
}
