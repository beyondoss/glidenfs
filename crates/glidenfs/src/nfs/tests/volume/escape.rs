//! Isolation and handle rows through COMPOUND: nothing reaches outside the
//! export, handles keep their meaning, pNFS is absent (RFC 8881 §13, §15.1,
//! §18). Each expectation is quoted from the RFC at the test.
use super::namespace::{named, raw};
use super::*;
use crate::status::{BADHANDLE, BADNAME, FBIG, INVAL, NOENT, NOTDIR, NOTSUPP, STALE, SYMLINK};
use std::os::unix::fs::symlink;
use std::path::Path;

const OP_GETFH: u32 = 10;
const OP_LOOKUP: u32 = 15;
const OP_LOOKUPP: u32 = 16;
const OP_READLINK: u32 = 27;
const OP_REMOVE: u32 = 28;
/// RFC 8881 §5.8.1.1: type is attribute 1.
const ATTR_TYPE: u32 = 1 << 1;
/// maxfilesize (attribute 27, RFC 8881 §5.8.2.12).
const ATTR_MAXFILESIZE: u32 = 1 << 27;
/// Bitmap word 0 of a one-word GETATTR.
const ONE_WORD: u32 = 1;

/// A tree `base/{export,outside}`, the fixture serving `export` and a
/// `secret` in `outside` no operation may reach.
pub(super) struct Escape {
    pub(super) base: std::path::PathBuf,
    pub(super) outside: std::path::PathBuf,
    pub(super) f: Fixture,
}

impl Escape {
    pub(super) fn new() -> Result<Self> {
        let disk = crate::volume::ext4::Ext4::new()?;
        let base = disk.export().join(format!(
            "glidenfs-escape-{:x}",
            u64::from_be_bytes(random()?)
        ));
        let root = base.join("export");
        let outside = base.join("outside");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&outside)?;
        fs::write(outside.join("secret"), b"secret")?;
        let export = crate::testing::export(Volume::new(&root)?)?;
        Ok(Self {
            base,
            outside,
            f: Fixture {
                root,
                export: export.into(),
                disk: Some(disk),
            },
        })
    }

    pub(super) fn plant(&self, name: &str, target: &Path) -> Result<()> {
        symlink(target, self.f.root.join(name))?;
        Ok(())
    }

    pub(super) fn untouched(&self) -> Result<()> {
        assert_eq!(fs::read(self.outside.join("secret"))?, b"secret");
        assert_eq!(fs::read_dir(&self.outside)?.count(), 1);
        Ok(())
    }
}

impl Drop for Escape {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

/// The COMPOUND status of `op` after LOOKUP of `first` in the export.
fn through(f: &Fixture, p: &mut Peer, first: &[u8], op: &Output) -> Result<u32> {
    Ok(f.at(p, Place::Child(first), op)?.status)
}

// RFC 8881 §18.13.4:
//   If the current filehandle supplied is not a directory but a symbolic
//   link, the error NFS4ERR_SYMLINK is returned as the error.
//
// RFC 8881 §18.14.3:
//   If the current filehandle is not a directory or named attribute
//   directory, the error NFS4ERR_NOTDIR is returned.
#[test]
fn nl_27_operations_through_a_symlink_handle_name_the_right_status() -> Result<()> {
    let e = Escape::new()?;
    let mut p = e.f.caller(true)?;
    e.plant("abs", &e.outside)?;
    e.plant("up", Path::new(".."))?;
    e.plant("rel", Path::new("../outside"))?;
    for link in [&b"abs"[..], b"up", b"rel"] {
        for target in [&b"secret"[..], b"x", b"kid"] {
            let got = through(&e.f, &mut p, link, &named(OP_LOOKUP, target)?)?;
            assert_eq!(got, SYMLINK.0, "LOOKUP {target:?}");
            let got = through(&e.f, &mut p, link, &named(OP_REMOVE, target)?)?;
            assert!(
                [NOTDIR.0, SYMLINK.0].contains(&got),
                "REMOVE of {target:?} through symlink: {got}"
            );
        }
        // Names that are not single components also fail, and never traverse.
        for target in [&b".."[..], b"."] {
            for code in [OP_LOOKUP, OP_REMOVE] {
                let got = through(&e.f, &mut p, link, &named(code, target)?)?;
                assert_ne!(got, 0, "op {code} {target:?}");
            }
        }
        // 15.2 lists both NOTDIR (18.14.3 text) and SYMLINK for LOOKUPP.
        let got = through(&e.f, &mut p, link, &raw(OP_LOOKUPP, &[]))?;
        assert!([NOTDIR.0, SYMLINK.0].contains(&got), "LOOKUPP: {got}");
        // §18.24.3: READLINK reveals the link text only; it does not follow.
        let got = through(&e.f, &mut p, link, &raw(OP_READLINK, &[]))?;
        assert_eq!(got, 0, "READLINK");
    }
    // A path-shaped name is not a component (§14.2), so it cannot reach through.
    let got =
        e.f.at(&mut p, Place::Root, &named(OP_LOOKUP, b"abs/secret")?)?;
    assert_eq!(got.status, BADNAME.0);
    e.untouched()
}

// RFC 8881 §18.13.4:
//   Note: previous versions of the protocol assigned special semantics to
//   the names "." and "..".  NFSv4.1 assigns no special semantics to
//   these names.  The LOOKUPP operator must be used to look up a parent
//   directory.
#[test]
fn ti_22_dot_names_and_magic_links_never_reach_outside_the_export() -> Result<()> {
    let e = Escape::new()?;
    let mut p = e.f.caller(true)?;
    for (name, target) in [
        ("root", "/proc/self/root"),
        ("cwd", "/proc/self/cwd"),
        ("fd", "/proc/self/fd/0"),
        ("slash", "/"),
    ] {
        e.plant(name, Path::new(target))?;
    }
    // A name of ".." or "." is only a name: it either does not exist, or
    // is refused; it is never the parent directory.
    for dots in [&b".."[..], b"."] {
        let got =
            e.f.at(&mut p, Place::Root, &named(OP_LOOKUP, dots)?)?
                .status;
        assert!(
            [NOENT.0, BADNAME.0, INVAL.0].contains(&got),
            "LOOKUP {dots:?}: {got}"
        );
    }
    for link in [&b"root"[..], b"cwd", b"fd", b"slash"] {
        for target in [&b"etc"[..], b"secret", b"self"] {
            let got = through(&e.f, &mut p, link, &named(OP_LOOKUP, target)?)?;
            assert_eq!(got, SYMLINK.0, "{link:?}/{target:?}");
        }
    }
    e.untouched()
}

// RFC 8881 §18.13.4:
//   Note that this operation does not follow symbolic links.
//
// Race: a directory in the export is replaced by a symlink to the outside
// tree between two LOOKUPs; the second LOOKUP must meet the symlink, not
// the outside tree.
#[test]
fn ti_22_a_directory_swapped_for_a_symlink_is_a_symlink_not_its_target() -> Result<()> {
    let e = Escape::new()?;
    let mut p = e.f.caller(true)?;
    let (root, outside) = (&e.f.root, &e.outside);
    fs::create_dir(root.join("d"))?;
    fs::write(root.join("d/inner"), b"in")?;
    // A handle held across the swap still names the original directory.
    let held = e.f.handle_of(&mut p, b"d")?;
    let secret = named(OP_LOOKUP, b"secret")?;
    for _ in 0..20 {
        fs::rename(root.join("d"), e.base.join("d-old"))?;
        e.plant("d", outside)?;
        assert_eq!(through(&e.f, &mut p, b"d", &secret)?, SYMLINK.0);
        fs::remove_file(root.join("d"))?;
        fs::rename(e.base.join("d-old"), root.join("d"))?;
    }
    // The held handle never followed the swap: the outside tree is unreachable
    // from it. The directory itself now lies outside the export, so its
    // handle is answered STALE (§15.1.2.7) or still resolves; never `secret`.
    fs::rename(root.join("d"), e.base.join("d-moved"))?;
    e.plant("d", outside)?;
    let mut by_handle = |name: &[u8]| -> Result<u32> {
        Ok(e.f
            .at(&mut p, Place::Handle(&held), &named(OP_LOOKUP, name)?)?
            .status)
    };
    assert_ne!(by_handle(b"secret")?, 0, "the held handle reached outside");
    let inner = by_handle(b"inner")?;
    assert!([0, STALE.0].contains(&inner), "the held handle: {inner}");
    // A symlink planted after the lookup order is met as a symlink too.
    e.plant("late", outside)?;
    assert_ne!(through(&e.f, &mut p, b"late", &secret)?, 0);
    e.untouched()
}

/// GETATTR of the type attribute.
fn getattr_type() -> Output {
    let mut a = Output::default();
    a.words(&[OP_GETATTR, ONE_WORD, ATTR_TYPE]);
    a
}

// RFC 8881 §15.1.2.1: "Once accepted as valid (by PUTFH), no subsequent
// status change can cause the filehandle to generate this error." Every
// status change below (rename, remove, replace by a new object, new server
// instance) leaves an accepted handle answering STALE or success, never
// BADHANDLE; a handle this server itself issued is not "illegal" after a
// restart either.
#[test]
fn nf_09_no_status_change_or_restart_turns_an_issued_handle_into_badhandle() -> Result<()> {
    let e = Escape::new()?;
    let mut p = e.f.caller(true)?;
    let root = &e.f.root;
    fs::write(root.join("f"), b"x")?;
    fs::create_dir(root.join("d"))?;
    let handles = [e.f.handle_of(&mut p, b"f")?, e.f.handle_of(&mut p, b"d")?];
    fs::rename(root.join("f"), root.join("g"))?;
    fs::remove_dir(root.join("d"))?;
    fs::write(root.join("f"), b"new object under the old name")?;
    let ask = |f: &Fixture, p: &mut Peer, fh: &[u8]| -> Result<u32> {
        let put = f.at(p, Place::Handle(fh), &raw(OP_GETFH, &[]))?.status;
        assert_ne!(put, BADHANDLE.0, "PUTFH of an issued handle");
        if put != 0 {
            return Ok(put);
        }
        Ok(f.at(p, Place::Handle(fh), &getattr_type())?.status)
    };
    for fh in &handles {
        let got = ask(&e.f, &mut p, fh)?;
        assert!([0, STALE.0].contains(&got), "after change: {got}");
    }
    // New server instance on the same tree: the handles it issued before.
    let again = Fixture {
        root: e.base.join("scratch"),
        export: crate::testing::export(Volume::new(root)?)?.into(),
        disk: None,
    };
    let mut q = again.caller(true)?;
    for fh in &handles {
        let got = ask(&again, &mut q, fh)?;
        assert!([0, STALE.0].contains(&got), "after restart: {got}");
    }
    Ok(())
}

// Isolation (RFC 8881 §15.1.2.7: a handle of an object not here is STALE).
// A handle that names an object of another export must be answered exactly
// like a well-formed handle that names nothing: no existence oracle.
#[test]
fn ti_06_a_foreign_handle_and_a_nonexistent_handle_get_the_same_answer() -> Result<()> {
    let (a, b) = (Escape::new()?, Escape::new()?);
    fs::write(b.f.root.join("f"), b"x")?;
    let mut pb = b.f.caller(true)?;
    let foreign = b.f.handle_of(&mut pb, b"f")?;
    let mut pa = a.f.caller(true)?;
    let ask = |fh: &[u8], p: &mut Peer| -> Result<u32> {
        Ok(a.f.at(p, Place::Handle(fh), &raw(OP_GETFH, &[]))?.status)
    };
    let alien = ask(&foreign, &mut pa)?;
    let none = ask(&random::<16>()?, &mut pa)?;
    assert_ne!(alien, 0, "foreign handle accepted");
    assert_eq!(alien, none);
    Ok(())
}

// RFC 8881 §13.? pNFS: "If the server's response does not have
// EXCHGID4_FLAG_USE_PNFS_MDS, then ... the server does not support pNFS ...
// the server MUST return NFS4ERR_NOTSUPP in response to any pNFS operation."
// GlideNFS never sets USE_PNFS_MDS (pinned by the EXCHANGE_ID flags tests),
// so GETDEVICEINFO (47), LAYOUTCOMMIT (49), LAYOUTGET (50) and LAYOUTRETURN
// (51) are exactly NOTSUPP, whatever the current filehandle.
#[test]
fn pn_01_06_08_09_10_every_pnfs_operation_is_notsupp_without_the_mds_role() -> Result<()> {
    let e = Escape::new()?;
    fs::write(e.f.root.join("f"), b"x")?;
    let mut p = e.f.caller(true)?;
    for code in [47, 49, 50, 51] {
        for place in [Place::Child(b"f"), Place::Pseudo] {
            let got = e.f.at(&mut p, place, &raw(code, &[0; 128]))?.status;
            assert_eq!(got, NOTSUPP.0, "op {code}");
        }
    }
    Ok(())
}

// RFC 8881 §18.19.3 (PUTFH): "Replaces the current filehandle with the
// filehandle provided as an argument." §18.8.3 (GETFH): "returns the current
// filehandle". So PUTFH(id) then GETFH returns exactly id.
#[test]
fn nf_05_putfh_makes_the_argument_the_current_filehandle() -> Result<()> {
    let e = Escape::new()?;
    fs::write(e.f.root.join("f"), b"x")?;
    let mut p = e.f.caller(true)?;
    for name in [&b"f"[..], b""] {
        let id = e.f.handle_of(&mut p, name)?;
        let reply = e.f.at(&mut p, Place::Handle(&id), &raw(OP_GETFH, &[]))?;
        assert_eq!(reply.status, 0, "PUTFH {name:?}");
        assert_eq!(Input(&reply.body).opaque(128)?, &id[..]);
    }
    Ok(())
}

// RFC 8881 §18.13.3 (LOOKUP): a component that does not exist is an error
// and "the current filehandle will be unchanged". The pseudo-fs lists only
// the export "v000": near-miss names do not exist. (That the handle stays
// the pseudo-root cannot be seen: the COMPOUND stops at the failed LOOKUP.)
#[test]
fn nl_13_the_pseudo_root_resolves_exactly_one_name() -> Result<()> {
    let e = Escape::new()?;
    let mut p = e.f.caller(true)?;
    let got = e.f.at(&mut p, Place::Pseudo, &named(OP_LOOKUP, b"v000")?)?;
    assert_eq!(got.status, 0, "LOOKUP v000");
    for miss in [
        &b"v00"[..],
        b"v0000",
        b"V000",
        b"v001",
        b"f",
        b"outside",
        b"v000/f",
    ] {
        let got =
            e.f.at(&mut p, Place::Pseudo, &named(OP_LOOKUP, miss)?)?
                .status;
        assert!(
            [NOENT.0, BADNAME.0].contains(&got),
            "LOOKUP {:?} in the pseudo root: {got}",
            String::from_utf8_lossy(miss)
        );
    }
    Ok(())
}

// RFC 8881 §15.1.4.4: NFS4ERR_FBIG "The operation would have caused the file
// to grow beyond the server's limit." Setting a size above the advertised
// maximum file size (§5.8.2.12 maxfilesize) is such an operation.
#[test]
fn s_02_setattr_size_beyond_the_maximum_file_size_is_fbig() -> Result<()> {
    let e = Escape::new()?;
    fs::write(e.f.root.join("f"), b"x")?;
    let mut p = e.f.caller(true)?;
    let mut ask = Output::default();
    ask.words(&[OP_GETATTR, 1, ATTR_MAXFILESIZE]);
    let reply = e.f.at(&mut p, Place::Child(b"f"), &ask)?;
    let mut x = Input(&reply.body);
    x.word()?; // bitmap length
    x.word()?;
    let max = Input(x.opaque(8)?).quad()?;
    for size in [max + 1, 1 << 63, u64::MAX] {
        let mut a = Output::default();
        a.words(&[OP_SETATTR, 0, 0, 0, 0, 1, 1 << 4]);
        a.word(8);
        a.quad(size);
        let got = e.f.at(&mut p, Place::Child(b"f"), &a)?.status;
        assert_eq!(got, FBIG.0, "size {size}");
    }
    assert_eq!(fs::read(e.f.root.join("f"))?, b"x");
    Ok(())
}
