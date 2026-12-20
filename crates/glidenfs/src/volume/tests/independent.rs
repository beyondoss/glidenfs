//! Independent RFC 8881 tests (tests-lin lane). Each expectation below was
//! written from the quoted RFC sentence before the harness was read.
use super::*;
use crate::status::{BADHANDLE, BADNAME, FBIG, INVAL, NOENT, NOTDIR, NOTSUPP, SYMLINK};

pub(super) fn one_of(got: Option<&Status>, allowed: &[Status]) -> bool {
    got.is_some_and(|s| allowed.contains(s))
}

fn plant(e: &Escape, name: &str, target: &str) -> Result<()> {
    std::os::unix::fs::symlink(target, e.export.join(name))?;
    Ok(())
}

pub(super) fn at(ops: &mut Files<'_>, node: &Arc<Node>) {
    ops.set(Handle::Real(node.clone()));
}

pub(super) fn outside_untouched(e: &Escape) -> Result<()> {
    assert_eq!(std::fs::read(e.outside.join("secret"))?, b"secret");
    assert_eq!(std::fs::read_dir(&e.outside)?.count(), 1);
    Ok(())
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
    plant(&e, "abs", e.outside.to_str().ok_or(INVAL)?)?;
    plant(&e, "up", "..")?;
    plant(&e, "rel", "../outside")?;
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    for link in [&b"abs"[..], b"up", b"rel"] {
        at(&mut ops, &volume.root);
        op(&mut ops, 15, &name(link)?)?;
        let sym = ops.current.clone();
        for target in [&b"secret"[..], b"x", b"kid"] {
            ops.current = sym.clone();
            assert_eq!(
                op(&mut ops, 15, &name(target)?).err(),
                Some(SYMLINK),
                "LOOKUP"
            );
            // LOOKUP failed: it must not have replaced the current handle
            // with an outside object.
            ops.current = sym.clone();
            let got = op(&mut ops, 28, &name(target)?);
            assert!(
                one_of(got.as_ref().err(), &[NOTDIR, SYMLINK]),
                "REMOVE of {target:?} through symlink: {got:?}"
            );
        }
        // Names that are not single components also fail, and never traverse.
        for target in [&b".."[..], b"."] {
            ops.current = sym.clone();
            assert!(
                op(&mut ops, 15, &name(target)?).is_err(),
                "LOOKUP {target:?}"
            );
            ops.current = sym.clone();
            assert!(
                op(&mut ops, 28, &name(target)?).is_err(),
                "REMOVE {target:?}"
            );
        }
        ops.current = sym.clone();
        // 15.2 lists both NOTDIR (18.14.3 text) and SYMLINK for LOOKUPP.
        let got = op(&mut ops, 16, &[]);
        assert!(
            one_of(got.as_ref().err(), &[NOTDIR, SYMLINK]),
            "LOOKUPP: {got:?}"
        );
        // §18.24.3: READLINK reveals the link text only; it does not follow.
        ops.current = sym.clone();
        op(&mut ops, 27, &[])?;
    }
    // A path-shaped name is not a component (§14.2), so it cannot reach through.
    at(&mut ops, &volume.root);
    assert_eq!(op(&mut ops, 15, &name(b"abs/secret")?).err(), Some(BADNAME));
    outside_untouched(&e)
}

// RFC 8881 §18.13.4:
//   Note: previous versions of the protocol assigned special semantics to
//   the names "." and "..".  NFSv4.1 assigns no special semantics to
//   these names.  The LOOKUPP operator must be used to look up a parent
//   directory.
#[test]
fn ti_22_dot_names_and_magic_links_never_reach_outside_the_export() -> Result<()> {
    let e = Escape::new()?;
    plant(&e, "root", "/proc/self/root")?;
    plant(&e, "cwd", "/proc/self/cwd")?;
    plant(&e, "fd", "/proc/self/fd/0")?;
    plant(&e, "slash", "/")?;
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    // A name of ".." or "." is only a name: it either does not exist, or
    // is refused; it is never the parent directory.
    for dots in [&b".."[..], b"."] {
        at(&mut ops, &volume.root);
        let got = op(&mut ops, 15, &name(dots)?);
        assert!(
            one_of(got.as_ref().err(), &[NOENT, BADNAME, INVAL]),
            "LOOKUP {dots:?}: {got:?}"
        );
    }
    for link in [&b"root"[..], b"cwd", b"fd", b"slash"] {
        at(&mut ops, &volume.root);
        op(&mut ops, 15, &name(link)?)?;
        assert!(matches!(&ops.current, Some(Handle::Real(n)) if n.kind == fs::FileType::Symlink));
        let sym = ops.current.clone();
        for through in [&b"etc"[..], b"secret", b"self"] {
            ops.current = sym.clone();
            assert_eq!(
                op(&mut ops, 15, &name(through)?).err(),
                Some(SYMLINK),
                "{link:?}/{through:?}"
            );
        }
    }
    outside_untouched(&e)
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
    std::fs::create_dir(e.export.join("d"))?;
    std::fs::write(e.export.join("d/inner"), b"in")?;
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    // A handle held across the swap still names the original directory.
    at(&mut ops, &volume.root);
    op(&mut ops, 15, &name(b"d")?)?;
    let held = ops.current.clone();
    for _ in 0..20 {
        at(&mut ops, &volume.root);
        op(&mut ops, 15, &name(b"d")?)?;
        std::fs::rename(e.export.join("d"), e.base.join("d-old"))?;
        plant(&e, "d", e.outside.to_str().ok_or(INVAL)?)?;
        at(&mut ops, &volume.root);
        op(&mut ops, 15, &name(b"d")?)?;
        assert!(matches!(&ops.current, Some(Handle::Real(n)) if n.kind == fs::FileType::Symlink));
        assert_eq!(op(&mut ops, 15, &name(b"secret")?).err(), Some(SYMLINK));
        std::fs::remove_file(e.export.join("d"))?;
        std::fs::rename(e.base.join("d-old"), e.export.join("d"))?;
    }
    // The held handle never followed the swap: the outside tree is unreachable
    // from it, the directory's own content still is.
    std::fs::rename(e.export.join("d"), e.base.join("d-moved"))?;
    plant(&e, "d", e.outside.to_str().ok_or(INVAL)?)?;
    ops.current = held.clone();
    assert!(op(&mut ops, 15, &name(b"secret")?).is_err());
    ops.current = held;
    op(&mut ops, 15, &name(b"inner")?)?;
    // A symlink planted after the lookup order is met as a symlink too.
    plant(&e, "late", e.outside.to_str().ok_or(INVAL)?)?;
    at(&mut ops, &volume.root);
    op(&mut ops, 15, &name(b"late")?)?;
    assert!(op(&mut ops, 15, &name(b"secret")?).is_err());
    outside_untouched(&e)
}

fn getattr_type(ops: &mut Files<'_>) -> Result<Vec<u8>> {
    // bitmap4 of one word with attribute 1 (type).
    let mut a = Output::default();
    a.words(&[1, 2]);
    op(ops, 9, &a.0)
}

fn putfh(ops: &mut Files<'_>, id: &[u8]) -> Result<Vec<u8>> {
    op(ops, 22, &name(id)?)
}

// RFC 8881 §18.13.3 (LOOKUP) and §18.25.3 (REMOVE):
//   "If the component is a zero-length string or if any component does not
//   obey the UTF-8 definition, the error NFS4ERR_INVAL will be returned."
//   "If the target has a length of zero, or if the target does not obey the
//   UTF-8 definition (and the server is enforcing UTF-8 encoding; see
//   Section 14.4), the error NFS4ERR_INVAL will be returned."
// The failed LOOKUP leaves the current filehandle unchanged (18.13.3).
#[test]
fn nl_03_a_zero_length_component_is_inval_on_the_wire_ops() -> Result<()> {
    let e = Escape::new()?;
    std::fs::write(e.export.join("f"), b"x")?;
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    for code in [15u32, 28] {
        at(&mut ops, &volume.root);
        assert_eq!(
            op(&mut ops, code, &name(b"")?).err(),
            Some(INVAL),
            "op {code}"
        );
        assert!(
            matches!(&ops.current, Some(Handle::Real(n)) if Arc::ptr_eq(n, &volume.root)),
            "op {code} changed the current filehandle"
        );
    }
    assert!(e.export.join("f").exists());
    Ok(())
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
    std::fs::write(e.export.join("f"), b"x")?;
    std::fs::create_dir(e.export.join("d"))?;
    let volume = Volume::new(&e.export)?;
    let f = volume.open_child(&volume.root, b"f")?;
    let d = volume.open_child(&volume.root, b"d")?;
    let not_bad = |r: &Result<Vec<u8>>| !matches!(r, Err(s) if *s == BADHANDLE);
    let mut ops = volume.compound(ClientId(1));
    for h in [&f, &d] {
        putfh(&mut ops, &h.id)?;
    }
    std::fs::rename(e.export.join("f"), e.export.join("g"))?;
    std::fs::remove_dir(e.export.join("d"))?;
    std::fs::write(e.export.join("f"), b"new object under the old name")?;
    for h in [&f, &d] {
        let r = putfh(&mut ops, &h.id);
        assert!(not_bad(&r), "after change: {r:?}");
        if r.is_ok() {
            let r = getattr_type(&mut ops);
            assert!(not_bad(&r), "use after accepted PUTFH: {r:?}");
        }
    }
    // New server instance on the same tree: the handles it issued before.
    let again = Volume::new(&e.export)?;
    let mut ops = again.compound(ClientId(1));
    for h in [&f, &d] {
        let r = putfh(&mut ops, &h.id);
        assert!(not_bad(&r), "after restart: {r:?}");
        if r.is_ok() {
            let r = getattr_type(&mut ops);
            assert!(not_bad(&r), "use after restart: {r:?}");
        }
    }
    Ok(())
}

// Isolation (RFC 8881 §15.1.2.7: a handle of an object not here is STALE).
// A handle that names an object of another export must be answered exactly
// like a well-formed handle that names nothing: no existence oracle.
#[test]
fn ti_06_a_foreign_handle_and_a_nonexistent_handle_get_the_same_answer() -> Result<()> {
    let a = Escape::new()?;
    let b = Escape::new()?;
    std::fs::write(b.export.join("f"), b"x")?;
    let va = Volume::new(&a.export)?;
    let vb = Volume::new(&b.export)?;
    let foreign = vb.open_child(&vb.root, b"f")?;
    let mut ops = va.compound(ClientId(1));
    let alien = putfh(&mut ops, &foreign.id).err();
    let none = putfh(&mut ops, &random::<16>()?).err();
    assert!(alien.is_some(), "foreign handle accepted");
    assert_eq!(alien, none);
    Ok(())
}

fn file_export() -> Result<(Escape, Volume)> {
    let e = Escape::new()?;
    std::fs::write(e.export.join("f"), b"x")?;
    let volume = Volume::new(&e.export)?;
    Ok((e, volume))
}

// RFC 8881 §13.? pNFS: "If the server's response does not have
// EXCHGID4_FLAG_USE_PNFS_MDS, then ... the server does not support pNFS ...
// the server MUST return NFS4ERR_NOTSUPP in response to any pNFS operation."
// GlideNFS never sets USE_PNFS_MDS (pinned by the EXCHANGE_ID flags tests),
// so GETDEVICEINFO (47), LAYOUTCOMMIT (49), LAYOUTGET (50) and LAYOUTRETURN
// (51) are exactly NOTSUPP, whatever the current filehandle.
#[test]
fn pn_01_06_08_09_10_every_pnfs_operation_is_notsupp_without_the_mds_role() -> Result<()> {
    let (_e, volume) = file_export()?;
    let mut ops = volume.compound(ClientId(1));
    for code in [47u32, 49, 50, 51] {
        for current in [Some(volume.open_child(&volume.root, b"f")?), None] {
            match current {
                Some(f) => at(&mut ops, &f),
                None => ops.set(Handle::Pseudo),
            }
            assert_eq!(
                op(&mut ops, code, &[0; 128]).err(),
                Some(NOTSUPP),
                "op {code}"
            );
        }
    }
    Ok(())
}

// RFC 8881 §18.19.3 (PUTFH): "Replaces the current filehandle with the
// filehandle provided as an argument." §18.8.3 (GETFH): "returns the current
// filehandle". So PUTFH(id) then GETFH returns exactly id.
#[test]
fn nf_05_putfh_makes_the_argument_the_current_filehandle() -> Result<()> {
    let (_e, volume) = file_export()?;
    let mut ops = volume.compound(ClientId(1));
    for node in [volume.open_child(&volume.root, b"f")?, volume.root.clone()] {
        putfh(&mut ops, &node.id)?;
        let reply = op(&mut ops, 10, &[])?;
        assert_eq!(Input(&reply).opaque(128)?, &node.id[..]);
    }
    Ok(())
}

// RFC 8881 §18.13.3 (LOOKUP): a component that does not exist is an error
// and "the current filehandle will be unchanged". The pseudo-fs lists only
// the export "v000": near-miss names do not exist.
#[test]
fn nl_13_the_pseudo_root_resolves_exactly_one_name() -> Result<()> {
    let (_e, volume) = file_export()?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Pseudo);
    op(&mut ops, 15, &name(b"v000")?)?;
    assert!(matches!(&ops.current, Some(Handle::Real(n)) if Arc::ptr_eq(n, &volume.root)));
    for miss in [
        &b"v00"[..],
        b"v0000",
        b"V000",
        b"v001",
        b"f",
        b"outside",
        b"v000/f",
    ] {
        ops.set(Handle::Pseudo);
        let got = op(&mut ops, 15, &name(miss)?).err();
        assert!(
            one_of(got.as_ref(), &[NOENT, BADNAME]),
            "LOOKUP {:?} in the pseudo root: {got:?}",
            String::from_utf8_lossy(miss)
        );
        assert!(matches!(&ops.current, Some(Handle::Pseudo)));
    }
    Ok(())
}

// RFC 8881 §15.1.4.4: NFS4ERR_FBIG "The operation would have caused the file
// to grow beyond the server's limit." Setting a size above the advertised
// maximum file size (§5.8.2.12 maxfilesize) is such an operation.
#[test]
fn s_02_setattr_size_beyond_the_maximum_file_size_is_fbig() -> Result<()> {
    let (e, volume) = file_export()?;
    let mut ops = volume.compound(ClientId(1));
    let f = volume.open_child(&volume.root, b"f")?;
    for size in [volume.max_file_size + 1, 1 << 63, u64::MAX] {
        let mut a = Output::default();
        a.words(&[0; 4]);
        a.words(&[1, 1 << 4]);
        a.word(8);
        a.quad(size);
        at(&mut ops, &f);
        assert_eq!(op(&mut ops, 34, &a.0).err(), Some(FBIG), "size {size}");
    }
    assert_eq!(std::fs::read(e.export.join("f"))?, b"x");
    Ok(())
}
