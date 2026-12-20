//! Independent RFC 8881 tests (tests-lin lane). Each expectation below was
//! written from the quoted RFC sentence before the harness was read.
use super::*;
use crate::status::{
    ATTRNOTSUPP, BAD_STATE, BADHANDLE, BADNAME, DIRDELEG_UNAVAIL, FBIG, INVAL, NO_FH, NOENT,
    NOTDIR, NOTSUPP, STALE, SYMLINK,
};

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
        ops.current = sym.clone();
        // 15.2 lists both NOTDIR (18.14.3 text) and SYMLINK for LOOKUPP.
        let got = op(&mut ops, 16, &[]);
        assert!(
            one_of(got.as_ref().err(), &[NOTDIR, SYMLINK]),
            "LOOKUPP: {got:?}"
        );
    }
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
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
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

// RFC 8881 §15.1.2.7: "The file referred to by that filehandle no longer
// exists or access to it has been revoked" is NFS4ERR_STALE. §15.1.2.1: once
// PUTFH accepted a handle, no later status change gives BADHANDLE.
// A removed directory is such an object (the file case is covered elsewhere).
#[test]
fn nf_10_a_removed_directory_handle_is_stale_never_badhandle() -> Result<()> {
    let e = Escape::new()?;
    std::fs::create_dir(e.export.join("d"))?;
    let volume = Volume::new(&e.export)?;
    let d = volume.open_child(&volume.root, b"d")?;
    let mut ops = volume.compound(ClientId(1));
    putfh(&mut ops, &d.id)?;
    getattr_type(&mut ops)?;
    at(&mut ops, &volume.root);
    op(&mut ops, 28, &name(b"d")?)?;
    // The handle is already held by a client: PUTFH may refuse it (STALE) or
    // accept it, but the next use then must be STALE. BADHANDLE never.
    let first = putfh(&mut ops, &d.id);
    match first {
        Err(s) => assert_eq!(s, STALE),
        Ok(_) => assert_eq!(getattr_type(&mut ops).err(), Some(STALE)),
    }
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

// RFC 8881 §18.45.3: "If SECINFO_STYLE4_PARENT is specified and there is no
// parent directory, SECINFO_NO_NAME MUST return NFS4ERR_NOENT." and "On
// success, the current filehandle is consumed ... that operation will fail
// with the status NFS4ERR_NOFILEHANDLE." (PARENT of a subdirectory succeeds.)
#[test]
fn sn_01_secinfo_no_name_parent_of_a_subdirectory_consumes_the_handle() -> Result<()> {
    let e = Escape::new()?;
    std::fs::create_dir(e.export.join("d"))?;
    let volume = Volume::new(&e.export)?;
    let d = volume.open_child(&volume.root, b"d")?;
    let mut ops = volume.compound(ClientId(1));
    putfh(&mut ops, &d.id)?;
    let reply = op(&mut ops, 52, &1u32.to_be_bytes())?;
    assert!(Input(&reply).word()? >= 1, "no flavors offered");
    assert_eq!(op(&mut ops, 10, &[]).err(), Some(NO_FH));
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

// RFC 8881 §2.10.6.4 (reply cache): "NFS4ERR_NOTSUPP returned for an
// operation that is legal but not REQUIRED in the current minor version" is
// the status for an unsupported optional operation; §18.39.3: a refused
// directory delegation is "NFS4ERR_DIRDELEG_UNAVAIL"; §18.6/§18.5: DELEGPURGE
// and DELEGRETURN of a server that never granted a delegation answer
// NOTSUPP or (stateid never issued) BAD_STATEID. Nothing else is licensed.
#[test]
fn dg_04_06_08_delegation_operations_answer_only_what_the_rfc_licenses() -> Result<()> {
    let (_e, volume) = file_export()?;
    let mut ops = volume.compound(ClientId(1));
    let f = volume.open_child(&volume.root, b"f")?;
    for (code, allowed) in [
        (7u32, &[NOTSUPP][..]),
        (8, &[NOTSUPP, BAD_STATE]),
        (46, &[NOTSUPP, DIRDELEG_UNAVAIL]),
    ] {
        at(&mut ops, &f);
        let got = op(&mut ops, code, &[0; 128]);
        assert!(one_of(got.as_ref().err(), allowed), "op {code}: {got:?}");
    }
    Ok(())
}

fn attr_bits(words: &[u32]) -> Vec<u32> {
    (0..u32::try_from(words.len()).unwrap_or(0) * 32)
        .filter(|n| {
            words
                .get((n / 32) as usize)
                .is_some_and(|w| w >> (n % 32) & 1 == 1)
        })
        .collect()
}

fn bitmap_of(id: u32) -> Vec<u32> {
    let mut w = vec![0u32; (id / 32 + 1) as usize];
    if let Some(slot) = w.get_mut((id / 32) as usize) {
        *slot = 1 << (id % 32);
    }
    w
}

fn supported_attrs(ops: &mut Files<'_>) -> Result<Vec<u32>> {
    let mut a = Output::default();
    a.words(&[1, 1]);
    let reply = op(ops, 9, &a.0)?;
    let mut x = Input(&reply);
    let n = x.word()?;
    (0..n).map(|_| x.word()).collect::<Result<Vec<_>>>()?;
    let data = x.opaque(4096)?;
    let mut y = Input(data);
    let n = y.word()?;
    let words = (0..n).map(|_| y.word()).collect::<Result<Vec<_>>>()?;
    Ok(attr_bits(&words))
}

// RFC 8881 §5.6 Table 4: the REQUIRED attributes (ids 0-11, 19 and 75) "MUST"
// be supported (§18.30.3: "All servers MUST support the REQUIRED
// attributes"). §15.1.15.1: NFS4ERR_ATTRNOTSUPP is "an attribute specified
// is not supported by the server"; every attribute outside supported_attrs
// (defined or not) must therefore be refused by VERIFY with ATTRNOTSUPP.
#[test]
fn na_07_required_attributes_are_supported_and_every_other_id_is_attrnotsupp() -> Result<()> {
    let (_e, volume) = file_export()?;
    let mut ops = volume.compound(ClientId(1));
    let f = volume.open_child(&volume.root, b"f")?;
    at(&mut ops, &f);
    let supported = supported_attrs(&mut ops)?;
    for required in (0..=11).chain([19, 75]) {
        assert!(
            supported.contains(&required),
            "REQUIRED attribute {required} missing"
        );
    }
    // Write-only attributes (Table 5, Acc W) cannot be compared at all; the
    // RFC names no status for VERIFY of one, so they are left out.
    const WRITE_ONLY: [u32; 6] = [48, 54, 63, 70, 72, 74];
    for id in (0..=127u32).filter(|n| !supported.contains(n) && !WRITE_ONLY.contains(n)) {
        let mut a = Output::default();
        let map = bitmap_of(id);
        a.word(u32::try_from(map.len()).map_err(|_| INVAL)?);
        a.words(&map);
        a.opaque(&[0; 8])?;
        at(&mut ops, &f);
        assert_eq!(
            op(&mut ops, 37, &a.0).err(),
            Some(ATTRNOTSUPP),
            "VERIFY attr {id}"
        );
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
