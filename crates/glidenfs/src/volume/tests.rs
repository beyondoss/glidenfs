mod independent;
use super::*;
use crate::status::{
    ACCESS, BADHANDLE, BADNAME, EXIST, INVAL, NAMETOOLONG, NO_FH, NOENT, NOT_SAME, NOTDIR, STALE,
    SYMLINK, WRONG_TYPE,
};

// A component4 as it arrives: XDR first, then the name rules.
fn wire_component(bytes: &[u8]) -> Result<&[u8]> {
    component(Input(bytes).opaque(usize::MAX)?)
}

#[test]
fn component_limits_apply_after_xdr_decoding() -> Result<()> {
    let mut args = Output::default();
    args.opaque(&[b'a'; 255])?;
    assert_eq!(wire_component(&args.0)?, &[b'a'; 255]);
    args.0.clear();
    args.opaque(&[b'a'; 256])?;
    assert_eq!(wire_component(&args.0), Err(NAMETOOLONG));
    args.0.pop();
    assert_eq!(wire_component(&args.0), Err(crate::xdr::BAD_XDR));
    Ok(())
}

fn trial_open(root: &Path, how: u32, verifier: u64, size: u64) -> Result<()> {
    trial_access(root, how, verifier, size, 3)
}

fn trial_access(root: &Path, how: u32, verifier: u64, size: u64, access: u32) -> Result<()> {
    // Fresh tables on every call, independent of the original session.
    let vol = Volume::new(root)?;
    let mut files = vol.compound(ClientId(11));
    files.set(Handle::Real(vol.root.clone()));
    let mut args = Output::default();
    args.words(&[0, access, 0, 0, 11]);
    args.opaque(b"owner")?;
    args.words(&[1, how]);
    if how >= 2 {
        args.quad(verifier);
    }
    if how != 2 {
        args.words(&[2, 16, 2, 12]);
        args.quad(size);
        args.word(0o600);
    }
    args.word(0);
    args.opaque(b"item")?;
    files.reclaimed()?;
    files.open(
        &mut Input(&args.0),
        &mut Output::default(),
        Budget::UNLIMITED,
    )
}

#[test]
fn exclusive_retry_after_revoking_read_and_reopening_volume() -> Result<()> {
    for how in [2, 3] {
        let root = std::env::temp_dir().join(format!(
            "glidenfs-write-only-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&root)?;
        let run = || -> Result<()> {
            trial_access(&root, how, 88, 0, 2)?;
            let path = root.join("item");
            std::fs::write(&path, b"do not truncate")?;
            let file = File::open(&path)?;
            fs::fchmod(&file, Mode::WUSR)?;
            trial_access(&root, how, 88, 0, 2)?;
            assert_eq!(trial_access(&root, how, 89, 0, 2), Err(EXIST));
            assert_eq!(std::fs::metadata(&path)?.mode() & 0o777, 0o200);
            if !rustix::process::geteuid().is_root() {
                assert_eq!(trial_access(&root, how, 88, 0, 1), Err(ACCESS));
            }
            fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
            assert_eq!(std::fs::read(&path)?, b"do not truncate");
            Ok(())
        };
        let result = run();
        std::fs::remove_dir_all(&root)?;
        result?;
    }
    Ok(())
}

#[test]
fn exclusive_retry_after_reopening_volume() -> Result<()> {
    for how in [2, 3] {
        let path =
            std::env::temp_dir().join(format!("glidenfs-excl-{:x}", u64::from_be_bytes(random()?)));
        std::fs::create_dir(&path)?;
        let run = || -> Result<()> {
            trial_open(&path, how, 88, 0)?;
            std::fs::write(path.join("item"), b"original bytes")?;
            trial_open(&path, how, 88, 0)?;
            assert_eq!(trial_open(&path, how, 89, 0), Err(EXIST));
            assert_eq!(trial_open(&path, 1, 0, 0), Err(EXIST));
            trial_open(&path, 0, 0, 7)?;
            assert_eq!(std::fs::read(path.join("item"))?, b"original bytes");
            trial_open(&path, 0, 0, 0)?;
            assert_eq!(std::fs::metadata(path.join("item"))?.len(), 0);
            Ok(())
        };
        let result = run();
        std::fs::remove_dir_all(path)?;
        result?;
    }
    Ok(())
}

#[test]
fn putfh_rejects_impossible_handle_lengths() -> Result<()> {
    let volume = Volume::new(&std::env::temp_dir())?;
    let mut files = volume.compound(ClientId(11));
    let mut put = |id: &[u8]| -> Result<()> {
        let mut args = Output::default();
        args.opaque(id)?;
        files.operation(
            22,
            &mut Input(&args.0),
            &mut Output::default(),
            Budget::UNLIMITED,
        )
    };
    for len in [0, 3, 7, 9, 15, 17, 128] {
        assert_eq!(put(&vec![0; len]), Err(BADHANDLE));
    }
    put(&volume.pseudo)?;
    put(&volume.root.id)?;
    Ok(())
}

#[test]
fn name_is_one_component() {
    assert_eq!(wire_component(&[0; 4]), Err(INVAL));
    for name in [b"..".as_slice(), b".", b"/", b"other/path", b"x\0y"] {
        let mut wire = Output::default();
        assert!(wire.opaque(name).is_ok());
        assert_eq!(wire_component(&wire.0), Err(BADNAME));
    }
}

#[test]
fn rapid_mutations_advance_change_even_within_one_clock_tick() -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "glidenfs-change-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&path)?;
    let volume = Volume::new(&path)?;
    std::fs::write(path.join("a"), b"1")?;
    let file = volume.open_child(&volume.root, b"a")?;
    let mut ops = volume.compound(crate::session::ClientId(1));
    let mut out = Output::default();
    let mut names = [b"a", b"b"];
    for i in 0..32 {
        ops.current = Some(crate::volume::Handle::Real(file.clone()));
        let before = file.change()?;
        let mut write = Output::default();
        write.words(&[0; 7]);
        write.opaque(&[i])?;
        ops.operation(38, &mut Input(&write.0), &mut out, Budget::UNLIMITED)?;
        assert_ne!(before, file.change()?);
        ops.current = Some(crate::volume::Handle::Real(volume.root.clone()));
        ops.operation(32, &mut Input(&[]), &mut out, Budget::UNLIMITED)?;
        let before = volume.root.change()?;
        let mut args = Output::default();
        for name in names {
            args.opaque(name)?;
        }
        ops.operation(29, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
        assert_ne!(before, volume.root.change()?);
        names.reverse();
    }
    std::fs::remove_dir_all(path)?;
    Ok(())
}
#[test]
fn parent_follows_rename_and_stops_at_export_root() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "glidenfs-parent-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&root)?;
    let run = || -> Result<()> {
        std::fs::create_dir(root.join("a"))?;
        std::fs::create_dir(root.join("b"))?;
        std::fs::create_dir(root.join("a/kid"))?;
        let volume = Volume::new(&root)?;
        let mut ops = volume.compound(ClientId(1));
        let a = volume.open_child(&volume.root, b"a")?;
        let b = volume.open_child(&volume.root, b"b")?;
        let kid = volume.open_child(&a, b"kid")?;
        std::os::unix::fs::symlink("a/kid", root.join("link"))?;
        ops.set(Handle::Real(volume.open_child(&volume.root, b"link")?));
        assert_eq!(ops.parent().err(), Some(SYMLINK));
        assert_eq!(
            ops.operation(
                52,
                &mut Input(&1u32.to_be_bytes()),
                &mut Output::default(),
                Budget::UNLIMITED,
            ),
            Err(NOTDIR)
        );
        ops.set(Handle::Real(kid.clone()));
        let mut invoke = |code, args: &[u8]| -> Result<Vec<u8>> {
            let mut out = Output::default();
            ops.operation(code, &mut Input(args), &mut out, Budget::UNLIMITED)?;
            Ok(out.0)
        };
        invoke(32, &[])?;
        std::fs::rename(root.join("a/kid"), root.join("b/kid"))?;
        invoke(52, &1u32.to_be_bytes())?;
        assert_eq!(invoke(10, &[]), Err(NO_FH));
        invoke(31, &[])?;
        invoke(16, &[])?;
        assert_eq!(Input(&invoke(10, &[])?).opaque(128)?, b.id);
        invoke(16, &[])?;
        assert_eq!(Input(&invoke(10, &[])?).opaque(128)?, volume.root.id);
        invoke(16, &[])?;
        assert_eq!(Input(&invoke(10, &[])?).opaque(128)?, volume.pseudo);
        assert_eq!(invoke(16, &[]), Err(NOENT));
        Ok(())
    };
    let result = run();
    std::fs::remove_dir_all(root)?;
    result
}

#[test]
fn unlinked_handle_expires_after_last_link() -> std::result::Result<(), String> {
    let path = std::env::temp_dir().join(format!(
        "glidenfs-node-{:x}",
        u64::from_be_bytes(random().map_err(|e| e.to_string())?)
    ));
    std::fs::create_dir(&path).map_err(|e| e.to_string())?;
    let run = || -> Result<()> {
        let volume = Volume::new(&path)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        let before = lock(&volume.handles)?.objects.len();
        std::fs::write(path.join("one"), b"hello")?;
        std::fs::hard_link(path.join("one"), path.join("two"))?;
        let node = volume.open_child(&volume.root, b"one")?;
        let unlink = |ops: &mut Files<'_>, name: &[u8]| -> Result<()> {
            let mut args = Output::default();
            args.opaque(name)?;
            ops.operation(
                28,
                &mut Input(&args.0),
                &mut Output::default(),
                Budget::UNLIMITED,
            )
        };
        std::fs::write(path.join("new"), b"other")?;
        ops.operation(
            32,
            &mut Input(&[]),
            &mut Output::default(),
            Budget::UNLIMITED,
        )?;
        for src in [b"two".as_slice(), b"new"] {
            // First rename is an alias. The second replaces one link.
            let mut rename = Output::default();
            rename.opaque(src)?;
            rename.opaque(b"one")?;
            ops.operation(
                29,
                &mut Input(&rename.0),
                &mut Output::default(),
                Budget::UNLIMITED,
            )?;
            assert!(!node.detached());
            assert!(Arc::ptr_eq(&volume.lookup(&node.id)?, &node));
        }
        unlink(&mut ops, b"one")?;
        assert!(volume.lookup(&node.id).is_ok());
        unlink(&mut ops, b"two")?;
        assert!(matches!(volume.lookup(&node.id), Err(STALE)));
        assert_eq!(lock(&volume.handles)?.objects.len(), before);
        Ok(())
    };
    let result = run();
    std::fs::remove_dir_all(path).map_err(|e| e.to_string())?;
    result.map_err(|s| format!("{s:?}"))
}

// Adversarial confinement tests (namespace lane). The export is a
// subdirectory of a scratch tree; "outside" is a sibling the host owns.
pub(super) struct Escape {
    pub(super) base: std::path::PathBuf,
    pub(super) export: std::path::PathBuf,
    pub(super) outside: std::path::PathBuf,
}
impl Escape {
    pub(super) fn new() -> Result<Self> {
        let base = std::env::temp_dir().join(format!(
            "glidenfs-escape-{:x}",
            u64::from_be_bytes(random()?)
        ));
        let export = base.join("export");
        let outside = base.join("outside");
        std::fs::create_dir_all(&export)?;
        std::fs::create_dir_all(&outside)?;
        std::fs::write(outside.join("secret"), b"secret")?;
        Ok(Self {
            base,
            export,
            outside,
        })
    }
}
impl Drop for Escape {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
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
#[test]
fn lookupp_after_directory_leaves_the_export_never_reaches_outside() -> Result<()> {
    let e = Escape::new()?;
    std::fs::create_dir_all(e.export.join("a/kid"))?;
    let volume = Volume::new(&e.export)?;
    let a = volume.open_child(&volume.root, b"a")?;
    let kid = volume.open_child(&a, b"kid")?;
    let mut ops = volume.compound(ClientId(1));
    // Host side: move the pinned directory out of the export.
    std::fs::rename(e.export.join("a/kid"), e.outside.join("kid"))?;
    for _ in 0..2 {
        ops.set(Handle::Real(kid.clone()));
        // LOOKUPP must refuse: its parent is now outside the export.
        let got = op(&mut ops, 16, &[]);
        assert!(got.is_err(), "LOOKUPP escaped the export: {got:?}");
        let got = op(&mut ops, 52, &1u32.to_be_bytes());
        assert!(got.is_err(), "SECINFO_NO_NAME parent escaped: {got:?}");
    }
    // Moving the whole directory under a pinned export directory is
    // legitimate and must follow the new parent.
    std::fs::rename(e.outside.join("kid"), e.export.join("kid"))?;
    ops.set(Handle::Real(kid.clone()));
    op(&mut ops, 16, &[])?;
    assert!(matches!(&ops.current, Some(Handle::Real(n)) if Arc::ptr_eq(n, &volume.root)));
    Ok(())
}

// Invariant: no filehandle reaches an object outside its export (RFC 8881
// 4.2.2: an object no longer in the export is NFS4ERR_STALE).
#[test]
fn a_held_handle_whose_directory_left_the_export_is_stale() -> Result<()> {
    let e = Escape::new()?;
    std::fs::create_dir_all(e.export.join("a/kid"))?;
    std::fs::write(e.export.join("a/kid/child"), b"in")?;
    std::fs::write(e.export.join("a/file"), b"in")?;
    let volume = Volume::new(&e.export)?;
    let a = volume.open_child(&volume.root, b"a")?;
    let kid = volume.open_child(&a, b"kid")?;
    let file = volume.open_child(&a, b"file")?;
    let mut ops = volume.compound(ClientId(1));
    let putfh = |ops: &mut Files<'_>, id: &[u8]| op(ops, 22, &name(id)?);
    // Both handles resolve while inside the export.
    putfh(&mut ops, &kid.id)?;
    op(&mut ops, 15, &name(b"child")?)?;
    putfh(&mut ops, &file.id)?;
    // Host side: the directory and the file leave the export.
    std::fs::rename(e.export.join("a/kid"), e.outside.join("kid"))?;
    std::fs::rename(e.export.join("a/file"), e.outside.join("file"))?;
    for h in [&kid, &file] {
        assert_eq!(putfh(&mut ops, &h.id).err(), Some(STALE));
    }
    // A directory moved within the export keeps working.
    std::fs::rename(e.outside.join("kid"), e.export.join("kid"))?;
    putfh(&mut ops, &kid.id)?;
    op(&mut ops, 15, &name(b"child")?)?;
    std::fs::create_dir(e.export.join("d1"))?;
    let d = volume.open_child(&volume.root, b"d1")?;
    std::fs::rename(e.export.join("d1"), e.export.join("a/d2"))?;
    putfh(&mut ops, &d.id)?;
    Ok(())
}

// Cost of the containment check on the PUTFH path. Run with
// `cargo test --release -- --ignored --nocapture containment_cost`.
#[test]
#[ignore]
fn containment_cost() -> Result<()> {
    let e = Escape::new()?;
    std::fs::create_dir_all(e.export.join("a/b/c/d"))?;
    let volume = Volume::new(&e.export)?;
    let mut node = volume.root.clone();
    for n in [&b"a"[..], b"b", b"c", b"d"] {
        node = volume.open_child(&node, n)?;
    }
    let time = |f: &dyn Fn() -> Result<()>| -> Result<(u128, u128)> {
        let mut per = Vec::new();
        for _ in 0..30 {
            let t = std::time::Instant::now();
            for _ in 0..20_000 {
                f()?;
            }
            per.push(t.elapsed().as_nanos() / 20_000);
        }
        per.sort_unstable();
        Ok((
            per.get(15).copied().unwrap_or(0),
            per.get(28).copied().unwrap_or(0),
        ))
    };
    let before = time(&|| volume.pinned(&node.id).map(|_| ()))?;
    let after = time(&|| volume.lookup(&node.id).map(|_| ()))?;
    let parent = volume.lookup(&node.id)?;
    let lookup = time(&|| Volume::child_descriptor(&parent, b".").map(|_| ()))?;
    println!(
        "PUTFH ns/op (p50,p95) before={before:?} after={after:?}; reference openat2 {lookup:?}"
    );
    Ok(())
}

#[test]
fn lookupp_of_a_directory_moved_to_the_exports_parent_is_refused() -> Result<()> {
    let e = Escape::new()?;
    std::fs::create_dir(e.export.join("d"))?;
    let volume = Volume::new(&e.export)?;
    let d = volume.open_child(&volume.root, b"d")?;
    let mut ops = volume.compound(ClientId(1));
    // Parent of the moved directory is the export root's own parent.
    std::fs::rename(e.export.join("d"), e.base.join("d"))?;
    ops.set(Handle::Real(d));
    assert!(op(&mut ops, 16, &[]).is_err());
    Ok(())
}

#[test]
fn symlink_handles_never_traverse_or_mutate_their_target() -> Result<()> {
    let e = Escape::new()?;
    std::os::unix::fs::symlink(&e.outside, e.export.join("out"))?;
    std::os::unix::fs::symlink("..", e.export.join("up"))?;
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    for link in [b"out".as_slice(), b"up"] {
        ops.set(Handle::Real(volume.root.clone()));
        op(&mut ops, 15, &name(link)?)?;
        let sym = ops.current.clone();
        assert!(matches!(&sym, Some(Handle::Real(n)) if n.kind == fs::FileType::Symlink));
        // Every namespace operation through the symlink handle fails.
        for target in [&b"secret"[..], b"..", b"x"] {
            ops.current = sym.clone();
            let Ok(args) = name(target) else { continue };
            assert!(op(&mut ops, 15, &args).is_err());
            ops.current = sym.clone();
            assert!(op(&mut ops, 28, &args).is_err());
        }
        ops.current = sym.clone();
        assert!(op(&mut ops, 16, &[]).is_err());
        // READLINK reveals text only; it does not follow.
        ops.current = sym.clone();
        op(&mut ops, 27, &[])?;
    }
    assert_eq!(std::fs::read(e.outside.join("secret"))?, b"secret");
    assert_eq!(std::fs::read_dir(&e.outside)?.count(), 1);
    // LOOKUP of the name "secret" through a path-shaped name is not a component.
    ops.set(Handle::Real(volume.root.clone()));
    assert_eq!(op(&mut ops, 15, &name(b"out/secret")?).err(), Some(BADNAME));
    Ok(())
}

#[test]
fn symlink_swapped_between_lookup_and_next_operation_does_not_escape() -> Result<()> {
    let e = Escape::new()?;
    std::fs::create_dir(e.export.join("d"))?;
    std::fs::write(e.export.join("d/inner"), b"in")?;
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    op(&mut ops, 15, &name(b"d")?)?;
    let d = ops.current.clone();
    // Host swaps the directory for a symlink to the outside tree.
    std::fs::rename(e.export.join("d"), e.base.join("d-moved"))?;
    std::os::unix::fs::symlink(&e.outside, e.export.join("d"))?;
    // The held handle still names the original directory object.
    ops.current = d.clone();
    assert!(op(&mut ops, 15, &name(b"secret")?).is_err());
    ops.current = d;
    op(&mut ops, 15, &name(b"inner")?)?;
    // A fresh LOOKUP of the swapped name yields the symlink, not its target.
    ops.set(Handle::Real(volume.root.clone()));
    op(&mut ops, 15, &name(b"d")?)?;
    assert!(matches!(&ops.current, Some(Handle::Real(n)) if n.kind == fs::FileType::Symlink));
    assert!(op(&mut ops, 15, &name(b"secret")?).is_err());
    // Swap during the opposite order: LOOKUP symlink-to-be after planting.
    std::fs::remove_file(e.export.join("d"))?;
    std::os::unix::fs::symlink(&e.outside, e.export.join("late"))?;
    ops.set(Handle::Real(volume.root.clone()));
    op(&mut ops, 15, &name(b"late")?)?;
    assert!(op(&mut ops, 15, &name(b"secret")?).is_err());
    Ok(())
}

#[test]
fn open_through_a_planted_symlink_is_refused() -> Result<()> {
    let e = Escape::new()?;
    std::os::unix::fs::symlink(e.outside.join("secret"), e.export.join("s"))?;
    let volume = Volume::new(&e.export)?;
    let node = volume.open_child(&volume.root, b"s")?;
    assert_eq!(reopen(&node, 1).err(), Some(SYMLINK));
    Ok(())
}

#[test]
fn lookup_and_link_on_a_non_directory_current_handle() -> Result<()> {
    let e = Escape::new()?;
    std::os::unix::fs::symlink(&e.outside, e.export.join("l"))?;
    std::fs::write(e.export.join("f"), b"x")?;
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    for (object, status) in [(&b"l"[..], 10029), (b"f", 20)] {
        ops.set(Handle::Real(volume.open_child(&volume.root, object)?));
        assert_eq!(op(&mut ops, 15, &name(b"x")?).err(), Some(Status(status)));
    }
    // LINK: source regular file saved, destination directory is a symlink.
    ops.set(Handle::Real(volume.open_child(&volume.root, b"f")?));
    op(&mut ops, 32, &[])?;
    ops.set(Handle::Real(volume.open_child(&volume.root, b"l")?));
    assert_eq!(op(&mut ops, 11, &name(b"x")?).err(), Some(SYMLINK));
    assert!(!e.outside.join("x").exists());
    Ok(())
}

// RFC 8881 §4.2.2: persistent handles survive a restart; §4.2.3 volatile
// ones may expire at any time. Only a recovery export keeps its ids
// across restarts, so only it may advertise FH4_PERSISTENT.
#[test]
fn fh_expire_type_describes_the_handles_the_export_really_gives() -> Result<()> {
    let e = Escape::new()?;
    let expire = |volume: &Volume| -> Result<u32> {
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        let mut args = Output::default();
        attrs::bitmap(&mut args, 1 << 2)?;
        let out = op(&mut ops, 9, &args.0)?;
        Input(out.get(out.len() - 4..).ok_or(BAD_XDR)?).word()
    };
    let volume = Volume::new(&e.export)?;
    assert!(volume.recovery.is_none());
    assert_eq!(expire(&volume)?, attrs::fh_expire_type(false));
    assert_eq!(attrs::fh_expire_type(false), 2); // FH4_VOLATILE_ANY
    assert_eq!(attrs::fh_expire_type(true), 0); // FH4_PERSISTENT
    Ok(())
}

// RFC 8881 §14.4 and §5.8.2.11. Names are bytes. The departure from
// "UTF-8 only" is declared with FSCHARSET_CAP4_CONTAINS_NON_UTF8.
#[test]
fn non_utf8_names_round_trip_and_fs_charset_cap_declares_them() -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let e = Escape::new()?;
    let raw: &[u8] = b"\xff\xfe-latin1-\xe9";
    std::fs::write(e.export.join(std::ffi::OsStr::from_bytes(raw)), b"x")?;
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    let mut args = Output::default();
    attrs::bitmap(&mut args, 1 << 76)?;
    let out = op(&mut ops, 9, &args.0)?;
    assert_eq!(Input(out.get(out.len() - 4..).ok_or(BAD_XDR)?).word()?, 1);
    // LOOKUP by the same bytes finds the file, and READDIR returns them unchanged.
    op(&mut ops, 15, &name(raw)?)?;
    ops.set(Handle::Real(volume.root.clone()));
    let mut list = Output::default();
    list.quad(0);
    list.quad(0);
    list.words(&[4096, 4096]);
    attrs::bitmap(&mut list, 0)?;
    let out = op(&mut ops, 26, &list.0)?;
    assert!(out.windows(raw.len()).any(|w| w == raw));
    Ok(())
}

type Page = (u64, Vec<(u64, Vec<u8>)>, bool);
// One READDIR page: (verifier, [(cookie, name)], eof).
fn page(ops: &mut Files<'_>, cookie: u64, verifier: u64) -> Result<Page> {
    let mut args = Output::default();
    args.quad(cookie);
    args.quad(verifier);
    args.words(&[4096, 160]);
    attrs::bitmap(&mut args, 0)?;
    let out = op(ops, 26, &args.0)?;
    let mut x = Input(&out);
    let verifier = x.quad()?;
    let mut entries = Vec::new();
    while x.word()? == 1 {
        let cookie = x.quad()?;
        let name = x.opaque(255)?.to_vec();
        x.take(8)?; // empty attribute bitmap and value
        entries.push((cookie, name));
    }
    Ok((verifier, entries, x.word()? == 1))
}

// RFC 8881 §18.23.3: the cookie SHOULD NOT change when the directory is
// modified. Continuing with the last issued cookie after an unrelated
// mutation (here: removing an entry already returned) must return every
// remaining entry exactly once, not NFS4ERR_NOT_SAME.
#[test]
fn readdir_continuation_survives_an_unrelated_mutation() -> Result<()> {
    let e = Escape::new()?;
    let names: Vec<Vec<u8>> = (0..40)
        .map(|i| format!("entry-{i:03}").into_bytes())
        .collect();
    for n in &names {
        std::fs::write(
            e.export.join(std::str::from_utf8(n).map_err(|_| BAD_XDR)?),
            b"",
        )?;
    }
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    let (mut cookie, mut verifier) = (0, 0);
    let mut seen = Vec::new();
    for pages in 0.. {
        assert!(pages < 100, "listing does not terminate");
        ops.set(Handle::Real(volume.root.clone()));
        let (next, entries, eof) = page(&mut ops, cookie, verifier)?;
        verifier = next;
        seen.extend(entries.iter().map(|(_, n)| n.clone()));
        if eof {
            break;
        }
        cookie = entries.last().ok_or(BAD_XDR)?.0;
        // Unrelated to the continuation: an entry the client already holds.
        let first = &entries.first().ok_or(BAD_XDR)?.1;
        op(&mut ops, 28, &name(first)?)?;
    }
    seen.sort();
    assert_eq!(seen, names);
    Ok(())
}

#[test]
fn readdir_continuation_after_its_anchor_vanishes_is_not_same() -> Result<()> {
    let e = Escape::new()?;
    for i in 0..40 {
        std::fs::write(e.export.join(format!("entry-{i:03}")), b"")?;
    }
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
    let (verifier, entries, eof) = page(&mut ops, 0, 0)?;
    assert!(!eof);
    let (cookie, last) = entries.last().ok_or(BAD_XDR)?.clone();
    op(&mut ops, 28, &name(&last)?)?;
    assert_eq!(page(&mut ops, cookie, verifier).err(), Some(NOT_SAME));
    // A cookie the server never issued stays NOT_SAME once the verifier is stale.
    assert_eq!(page(&mut ops, cookie + 1, verifier).err(), Some(NOT_SAME));
    Ok(())
}

#[test]
fn readlink_of_a_non_symlink_is_wrong_type() -> Result<()> {
    let e = Escape::new()?;
    std::fs::write(e.export.join("f"), b"x")?;
    std::fs::create_dir(e.export.join("d"))?;
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Pseudo);
    assert_eq!(op(&mut ops, 27, &[]).err(), Some(WRONG_TYPE));
    for object in [b"f", b"d"] {
        ops.set(Handle::Real(volume.open_child(&volume.root, object)?));
        assert_eq!(op(&mut ops, 27, &[]).err(), Some(WRONG_TYPE));
    }
    Ok(())
}

// RFC 8881 §18.9: only a directory cannot be the source of a LINK.
#[test]
fn link_of_a_fifo_makes_a_second_name_for_the_same_object() -> Result<()> {
    let e = Escape::new()?;
    fs::mknodat(
        fs::CWD,
        e.export.join("p"),
        fs::FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )?;
    let volume = Volume::new(&e.export)?;
    let mut ops = volume.compound(ClientId(1));
    let fifo = volume.open_child(&volume.root, b"p")?;
    ops.set(Handle::Real(fifo.clone()));
    op(&mut ops, 32, &[])?;
    ops.set(Handle::Real(volume.root.clone()));
    op(&mut ops, 11, &name(b"p2")?)?;
    let (a, b) = (
        std::fs::metadata(e.export.join("p"))?,
        std::fs::metadata(e.export.join("p2"))?,
    );
    assert_eq!((a.ino(), a.nlink()), (b.ino(), 2));
    Ok(())
}
