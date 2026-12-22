use super::*;
use crate::status::{ACCESS, EXIST, NO_SPACE, SERVERFAULT, STALE};
use crate::{ids::ClientId, volume::tests::Served};

fn fixture(limit: usize, test: impl FnOnce(&Served, &Path) -> Result<()>) -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "glidenfs-cache-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&root)?;
    let run = || -> Result<()> {
        std::fs::write(root.join("first"), b"")?;
        std::fs::write(root.join("second"), b"")?;
        let volume = Served::new(&root)?;
        volume.export.set_handle_limit(limit);
        test(&volume, &root)
    };
    let result = run();
    std::fs::remove_dir_all(root)?;
    result
}

fn call(files: &mut Files<'_>, op: u32, args: &[u8]) -> Result<Vec<u8>> {
    let mut out = Output::default();
    files.operation(op, &mut Input(args), &mut out, Budget::UNLIMITED)?;
    Ok(out.0)
}

#[test]
fn pending_unstable_write_protects_an_idle_handle_until_commit() -> Result<()> {
    fixture(1, |volume, root| {
        let id = volume.child(volume.root_id(), b"first")?;
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(id));
        let mut args = Output::default();
        args.words(&[0; 7]); // anonymous stateid, offset zero, UNSTABLE4
        args.opaque(b"data")?;
        let reply = call(&mut files, 38, &args.0)?;
        let mut x = Input(&reply);
        assert_eq!((x.word()?, x.word()?), (4, 0));
        let change = volume.change(id);

        // Losing the witness would lose its writeback error cursor, so
        // nothing can be given up: no retry would end.
        for _ in 0..3 {
            assert_eq!(volume.child(volume.root_id(), b"second"), Err(SERVERFAULT));
        }
        assert!(volume.resident(id));
        assert_eq!(call(&mut files, 5, &[0; 12])?, volume.verifier);
        volume.child(volume.root_id(), b"second")?;
        assert!(!volume.resident(id));
        assert_eq!(volume.resolve(id)?, id);
        assert_eq!(volume.change(id), change);
        assert_eq!(std::fs::read(root.join("first"))?, b"data");
        Ok(())
    })
}

#[test]
fn a_saved_handle_given_up_is_found_again_at_restorefh() -> Result<()> {
    fixture(1, |volume, _| {
        let first = volume.child(volume.root_id(), b"first")?;
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(first));
        call(&mut files, 32, &[])?; // SAVEFH
        volume.child(volume.root_id(), b"second")?;
        assert!(!volume.resident(first));
        call(&mut files, 31, &[])?; // RESTOREFH
        assert_eq!(files.object()?, first);
        assert!(volume.resident(first));
        Ok(())
    })
}

#[test]
fn rejected_replacements_preserve_handles_across_eviction() -> Result<()> {
    fixture(2, |volume, root| {
        std::fs::create_dir(root.join("empty"))?;
        std::fs::create_dir_all(root.join("full/nested"))?;
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(volume.root_id()));
        call(&mut files, 32, &[])?;
        let mut handles = Vec::new();
        for name in ["first", "empty", "full"] {
            let id = volume.child(volume.root_id(), name.as_bytes())?;
            handles.push((name, id, volume.change(id)));
        }
        let before = volume.change(volume.root_id());
        for (old, new) in [("first", "empty"), ("empty", "first"), ("empty", "full")] {
            let mut args = Output::default();
            args.opaque(old.as_bytes())?;
            args.opaque(new.as_bytes())?;
            assert_eq!(call(&mut files, 29, &args.0), Err(EXIST));
            assert_eq!(volume.change(volume.root_id()), before);
            for (name, id, change) in &handles {
                assert_eq!(volume.resolve(*id)?, *id);
                assert_eq!(volume.change(*id), *change);
                assert_eq!(
                    volume.inode(*id)?,
                    std::fs::metadata(root.join(name))?.ino()
                );
            }
            assert!(root.join("full/nested").is_dir());
        }
        Ok(())
    })
}

#[test]
fn lookupp_resolves_an_evicted_parent_while_the_child_is_current() -> Result<()> {
    fixture(2, |volume, root| {
        std::fs::create_dir_all(root.join("parent/child"))?;
        let mut files = volume.compound(ClientId(1));
        let parent = volume.child(volume.root_id(), b"parent")?;
        files.set(Handle::Real(volume.child(parent, b"child")?));
        volume.child(volume.root_id(), b"first")?;
        assert!(!volume.resident(parent));
        call(&mut files, 16, &[])?; // LOOKUPP
        assert_eq!(files.object()?, parent);
        Ok(())
    })
}

#[test]
fn full_catalog_rejects_a_new_name_before_evicting_an_idle_handle() -> Result<()> {
    fixture(1, |volume, _| {
        volume.set_name_budget(1)?;
        let first = volume.child(volume.root_id(), b"first")?;
        assert_eq!(volume.child(volume.root_id(), b"second"), Err(SERVERFAULT));
        assert!(volume.resident(first));
        assert_eq!(volume.child(volume.root_id(), b"first")?, first);
        volume.set_name_budget(1)?;
        volume.child(volume.root_id(), b"second")?;
        assert!(!volume.resident(first));
        assert_eq!(volume.resolve(first)?, first);
        Ok(())
    })
}

#[test]
fn create_reserves_before_publication_and_refunds_failed_syscalls() -> Result<()> {
    fixture(1, |volume, root| {
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(volume.root_id()));
        let mkdir = |name: &[u8]| -> Result<Vec<u8>> {
            let mut args = Output::default();
            args.word(2); // NF4DIR
            args.opaque(name)?;
            args.words(&[0, 0]); // no attributes
            Ok(args.0)
        };
        let create = mkdir(b"dir")?;
        let before = volume.change(volume.root_id());
        volume.set_name_budget(0)?;
        assert_eq!(call(&mut files, 6, &create), Err(NO_SPACE));
        assert!(!root.join("dir").try_exists()?);
        volume.set_name_budget(1)?;
        std::fs::create_dir(root.join("second-dir"))?;
        assert_eq!(call(&mut files, 6, &mkdir(b"second-dir")?), Err(EXIST));
        assert_eq!(volume.change(volume.root_id()), before);
        // One name of room left: nothing above kept it.
        call(&mut files, 6, &create)?;
        assert!(root.join("dir").is_dir());
        assert_ne!(volume.change(volume.root_id()), before);
        let id = files.object()?;
        files.set(Handle::Real(volume.root_id()));
        let mut remove = Output::default();
        remove.opaque(b"dir")?;
        call(&mut files, 28, &remove.0)?;
        assert_eq!(volume.resolve(id), Err(STALE));
        call(&mut files, 6, &mkdir(b"again")?)?;
        Ok(())
    })
}

#[test]
fn directory_changes_keep_export_scannable() -> Result<()> {
    fixture(4, |_, root| {
        let dir = root.join("existing");
        std::fs::create_dir(&dir)?;
        let volume = Served::over(Volume::ephemeral(root, 1)?)?;
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(volume.root_id()));
        let mut args = Output::default();
        args.word(2);
        args.opaque(b"new")?;
        args.words(&[2, 0, 2, 4, 0o600]);
        let create = call(&mut files, 6, &args.0);
        assert!(!root.join("new").try_exists()?);
        assert_eq!(create, Err(ACCESS));

        let id = volume.child(volume.root_id(), b"existing")?;
        let before = volume.change(id);
        files.set(Handle::Real(id));
        let mut args = Output::default();
        args.words(&[0, 0, 0, 0, 2, 0, 2, 4, 0o300]);
        assert_eq!(call(&mut files, 34, &args.0), Err(ACCESS));
        assert_eq!(volume.change(id), before);
        // Another test's fork inherits every open descriptor until its exec,
        // and a flock outlives the closed descriptor while any copy is open.
        // Hold such a copy across the restart: the rescan must not depend on
        // when other threads' children exec.
        let forked_copy = volume.export.volume.root.file.try_clone()?;
        drop(volume);
        Volume::ephemeral(root, 1)?;
        drop(forked_copy);
        Ok(())
    })
}

#[test]
fn unseen_alias_keeps_handle_reopenable_after_remove() -> Result<()> {
    fixture(1, |_, root| {
        std::fs::hard_link(root.join("first"), root.join("other"))?;
        let volume = Served::over(Volume::ephemeral(root, 1)?)?;
        volume.export.set_handle_limit(1);
        let id = volume.child(volume.root_id(), b"first")?;
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(volume.root_id()));
        let mut arg = Output::default();
        arg.opaque(b"first")?;
        call(&mut files, 28, &arg.0)?;
        volume.child(volume.root_id(), b"second")?;
        assert!(!volume.resident(id));
        assert_eq!(
            volume.inode(id)?,
            std::fs::metadata(root.join("other"))?.ino()
        );
        Ok(())
    })
}

#[test]
fn refuse_names_shared_across_export_boundaries() -> Result<()> {
    fixture(1, |_, root| {
        let dir = root.join("volume");
        std::fs::create_dir(&dir)?;
        std::fs::hard_link(root.join("first"), dir.join("alias"))?;
        assert!(Volume::ephemeral(&dir, 1).is_err());
        Ok(())
    })
}

#[test]
fn oversized_catalog_fails_before_serving() -> Result<()> {
    fixture(1, |_, root| {
        assert!(Volume::ephemeral(root, 1 << 20).is_err());
        Ok(())
    })
}
