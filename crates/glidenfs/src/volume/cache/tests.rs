use super::*;
use crate::status::{ACCESS, DELAY, EXIST, NO_SPACE, SERVERFAULT, STALE};

fn fixture(limit: usize, test: impl FnOnce(&Volume, &Path) -> Result<()>) -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "glidenfs-cache-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&root)?;
    let run = || -> Result<()> {
        std::fs::write(root.join("first"), b"")?;
        std::fs::write(root.join("second"), b"")?;
        let volume = Volume::new(&root)?;
        lock(&volume.handles)?.limit = limit;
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
fn pending_unstable_write_protects_an_idle_node_until_commit() -> Result<()> {
    fixture(1, |volume, root| {
        let (id, change) = {
            let node = volume.open_child(&volume.root, b"first")?;
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node.clone()));
            let mut args = Output::default();
            args.words(&[0; 7]); // anonymous stateid, offset zero, UNSTABLE4
            args.opaque(b"data")?;
            let reply = call(&mut files, 38, &args.0)?;
            let mut x = Input(&reply);
            assert_eq!((x.word()?, x.word()?), (4, 0));
            assert_eq!(x.fixed::<8>()?, volume.verifier);
            x.end()?;
            (node.id.clone(), node.change()?)
        };

        // Only the resident maps still own the node. Losing the witness
        // here would also lose its independent writeback error cursor.
        let free = lock(&volume.handles)?.catalog.free;
        for _ in 0..3 {
            assert!(matches!(
                volume.open_child(&volume.root, b"second"),
                Err(DELAY)
            ));
            assert_eq!(lock(&volume.handles)?.catalog.free, free);
        }
        {
            let node = volume.pinned(&id)?.ok_or(STALE)?;
            assert!(!lock(&node.pending)?.is_empty());
            let mut files = volume.compound(ClientId(2));
            files.set(Handle::Real(node.clone()));
            assert_eq!(call(&mut files, 5, &[0; 12])?, volume.verifier);
            assert!(lock(&node.pending)?.is_empty());
        }
        volume.open_child(&volume.root, b"second")?;
        assert!(volume.pinned(&id)?.is_none());
        assert_eq!(volume.lookup(&id)?.change()?, change);
        assert_eq!(lock(&volume.handles)?.catalog.free, free - 1);
        assert_eq!(std::fs::read(root.join("first"))?, b"data");
        Ok(())
    })
}

#[test]
fn saved_handle_blocks_cold_putfh_until_the_compound_finishes() -> Result<()> {
    fixture(1, |volume, _| {
        let first = volume.open_child(&volume.root, b"first")?.id.clone();
        let mut put = Output::default();
        put.opaque(&first)?;
        let second = {
            let mut files = volume.compound(ClientId(1));
            let node = volume.open_child(&volume.root, b"second")?;
            let id = node.id.clone();
            files.set(Handle::Real(node));
            call(&mut files, 32, &[])?; // SAVEFH
            call(&mut files, 24, &[])?; // PUTROOTFH drops the current reference
            assert!(volume.pinned(&first)?.is_none());
            assert_eq!(call(&mut files, 22, &put.0), Err(DELAY));
            assert!(volume.pinned(&id)?.is_some());
            id
        };
        let mut retry = volume.compound(ClientId(1));
        call(&mut retry, 22, &put.0)?;
        assert_eq!(retry.node()?.id, first);
        assert!(volume.pinned(&second)?.is_none());
        Ok(())
    })
}

#[test]
fn rejected_replacements_preserve_handles_across_eviction() -> Result<()> {
    fixture(2, |volume, root| {
        std::fs::create_dir(root.join("empty"))?;
        std::fs::create_dir_all(root.join("full/nested"))?;
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(volume.root.clone()));
        call(&mut files, 32, &[])?;
        let mut handles = Vec::new();
        for name in ["first", "empty", "full"] {
            let node = volume.open_child(&volume.root, name.as_bytes())?;
            handles.push((name, node.id.clone(), node.change()?));
        }
        let before = volume.root.change()?;
        for (old, new) in [("first", "empty"), ("empty", "first"), ("empty", "full")] {
            let mut args = Output::default();
            args.opaque(old.as_bytes())?;
            args.opaque(new.as_bytes())?;
            assert_eq!(call(&mut files, 29, &args.0), Err(EXIST));
            assert_eq!(volume.root.change()?, before);
            for (name, id, change) in &handles {
                let node = volume.lookup(id)?;
                assert!(!node.detached());
                assert_eq!(node.change()?, *change);
                assert!(node.key == Key::from(&std::fs::metadata(root.join(name))?));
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
        let (id, key) = {
            let parent = volume.open_child(&volume.root, b"parent")?;
            files.set(Handle::Real(volume.open_child(&parent, b"child")?));
            (parent.id.clone(), parent.key)
        };
        volume.open_child(&volume.root, b"first")?;
        assert!(volume.pinned(&id)?.is_none());
        assert!(!lock(&volume.handles)?.objects.contains_key(&key));
        call(&mut files, 16, &[])?; // LOOKUPP
        let restored = files.node()?;
        assert_eq!(restored.id, id);
        assert!(restored.key == key);
        Ok(())
    })
}

#[test]
fn full_catalog_rejects_a_new_name_before_evicting_an_idle_node() -> Result<()> {
    fixture(1, |volume, root| {
        lock(&volume.handles)?.catalog.free = 1;
        let first = volume.open_child(&volume.root, b"first")?.id.clone();
        let second = Key::from(&std::fs::metadata(root.join("second"))?);
        assert!(matches!(
            volume.open_child(&volume.root, b"second"),
            Err(SERVERFAULT)
        ));
        assert!(volume.pinned(&first)?.is_some());
        {
            let handles = lock(&volume.handles)?;
            assert_eq!(handles.catalog.free, 0);
            assert!(!handles.objects.contains_key(&second));
        }
        assert_eq!(volume.open_child(&volume.root, b"first")?.id, first);
        lock(&volume.handles)?.catalog.free = 1;
        volume.open_child(&volume.root, b"second")?;
        assert!(volume.pinned(&first)?.is_none());
        assert_eq!(volume.lookup(&first)?.id, first);
        Ok(())
    })
}

#[test]
fn create_reserves_before_publication_and_refunds_failed_syscalls() -> Result<()> {
    fixture(1, |volume, root| {
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(volume.root.clone()));
        let mkdir = |name: &[u8]| -> Result<Vec<u8>> {
            let mut args = Output::default();
            args.word(2); // NF4DIR
            args.opaque(name)?;
            args.words(&[0, 0]); // no attributes
            Ok(args.0)
        };
        let create = mkdir(b"dir")?;
        let held = volume.open_child(&volume.root, b"first")?;
        let before = volume.root.change()?;
        let refused = lock(&volume.handles)?.catalog.refused.get();
        assert_eq!(call(&mut files, 6, &create), Err(DELAY));
        assert!(
            lock(&volume.handles)?.catalog.refused.get() > refused,
            "a full handle table is counted"
        );
        assert!(!root.join("dir").try_exists()?);
        drop(held);

        lock(&volume.handles)?.catalog.free = 0;
        let refused = lock(&volume.handles)?.catalog.refused.get();
        assert_eq!(call(&mut files, 6, &create), Err(NO_SPACE));
        assert!(lock(&volume.handles)?.catalog.refused.get() > refused);
        assert!(!root.join("dir").try_exists()?);
        lock(&volume.handles)?.catalog.free = 1;
        assert_eq!(call(&mut files, 6, &mkdir(b"second")?), Err(EXIST));
        assert_eq!(volume.root.change()?, before);
        {
            let handles = lock(&volume.handles)?;
            assert_eq!(handles.reservations, 0);
            assert!(handles.catalog.reserved.is_empty());
            assert_eq!(handles.catalog.free, 1);
        }
        call(&mut files, 6, &create)?;
        assert!(root.join("dir").is_dir());
        assert_ne!(volume.root.change()?, before);
        let id = files.node()?.id.clone();
        files.set(Handle::Real(volume.root.clone()));
        volume.open_child(&volume.root, b"first")?;
        assert!(volume.pinned(&id)?.is_none());
        assert_eq!(
            volume.lookup(&id)?.key.1,
            std::fs::metadata(root.join("dir"))?.ino()
        );
        let mut remove = Output::default();
        remove.opaque(b"dir")?;
        call(&mut files, 28, &remove.0)?;
        assert!(matches!(volume.lookup(&id), Err(STALE)));
        assert_eq!(lock(&volume.handles)?.catalog.free, 1);
        Ok(())
    })
}

#[test]
fn directory_changes_keep_export_scannable() -> Result<()> {
    fixture(4, |_, root| {
        let dir = root.join("existing");
        std::fs::create_dir(&dir)?;
        let volume = Volume::ephemeral(root, 1)?;
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(volume.root.clone()));
        let mut args = Output::default();
        args.word(2);
        args.opaque(b"new")?;
        args.words(&[2, 0, 2, 4, 0o600]);
        let create = call(&mut files, 6, &args.0);
        assert!(!root.join("new").try_exists()?);
        assert_eq!(create, Err(ACCESS));

        let node = volume.open_child(&volume.root, b"existing")?;
        let before = node.change()?;
        files.set(Handle::Real(node.clone()));
        let mut args = Output::default();
        args.words(&[0, 0, 0, 0, 2, 0, 2, 4, 0o300]);
        assert_eq!(call(&mut files, 34, &args.0), Err(ACCESS));
        assert_eq!(node.change()?, before);
        // Another test's fork inherits every open descriptor until its exec,
        // and a flock outlives the closed descriptor while any copy is open.
        // Hold such a copy across the restart: the rescan must not depend on
        // when other threads' children exec.
        let forked_copy = volume.root.file.try_clone()?;
        drop(files);
        drop(node);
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
        let volume = Volume::ephemeral(root, 1)?;
        lock(&volume.handles)?.limit = 1;
        let id = volume.open_child(&volume.root, b"first")?.id.clone();
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(volume.root.clone()));
        let mut arg = Output::default();
        arg.opaque(b"first")?;
        call(&mut files, 28, &arg.0)?;
        volume.open_child(&volume.root, b"second")?;
        assert!(volume.pinned(&id)?.is_none());
        assert_eq!(
            volume.lookup(&id)?.key.1,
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
