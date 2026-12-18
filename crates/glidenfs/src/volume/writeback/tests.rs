use super::*;

fn fixture(test: impl FnOnce(&Volume, &Arc<Node>, &Path) -> Result<()>) -> Result<()> {
    let root =
        std::env::temp_dir().join(format!("glidenfs-sync-{:x}", u64::from_be_bytes(random()?)));
    std::fs::create_dir(&root)?;
    let run = || -> Result<()> {
        let path = root.join("file");
        std::fs::write(&path, b"original")?;
        let volume = Volume::new(&root)?;
        let node = volume.open_child(&volume.root, b"file")?;
        test(&volume, &node, &path)
    };
    let result = run();
    std::fs::remove_dir_all(root)?;
    result
}

fn write(volume: &Volume, node: &Arc<Node>, stable: u32, data: &[u8]) -> Result<u32> {
    let mut files = volume.compound(ClientId(1));
    files.set(Handle::Real(node.clone()));
    let mut arg = Output::default();
    arg.words(&[0; 6]);
    arg.word(stable);
    arg.opaque(data)?;
    let mut out = Output::default();
    files.operation(38, &mut Input(&arg.0), &mut out, Budget::UNLIMITED)?;
    let mut x = Input(&out.0);
    assert_eq!(x.word()? as usize, data.len());
    let committed = x.word()?;
    assert!(committed >= stable && committed <= 2);
    assert_eq!(x.fixed::<8>()?, volume.verifier);
    x.end()?;
    Ok(committed)
}

fn commit(volume: &Volume, node: &Arc<Node>) -> Result<()> {
    let mut files = volume.compound(ClientId(2));
    files.set(Handle::Real(node.clone()));
    let mut out = Output::default();
    files.operation(5, &mut Input(&[0; 12]), &mut out, Budget::UNLIMITED)?;
    assert_eq!(out.0, volume.verifier);
    Ok(())
}

fn descriptors(path: &Path) -> Result<usize> {
    let path = path.canonicalize()?;
    Ok(std::fs::read_dir("/proc/self/fd")?
        .flatten()
        .filter(|entry| std::fs::read_link(entry.path()).is_ok_and(|p| p == path))
        .count())
}

fn deny_write(volume: &Volume, path: Option<&Arc<Node>>, deny: u32) -> Result<()> {
    let mut files = volume.compound(ClientId(2));
    files.set(Handle::Real(path.unwrap_or(&volume.root).clone()));
    let mut args = Output::default();
    args.words(&[0, 1, deny, 0, 0]);
    args.opaque(b"owner")?;
    args.words(&[0, if path.is_some() { 4 } else { 0 }]);
    if path.is_none() {
        args.opaque(b"alias")?;
    }
    files.open(
        &mut Input(&args.0),
        &mut Output::default(),
        true,
        Budget::UNLIMITED,
    )
}

#[test]
fn anonymous_io_excludes_a_new_deny_on_every_alias() -> Result<()> {
    fixture(|volume, node, path| {
        std::fs::hard_link(path, path.with_file_name("alias"))?;
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(node.clone()));
        let held = files.fd(&mut Input(&[0; 16]), 2)?;
        // Never risk hanging this regression test on the old global guard.
        assert!(volume.opens.try_lock().is_ok());
        deny_write(volume, Some(node), 0)?;
        for via in [None, Some(node)] {
            assert_eq!(deny_write(volume, via, 2), Err(Status(10008)));
        }
        drop(held);
        deny_write(volume, None, 2)?;
        for id in [[0; 16], [0xff; 16]] {
            assert!(matches!(files.fd(&mut Input(&id), 2), Err(Status(10012))));
            files.fd(&mut Input(&id), 1)?;
        }
        volume.release_clients(|client| client == ClientId(2))?;
        files.fd(&mut Input(&[0; 16]), 2)?;
        Ok(())
    })
}

#[test]
fn anonymous_unstable_writes_share_one_descriptor_until_commit() -> Result<()> {
    fixture(|volume, node, path| {
        let initial = descriptors(path)?;
        assert_eq!(initial, 1);
        write(volume, node, 0, b"")?;
        assert_eq!(descriptors(path)?, initial);
        for value in [1, 2, 3] {
            assert_eq!(write(volume, node, 0, &[value; 8])?, 0);
            assert_eq!(descriptors(path)?, initial + 1);
        }
        volume.release_clients(|_| true)?;
        assert_eq!(descriptors(path)?, initial + 1);
        commit(volume, node)?;
        assert_eq!(descriptors(path)?, initial);
        assert_eq!(std::fs::read(path)?, [3; 8]);
        Ok(())
    })
}

#[test]
fn budget_exhaustion_requires_stable_writes_until_permits_return() -> Result<()> {
    fixture(|volume, node, path| {
        let permits: Vec<_> = (0..PER_EXPORT)
            .filter_map(|_| Permit::acquire(&volume.writeback))
            .collect();
        assert_eq!(permits.len(), PER_EXPORT);
        assert!(Permit::acquire(&volume.writeback).is_none());
        assert_eq!(write(volume, node, 0, b"overflow")?, 2);
        assert_eq!(descriptors(path)?, 1);
        drop(permits);
        assert_eq!(write(volume, node, 0, b"unstable")?, 0);
        assert_eq!(descriptors(path)?, 2);
        assert_eq!(write(volume, node, 1, b"stronger")?, 2);
        assert_eq!(descriptors(path)?, 1);
        assert_eq!(
            volume.writeback.available.load(Ordering::Relaxed),
            PER_EXPORT
        );
        Ok(())
    })
}

#[test]
fn one_failed_barrier_fences_only_its_export_and_shutdown_drains_the_rest() -> Result<()> {
    fixture(|volume, node, path| {
        let other = path.with_file_name("other");
        std::fs::write(&other, b"abcdef")?;
        let second = volume.open_child(&volume.root, b"other")?;
        assert_eq!(write(volume, node, 0, b"first")?, 0);
        assert_eq!(write(volume, &second, 0, b"second")?, 0);
        // Substitute an O_PATH descriptor to produce one real fsync
        // error. The KVM test separately exercises actual delayed EIO.
        lock(&node.pending)?.0.as_mut().ok_or(IO)?.file = node.file.try_clone()?;
        assert_eq!(commit(volume, node), Err(IO));
        assert_eq!(commit(volume, node), Err(IO));
        assert_eq!(commit(volume, &second), Err(IO));
        assert_eq!(write(volume, &second, 0, b"rejected"), Err(IO));
        assert_eq!(std::fs::read(&other)?, b"second");
        assert_eq!(descriptors(&other)?, 2);
        assert!(volume.drain().is_err());
        assert_eq!(descriptors(&other)?, 1);
        assert_eq!(
            volume.writeback.available.load(Ordering::Relaxed),
            PER_EXPORT
        );
        fixture(|neighbor, healthy, _| {
            assert_ne!(neighbor.verifier, volume.verifier);
            assert_eq!(write(neighbor, healthy, 0, b"healthy")?, 0);
            commit(neighbor, healthy)
        })
    })
}

#[test]
fn last_unlink_drains_before_retiring_and_detached_writes_are_stable() -> Result<()> {
    fixture(|volume, node, path| {
        assert_eq!(write(volume, node, 0, b"a")?, 0);
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(volume.root.clone()));
        let mut args = Output::default();
        args.opaque(b"file")?;
        files.operation(
            28,
            &mut Input(&args.0),
            &mut Output::default(),
            Budget::UNLIMITED,
        )?;
        assert!(!path.try_exists()?);
        assert!(node.detached());
        assert!(lock(&node.pending)?.0.is_none());
        assert_eq!(write(volume, node, 0, b"b")?, 2);
        assert_eq!(
            volume.writeback.available.load(Ordering::Relaxed),
            PER_EXPORT
        );
        Ok(())
    })
}

#[test]
fn concurrent_writers_and_committers_share_one_inode_barrier() -> Result<()> {
    fixture(|volume, node, path| {
        std::thread::scope(|scope| -> Result<()> {
            let mut workers = Vec::new();
            for i in 0..8 {
                workers.push(scope.spawn(move || -> Result<()> {
                    for _ in 0..32 {
                        if i % 2 == 0 {
                            write(volume, node, 0, &[i; 8])?;
                        } else {
                            commit(volume, node)?;
                        }
                    }
                    Ok(())
                }));
            }
            for worker in workers {
                worker.join().map_err(|_| IO)??;
            }
            Ok(())
        })?;
        volume.drain()?;
        assert_eq!(descriptors(path)?, 1);
        assert_eq!(
            volume.writeback.available.load(Ordering::Relaxed),
            PER_EXPORT
        );
        let data = std::fs::read(path)?;
        assert_eq!(data.len(), 8);
        assert!(data.iter().all(|v| Some(v) == data.first()));
        Ok(())
    })
}
