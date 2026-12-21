use super::*;
use crate::status::{ACCESS, BAD_STATE, DELAY, IO, LOCKED};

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
    write_at(volume, node, 0, stable, data)
}

fn write_at(
    volume: &Volume,
    node: &Arc<Node>,
    offset: u64,
    stable: u32,
    data: &[u8],
) -> Result<u32> {
    let (committed, verifier) = write_reply(volume, ClientId(1), node, offset, stable, data)?;
    assert_eq!(verifier, volume.verifier);
    Ok(committed)
}

fn write_reply(
    volume: &Volume,
    client: ClientId,
    node: &Arc<Node>,
    offset: u64,
    stable: u32,
    data: &[u8],
) -> Result<(u32, [u8; 8])> {
    let mut files = volume.compound(client);
    files.set(Handle::Real(node.clone()));
    let mut arg = Output::default();
    arg.words(&[0; 4]);
    arg.quad(offset);
    arg.word(stable);
    arg.opaque(data)?;
    let mut out = Output::default();
    files.operation(38, &mut Input(&arg.0), &mut out, Budget::UNLIMITED)?;
    let mut x = Input(&out.0);
    assert_eq!(x.word()? as usize, data.len());
    let committed = x.word()?;
    const ALLOWED: [(u32, u32); 6] = include!("../../../../../verify/fixtures/write-stability.in");
    assert!(ALLOWED.contains(&(stable, committed)));
    let verifier = x.fixed()?;
    x.end()?;
    Ok((committed, verifier))
}

fn commit(volume: &Volume, node: &Arc<Node>) -> Result<()> {
    assert_eq!(commit_reply(volume, ClientId(2), node)?, volume.verifier);
    Ok(())
}

fn commit_reply(volume: &Volume, client: ClientId, node: &Arc<Node>) -> Result<[u8; 8]> {
    let mut files = volume.compound(client);
    files.set(Handle::Real(node.clone()));
    let mut out = Output::default();
    files.operation(5, &mut Input(&[0; 12]), &mut out, Budget::UNLIMITED)?;
    out.0.try_into().map_err(|_| BAD_XDR)
}

// Kept: cited by name in the Duvet COMMIT-pilot evidence (verify/duvet/evidence.py INSTANCE_TESTS, with its tests.rs link annotation); its wire twin is nfs::tests::volume::writeback_wire::wb_one_write_verifier_across_clients_files_and_stability_levels.
#[test]
fn one_write_verifier_across_clients_files_and_stability_levels() -> Result<()> {
    fixture(|volume, first, path| {
        let other = path.with_file_name("other");
        std::fs::write(&other, b"original")?;
        let second = volume.open_child(&volume.root, b"other")?;
        assert_ne!(first.id, second.id);
        let (a, b) = (ClientId(1), ClientId(2));

        // Pin the first clean COMMIT reply before either client writes.
        let expected = commit_reply(volume, a, first)?;
        assert_eq!(expected, volume.verifier);
        for (client, node) in [(a, first), (b, &second)] {
            let reply = write_reply(volume, client, node, 0, 0, b"unstable")?;
            assert_eq!(reply, (0, expected));
        }
        // The other client flushes only the first file. A stable WRITE
        // drains the second file and leaves a clean COMMIT for its writer.
        assert_eq!(commit_reply(volume, b, first)?, expected);
        assert_eq!(first.commit_target()?, Target::Empty);
        assert!(!lock(&second.pending)?.is_empty());
        let (level, verifier) = write_reply(volume, a, &second, 0, 1, b"datasync")?;
        assert!(matches!(level, 1 | 2));
        assert_eq!(verifier, expected);
        assert_eq!(second.commit_target()?, Target::Empty);
        assert_eq!(commit_reply(volume, b, &second)?, expected);

        let reply = write_reply(volume, b, first, 0, 2, b"filesync")?;
        assert_eq!(reply, (2, expected));
        assert_eq!(first.commit_target()?, Target::Empty);
        assert_eq!(commit_reply(volume, a, first)?, expected);
        assert_eq!(std::fs::read(path)?, b"filesync");
        assert_eq!(std::fs::read(other)?, b"datasync");
        Ok(())
    })
}

// Kept: compares the retained witness descriptors of two inodes, internal state with no wire path.
#[test]
fn commit_syncs_only_the_selected_witness() -> Result<()> {
    fn witness_fd(node: &Node) -> Result<i32> {
        let pending = lock(&node.pending)?;
        let file = &pending.witness.as_ref().ok_or(IO)?.file;
        assert!(Key::from(&file.metadata()?) == node.key);
        Ok(file.as_raw_fd())
    }

    let (a, b) = (ClientId(1), ClientId(2));
    for (writer, caller) in [(a, b), (b, a)] {
        for fault in [None, Some(a), Some(b)] {
            fixture(|volume, first, path| {
                std::fs::write(path.with_file_name("other"), b"original")?;
                let second = volume.open_child(&volume.root, b"other")?;
                assert!(first.key != second.key);
                assert_ne!(first.id, second.id);
                for (client, node, bytes) in [(a, first, b"left"), (b, &second, b"next")] {
                    let reply = write_reply(volume, client, node, 0, 0, bytes)?;
                    assert_eq!(reply, (0, volume.verifier));
                    assert_eq!(node.commit_target()?, Target::Waiting(0));
                    // A retained O_PATH descriptor fails only if actually synced.
                    if fault == Some(client) {
                        lock(&node.pending)?.witness.as_mut().ok_or(IO)?.file =
                            node.file.try_clone()?;
                    }
                }

                // The caller selects the other writer's file, leaving its own dirty.
                let (selected, other) = if writer == a {
                    (first, &second)
                } else {
                    (&second, first)
                };
                let retained = witness_fd(other)?;
                assert_ne!(witness_fd(selected)?, retained);
                let mut files = volume.compound(caller);
                let mut put = Output::default();
                put.opaque(&selected.id)?;
                let mut out = Output::default();
                files.operation(22, &mut Input(&put.0), &mut out, Budget::UNLIMITED)?;
                assert!(out.0.is_empty());
                let result = files.operation(5, &mut Input(&[0; 12]), &mut out, Budget::UNLIMITED);
                if fault == Some(writer) {
                    assert_eq!(result, Err(IO));
                    assert!(out.0.is_empty());
                    assert_eq!(volume.writeback.ready(), Err(IO));
                } else {
                    result?;
                    volume.writeback.ready()?;
                    assert_eq!(out.0, volume.verifier);
                    assert_eq!(selected.commit_target()?, Target::Empty);
                }
                assert_eq!(lock(&selected.pending)?.taken, 1);
                assert!(lock(&selected.pending)?.is_empty());
                assert_eq!(other.commit_target()?, Target::Waiting(0));
                assert_eq!(witness_fd(other)?, retained);
                Ok(())
            })?;
        }
    }
    Ok(())
}

// Kept: cited by name in the Duvet COMMIT-pilot evidence (verify/duvet/evidence.py INSTANCE_TESTS, with its tests.rs link annotation); its wire twin is nfs::tests::volume::writeback_wire::wb_a_new_server_instance_draws_a_new_write_verifier_without_data_loss.
#[test]
fn fresh_volume_draws_a_new_write_verifier_without_data_loss() -> Result<()> {
    fixture(|initial, first, path| {
        let root = path.parent().ok_or(BAD_XDR)?;
        let client = ClientId(1);
        let mut seen = std::collections::HashSet::from([commit_reply(initial, client, first)?]);
        // Fresh test volumes over the same directory. Compare with every
        // previous draw. This samples the generator without simulating loss.
        for _ in 0..8 {
            let volume = Volume::new(root)?;
            let node = volume.open_child(&volume.root, b"file")?;
            let before = commit_reply(&volume, client, &node)?;
            //= rfc8881.txt#section-18.32.3
            //= type=test
            //# This cookie MUST be unchanged during a single
            //# instance of the NFSv4.1 server and MUST be unique between instances
            //# of the NFSv4.1 server.
            assert!(seen.insert(before));
            let reply = write_reply(&volume, client, &node, 0, 2, b"original")?;
            assert_eq!(reply, (2, before));
            assert_eq!(commit_reply(&volume, client, &node)?, before);
        }
        Ok(())
    })
}

// Kept: cited by name in the Duvet COMMIT-pilot evidence (verify/duvet/evidence.py HANDLE_TEST); its wire twin is nfs::tests::volume::writeback_wire::wb_a_successful_commit_preserves_current_and_saved_handles_and_stateids.
#[test]
fn successful_commit_preserves_current_and_saved_handles() -> Result<()> {
    fn call(files: &mut Files<'_>, op: u32, args: &[u8]) -> Result<Vec<u8>> {
        let mut input = Input(args);
        let mut out = Output::default();
        files.operation(op, &mut input, &mut out, Budget::UNLIMITED)?;
        input.end()?;
        Ok(out.0)
    }

    fn select_open(files: &mut Files<'_>, node: &Node) -> Result<StateId> {
        let mut put = Output::default();
        put.opaque(&node.id)?;
        assert!(call(files, 22, &put.0)?.is_empty());
        let mut args = Output::default();
        args.words(&[0, 3, 0, 0, 0]);
        args.opaque(&node.id)?;
        args.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
        let mut out = Output::default();
        files.reclaimed()?;
        files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
        StateId::decode(&mut Input(&out.0))
    }

    fn check(files: &mut Files<'_>, node: &Arc<Node>, state: StateId) -> Result<()> {
        assert!(Arc::ptr_eq(&files.node()?, node));
        assert_eq!(files.state, Some(state));
        let mut expected = Output::default();
        expected.opaque(&node.id)?;
        assert_eq!(call(files, 10, &[])?, expected.0);
        Ok(())
    }

    fn close_current(files: &mut Files<'_>) -> Result<()> {
        // CLOSE sequence zero followed by the special current stateid.
        let mut args = Output::default();
        args.words(&[0, 1, 0, 0, 0]);
        let mut closed = Output::default();
        closed.words(&[u32::MAX, 0, 0, 0]);
        assert_eq!(call(files, 4, &args.0)?, closed.0);
        assert_eq!(files.state, None);
        Ok(())
    }

    // COMMIT can flush the inode without mutable access to the compound's handles.
    type SharedCommit<'v> = fn(&Files<'v>, &mut Output, Budget) -> Result<()>;
    let _: SharedCommit<'_> = Files::commit;

    for dirty in [false, true] {
        fixture(|volume, current, path| {
            std::fs::write(path.with_file_name("other"), b"other")?;
            let saved = volume.open_child(&volume.root, b"other")?;
            assert_ne!(current.id, saved.id);
            assert_eq!(write(volume, &saved, 0, b"saved")?, 0);
            if dirty {
                assert_eq!(write(volume, current, 0, b"current")?, 0);
            }
            let mut files = volume.compound(ClientId(2));
            let first = select_open(&mut files, &saved)?;
            assert!(call(&mut files, 32, &[])?.is_empty()); // SAVEFH
            let second = select_open(&mut files, current)?;
            assert_ne!(first, second);
            // TEST_STATEID checks both original OPEN grants independently of
            // the compound's current and saved stateid registers.
            let grants = |files: &mut Files<'_>, saved_status, current_status| -> Result<()> {
                let mut ids = Output::default();
                ids.word(2);
                first.encode(&mut ids);
                second.encode(&mut ids);
                let mut expected = Output::default();
                expected.words(&[2, saved_status, current_status]);
                assert_eq!(call(files, 55, &ids.0)?, expected.0);
                Ok(())
            };
            grants(&mut files, 0, 0)?;
            check(&mut files, current, second)?;
            assert_eq!(!lock(&current.pending)?.is_empty(), dirty);
            assert_eq!(call(&mut files, 5, &[0; 12])?, volume.verifier);
            check(&mut files, current, second)?;
            assert!(lock(&current.pending)?.is_empty());
            assert!(!lock(&saved.pending)?.is_empty());

            close_current(&mut files)?;
            grants(&mut files, 0, BAD_STATE.0)?;
            assert!(call(&mut files, 31, &[])?.is_empty()); // RESTOREFH
            check(&mut files, &saved, first)?;
            let mut read = Output::default();
            first.encode(&mut read);
            read.words(&[0, 0, 5]);
            let mut data = Output::default();
            data.word(1); // EOF
            data.opaque(b"saved")?;
            assert_eq!(call(&mut files, 25, &read.0)?, data.0);
            assert!(!lock(&saved.pending)?.is_empty());
            assert_eq!(call(&mut files, 5, &[0; 12])?, volume.verifier);
            check(&mut files, &saved, first)?;
            assert!(lock(&saved.pending)?.is_empty());
            close_current(&mut files)?;
            grants(&mut files, BAD_STATE.0, BAD_STATE.0)?;
            Ok(())
        })?;
    }
    Ok(())
}

// Kept: asserts the pending witness survives a refused reply, internal state with no wire path.
#[test]
fn short_commit_reply_keeps_the_pending_witness() -> Result<()> {
    fixture(|volume, node, _| {
        let mut files = volume.compound(ClientId(2));
        files.set(Handle::Real(node.clone()));
        for overflow in [10066, 10067] {
            // After opcode and status, reserve the verifier and the next
            // operation's error. SETATTR includes an empty attrsset bitmap.
            for (next, fit) in [(None, 8), (Some(10), 16), (Some(34), 20)] {
                assert_eq!(write(volume, node, 0, b"unstable")?, 0);
                let before = node.commit_target()?;
                assert!(matches!(before, Target::Waiting(_)));
                let mut args = Output::default();
                args.words(&[0; 3]);
                if let Some(op) = next {
                    args.word(op);
                }
                let budget = |room| Budget::for_test(room, u32::from(next.is_some()), overflow);
                let mut out = Output::default();
                for room in [fit - 4, fit - 1] {
                    let short = files.operation(5, &mut Input(&args.0), &mut out, budget(room));
                    assert_eq!(node.commit_target()?, before);
                    assert_eq!(short, Err(Status(overflow)));
                    assert!(out.0.is_empty());
                }
                files.operation(5, &mut Input(&args.0), &mut out, budget(fit))?;
                assert_eq!(out.0, volume.verifier);
                assert_eq!(node.commit_target()?, Target::Empty);
            }
        }
        Ok(())
    })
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
    files.reclaimed()?;
    files.open(
        &mut Input(&args.0),
        &mut Output::default(),
        Budget::UNLIMITED,
    )
}

// Kept: holds an in-flight anonymous descriptor across an OPEN, which no COMPOUND can arrange.
#[test]
fn anonymous_io_excludes_a_new_deny_on_every_alias() -> Result<()> {
    fixture(|volume, node, path| {
        std::fs::hard_link(path, path.with_file_name("alias"))?;
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(node.clone()));
        let held = files.fd_wire(&mut Input(&[0; 16]), 2)?;
        // Never risk hanging this regression test on the old global guard.
        assert!(volume.opens.try_lock().is_ok());
        deny_write(volume, Some(node), 0)?;
        for via in [None, Some(node)] {
            assert_eq!(deny_write(volume, via, 2), Err(DELAY));
        }
        drop(held);
        deny_write(volume, None, 2)?;
        for id in [[0; 16], [0xff; 16]] {
            assert!(matches!(files.fd_wire(&mut Input(&id), 2), Err(LOCKED)));
            files.fd_wire(&mut Input(&id), 1)?;
        }
        volume.release_clients(|client| client == ClientId(2))?;
        files.fd_wire(&mut Input(&[0; 16]), 2)?;
        Ok(())
    })
}

// Kept: counts this process's open descriptors, no wire view.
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

// Kept: takes the export's writeback permits directly, no wire view.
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
        assert_eq!(volume.writeback.available(), PER_EXPORT);
        Ok(())
    })
}

/// T4.1 (M4): exports that hammer the pool cannot take a neighbour's floor.
/// Nine exports share 1024 permits; the first eight take everything they can
/// and the ninth still gets the floor the kernel reserved for it.
// Kept: exercises the shared permit pool without a volume, no wire view.
#[test]
fn a_hammering_export_cannot_starve_another_of_its_floor() -> io::Result<()> {
    let pool = crate::pool::Pool::new(SHAPE, 9)?;
    let exports = (0..9)
        .map(|i| pool.share(i).map(Writeback::new))
        .collect::<Option<Vec<_>>>()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let (last, hammerers) = exports.split_last().ok_or(io::ErrorKind::InvalidInput)?;
    let mut held = Vec::new();
    for export in hammerers {
        held.extend(std::iter::from_fn(|| Permit::acquire(export)));
    }
    let own: Vec<_> = std::iter::from_fn(|| Permit::acquire(last)).collect();
    assert_eq!(own.len(), 1024 / 9);
    Ok(())
}

// Kept: swaps the pending witness for an O_PATH descriptor, internal state with no wire path.
#[test]
fn stable_write_reports_an_older_witness_failure_before_commit() -> Result<()> {
    for stable in [1, 2] {
        fixture(|volume, node, path| {
            assert_eq!(write(volume, node, 0, b"previous")?, 0);
            // Fault only the retained descriptor. The anonymous stable WRITE
            // gets a fresh writable description and touches a different block.
            lock(&node.pending)?.witness.as_mut().ok_or(IO)?.file = node.file.try_clone()?;
            volume.writeback.ready()?;
            let mut files = volume.compound(ClientId(2));
            files.set(Handle::Real(node.clone()));
            let mut args = Output::default();
            args.words(&[0; 4]);
            args.quad(4096);
            args.word(stable);
            args.opaque(b"next")?;
            let mut out = Output::default();
            let result = files.operation(38, &mut Input(&args.0), &mut out, Budget::UNLIMITED);
            assert_eq!(result, Err(IO), "stable_how={stable}");
            assert!(out.0.is_empty());
            assert_eq!(volume.writeback.ready(), Err(IO));

            // The store ran before the old witness failed. A fresh successful
            // fsync cannot clear the fence or make the first COMMIT succeed.
            let mut bytes = [0; 4];
            File::open(path)?.read_exact_at(&mut bytes, 4096)?;
            assert_eq!(&bytes, b"next");
            reopen(node, 2)?.sync_all()?;
            assert_eq!(commit(volume, node), Err(IO));
            assert!(lock(&node.pending)?.is_empty());
            assert_eq!(volume.writeback.available(), PER_EXPORT);
            Ok(())
        })?;
    }
    concurrent_stable_writers_of_one_inode_all_fail_once_a_barrier_failed()
}

// Run by the test above: it swaps the pending witness for an O_PATH descriptor and races the stable writers of one inode, internal state with no wire path.
/// RFC 8881 §18.32.3: FILE_SYNC4 and DATA_SYNC4 promise the data is on stable
/// storage when the reply is sent. fsync reports a writeback error once, to
/// one caller, so when several requests of one connection (or of several)
/// write one inode at the same time, a request that follows the failed
/// barrier must not return success: `failed` is set before `node.sync` is
/// released. All eight writers, descriptors from `reopen` (the witness) and
/// from the WRITE's own stateid (`Files::fd`) included, answer IO.
fn concurrent_stable_writers_of_one_inode_all_fail_once_a_barrier_failed() -> Result<()> {
    const WRITERS: u64 = 8;
    fixture(|volume, node, _| {
        assert_eq!(write(volume, node, 0, b"previous")?, 0);
        lock(&node.pending)?.witness.as_mut().ok_or(IO)?.file = node.file.try_clone()?;
        let start = std::sync::Barrier::new(usize::try_from(WRITERS).or(Err(IO))?);
        let answers: Vec<Result<(u32, [u8; 8])>> = std::thread::scope(|scope| {
            let writers: Vec<_> = (0..WRITERS)
                .map(|i| {
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        write_reply(volume, ClientId(2 + i), node, 4096 * (i + 1), 2, b"next")
                    })
                })
                .collect();
            writers
                .into_iter()
                .map(|w| w.join().unwrap_or(Err(IO)))
                .collect()
        });
        for answer in answers {
            assert_eq!(answer, Err(IO));
        }
        assert_eq!(volume.writeback.ready(), Err(IO));
        Ok(())
    })
}

// Kept: feeds raw errnos to the barrier, which no client can choose.
#[test]
fn first_commit_barrier_failure_reports_io() {
    for errno in [5, 13, 24, 28, 30, 122] {
        let export = Writeback::default();
        let first = crate::report::reported();
        let failure = export.finish_sync(Err(io::Error::from_raw_os_error(errno)));
        assert_eq!(
            crate::report::reported(),
            first + 1,
            "first failure reported"
        );
        assert_eq!(failure.map_err(|e| export.commit_error(e)), Err(IO));
        assert_eq!(export.ready(), Err(IO));
        // Only the first failure is reported: the export is already fenced.
        let before = crate::report::reported();
        let again = export.finish_sync(Err(io::Error::from_raw_os_error(errno)));
        assert!(again.is_err());
        assert_eq!(crate::report::reported(), before);
    }
}

impl Volume {
    pub(crate) fn fail_next_commit_reopen(&self, errno: rustix::io::Errno) -> Result<()> {
        assert!(lock(&self.writeback.reopen_error)?.replace(errno).is_none());
        Ok(())
    }

    /// Dirty one page of the export's file system and flush the whole of it,
    /// as the namespace code does for an object `fsync` cannot reach.
    pub(crate) fn dirty_and_sync_export_for_test(&self) -> io::Result<()> {
        let fd = fs::openat(
            &self.root.file,
            "dirty",
            OFlags::WRONLY | OFlags::CREATE | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        io::Write::write_all(&mut File::from(fd), &[0xa5; 1 << 16])?;
        self.writeback
            .sync_filesystem(&self.root.file)
            .map_err(|_| io::Error::other("syncfs failed"))
    }

    pub(crate) fn pending_for_test(&self, name: &[u8]) -> Result<bool> {
        let node = self.open_child(&self.root, name)?;
        Ok(!lock(&node.pending)?.is_empty())
    }

    // The dispatcher fixture uses the same O_PATH fault as the local
    // writeback tests. Exercise the actual barrier and fence publication.
    pub(crate) fn fail_commit_for_test(&self, name: &[u8]) -> Result<()> {
        let node = self.open_child(&self.root, name)?;
        assert_eq!(write(self, &node, 0, b"fault")?, 0);
        lock(&node.pending)?.witness.as_mut().ok_or(IO)?.file = node.file.try_clone()?;
        assert_eq!(commit(self, &node), Err(IO));
        assert_eq!(self.writeback.ready(), Err(IO));
        Ok(())
    }
}

// RFC 8881 18.3.3 and 18.32.3: a server event that may lose uncommitted
// data must change the write verifier. A failed durability barrier is such an
// event and the export has no in-place recovery, so it fails closed: no
// WRITE or COMMIT on any inode of the fenced export returns a verifier, the
// old one included. A client holding the old verifier therefore never sees
// a success that hides the loss.
// Kept: cited by name in the Duvet COMMIT-pilot evidence (verify/duvet/evidence.py FENCED_TEST); its wire twin is nfs::tests::volume::writeback_wire::wb_a_fenced_export_returns_no_verifier_from_any_write_or_commit.
#[test]
fn fenced_export_returns_no_verifier_from_any_write_or_commit() -> Result<()> {
    fixture(|volume, node, path| {
        std::fs::write(path.with_file_name("clean"), b"clean")?;
        let clean = volume.open_child(&volume.root, b"clean")?;
        assert_eq!(write(volume, node, 0, b"first")?, 0);
        lock(&node.pending)?.witness.as_mut().ok_or(IO)?.file = node.file.try_clone()?;
        assert_eq!(commit(volume, node), Err(IO));
        for target in [node, &clean] {
            assert_eq!(commit_reply(volume, ClientId(3), target), Err(IO));
            for stable in [0, 1, 2] {
                assert_eq!(
                    write_reply(volume, ClientId(3), target, 0, stable, b"x"),
                    Err(IO),
                    "stable {stable}"
                );
            }
        }
        Ok(())
    })
}

// Kept: interleaves begin_commit and finish_commit of two inodes, which COMPOUND serialises.
#[test]
fn admitted_commit_observes_a_later_fence_on_another_inode() -> Result<()> {
    #[derive(Clone, Copy, Debug)]
    enum Case {
        Empty,
        Flush,
        Covered,
    }

    for case in [Case::Empty, Case::Flush, Case::Covered] {
        fixture(|volume, first, path| {
            let export = &volume.writeback;
            std::fs::write(path.with_file_name("other"), b"original")?;
            let second = volume.open_child(&volume.root, b"other")?;
            assert!(first.key != second.key);
            assert_eq!(write(volume, first, 0, b"first")?, 0);
            if !matches!(case, Case::Empty) {
                assert_eq!(write(volume, &second, 0, b"second")?, 0);
            }
            let target = second.commit_target()?;
            if matches!(case, Case::Covered) {
                // A predecessor flushes the batch the follower just observed.
                commit(volume, &second)?;
            }
            let admitted = second.begin_commit(export, target)?;
            assert!(matches!(
                (case, &admitted.1),
                (Case::Empty, Commit::Empty(_))
                    | (Case::Flush, Commit::Flush(_))
                    | (Case::Covered, Commit::Covered)
            ));
            // Keep the second inode's sync lock while the first fails fsync on O_PATH.
            export.ready()?;
            lock(&first.pending)?.witness.as_mut().ok_or(IO)?.file = first.file.try_clone()?;
            assert_eq!(commit(volume, first), Err(IO));
            assert_eq!(export.ready(), Err(IO));
            assert_eq!(second.finish_commit(export, admitted), Err(IO), "{case:?}");

            // A late completion must not clear the fence for fresh calls,
            // even when the original inode can sync again on a fresh fd.
            reopen(first, 2)?.sync_all()?;
            assert_eq!(export.ready(), Err(IO));
            let before = std::fs::read(path)?;
            for requested in 0..=2 {
                assert_eq!(commit(volume, &second), Err(IO));
                assert_eq!(write(volume, first, requested, b"rejected"), Err(IO));
                assert_eq!(commit(volume, first), Err(IO));
            }
            assert_eq!(std::fs::read(path)?, before);
            Ok(())
        })?;
    }
    Ok(())
}

// Kept: counts open descriptors and calls drain, no wire view.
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
        lock(&node.pending)?.witness.as_mut().ok_or(IO)?.file = node.file.try_clone()?;
        assert_eq!(commit(volume, node), Err(IO));
        assert_eq!(commit(volume, node), Err(IO));
        assert_eq!(commit(volume, &second), Err(IO));
        assert_eq!(write(volume, &second, 0, b"rejected"), Err(IO));
        assert_eq!(std::fs::read(&other)?, b"second");
        assert_eq!(descriptors(&other)?, 2);
        assert!(volume.drain().is_err());
        assert_eq!(descriptors(&other)?, 1);
        assert_eq!(volume.writeback.available(), PER_EXPORT);
        fixture(|neighbor, healthy, _| {
            assert_ne!(neighbor.verifier, volume.verifier);
            assert_eq!(write(neighbor, healthy, 0, b"healthy")?, 0);
            commit(neighbor, healthy)
        })
    })
}

// Kept: holds one commit batch in flight between begin and flush, which no COMPOUND can arrange.
#[test]
fn next_unstable_write_keeps_its_own_witness_during_commit() -> Result<()> {
    fixture(|volume, node, path| {
        assert_eq!(write(volume, node, 0, b"previous")?, 0);
        let export = &volume.writeback;
        let queued = node.commit_target()?;
        let (serial, Commit::Flush(batch)) = node.begin_commit(export, queued)? else {
            return Err(IO);
        };
        assert!(
            node.pending.try_lock().is_ok(),
            "COMMIT blocks the next WRITE"
        );
        let during = node.commit_target()?;
        assert_eq!(during, Target::InFlight);
        assert_eq!(write(volume, node, 0, b"nextdata")?, 0);
        assert!(matches!(node.commit_target()?, Target::Waiting(_)));
        assert_eq!(descriptors(path)?, 3);
        node.sync_batch(export, batch)?;
        drop(serial);
        node.flush_commit(export, during)?;
        assert_eq!(descriptors(path)?, 2);
        assert!(!lock(&node.pending)?.is_empty());
        commit(volume, node)?;
        assert_eq!(descriptors(path)?, 1);
        assert_eq!(std::fs::read(path)?, b"nextdata");
        Ok(())
    })
}

// Kept: holds one commit batch in flight between begin and flush, which no COMPOUND can arrange.
#[test]
fn commit_keeps_disjoint_extensions_pending_across_an_older_flush() -> Result<()> {
    for (offset, count) in [(0, 0), (0, 3), (4097, 0), (4097, 4099)] {
        fixture(|volume, node, path| {
            let export = &volume.writeback;
            assert_eq!(write(volume, node, 0, b"old data")?, 0);
            let leader = node.begin_commit(export, node.commit_target()?)?;
            assert!(node.pending.try_lock().is_ok());
            let follower = node.commit_target()?;
            assert_eq!(follower, Target::InFlight);

            // The first batch has detached. A follower that observed it before
            // the file grew must leave the later UNSTABLE writes pending.
            assert_eq!(write(volume, node, 0, b"new")?, 0);
            assert_eq!(write_at(volume, node, 4097, 0, b"middle")?, 0);
            assert_eq!(write_at(volume, node, 8193, 0, b"tail")?, 0);
            assert_eq!(node.commit_target()?, Target::Waiting(1));
            node.finish_commit(export, leader)?;
            node.flush_commit(export, follower)?;
            assert_eq!(node.commit_target()?, Target::Waiting(1));

            // GlideNFS uses one whole-file sync even for a smaller range.
            let mut files = volume.compound(ClientId(2));
            files.set(Handle::Real(node.clone()));
            let mut args = Output::default();
            args.quad(offset);
            args.word(count);
            let mut out = Output::default();
            files.operation(5, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
            assert_eq!(out.0, volume.verifier);
            assert_eq!(node.commit_target()?, Target::Empty);
            assert_eq!(lock(&node.pending)?.taken, 2);
            let mut expected = b"new data".to_vec();
            expected.resize(4097, 0);
            expected.extend_from_slice(b"middle");
            expected.resize(8193, 0);
            expected.extend_from_slice(b"tail");
            assert_eq!(std::fs::read(path)?, expected);
            Ok(())
        })?;
    }
    Ok(())
}

// Kept: holds one commit batch in flight between begin and sync, which no COMPOUND can arrange.
#[test]
fn metadata_change_prevents_sharing_an_older_sync() -> Result<()> {
    fixture(|volume, node, path| {
        assert_eq!(write(volume, node, 0, b"previous")?, 0);
        let export = &volume.writeback;
        let (serial, Commit::Flush(batch)) = node.begin_commit(export, node.commit_target()?)?
        else {
            return Err(IO);
        };
        assert_eq!(node.commit_target()?, Target::InFlight);
        node.modify(|| std::fs::hard_link(path, path.with_file_name("link")))?;
        assert_eq!(node.commit_target()?, Target::Empty);
        node.sync_batch(export, batch)?;
        drop(serial);
        assert_eq!(node.commit_target()?, Target::Empty);
        commit(volume, node)
    })
}

// Kept: reads the pending batch counters across a permission change, internal state with no wire path.
#[test]
fn revoked_commit_keeps_the_writeback_error_for_an_authorized_flush() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fixture(|volume, node, path| {
        let export = &volume.writeback;
        assert_eq!(write(volume, node, 0, b"previous")?, 0);
        let queued = node.commit_target()?;
        commit(volume, node)?;
        assert_eq!(write(volume, node, 0, b"nextdata")?, 0);
        let target = node.commit_target()?;
        // Only this descriptor fails fsync. Reopening it would lose the error.
        lock(&node.pending)?.witness.as_mut().ok_or(IO)?.file = node.file.try_clone()?;
        // External chmod skips the NFS SETATTR drain barrier.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))?;
        assert_eq!(commit(volume, node), Err(ACCESS));
        // The older batch cannot confer access to an overtaken request.
        assert_eq!(node.flush_commit(export, queued), Err(ACCESS));
        assert_eq!(node.commit_target()?, target);
        assert_eq!(lock(&node.pending)?.flushing, None);
        assert_eq!(export.available(), PER_EXPORT - 1);
        export.ready()?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(commit(volume, node), Err(IO));
        assert_eq!(export.ready(), Err(IO));
        assert_eq!(export.available(), PER_EXPORT);
        Ok(())
    })
}

// Kept: holds queued commit targets across later writes, which no COMPOUND can arrange.
#[test]
fn queued_commit_never_consumes_a_later_batch() -> Result<()> {
    fixture(|volume, node, path| {
        assert_eq!(write(volume, node, 0, b"previous")?, 0);
        let queued = node.commit_target()?;
        commit(volume, node)?;
        assert_eq!(write(volume, node, 0, b"nextdata")?, 0);
        let next = node.commit_target()?;
        node.flush_commit(&volume.writeback, queued)?;
        assert_eq!(descriptors(path)?, 2);
        assert!(!lock(&node.pending)?.is_empty());
        node.flush_commit(&volume.writeback, next)?;
        assert_eq!(descriptors(path)?, 1);
        Ok(())
    })
}

// Kept: orders threads inside one commit batch with barriers, which COMPOUND serialises.
#[test]
fn followers_wait_for_the_leader_and_share_its_failure() -> Result<()> {
    use std::{sync::mpsc, time::Duration};

    fixture(|volume, node, _| {
        std::thread::scope(|scope| -> Result<()> {
            let export = &volume.writeback;
            assert_eq!(write(volume, node, 0, b"previous")?, 0);
            let queued = node.commit_target()?;
            let (serial, Commit::Flush(mut batch)) = node.begin_commit(export, queued)? else {
                return Err(IO);
            };
            let during = node.commit_target()?;
            assert_eq!(during, Target::InFlight);
            let (started, arrivals) = mpsc::channel();
            let (finished, replies) = mpsc::channel();
            for target in [queued, during, queued, during] {
                let started = started.clone();
                let finished = finished.clone();
                scope.spawn(move || {
                    let _ = started.send(());
                    let _ = finished.send(node.flush_commit(export, target));
                });
            }
            drop(started);
            drop(finished);
            for _ in 0..4 {
                arrivals
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|_| IO)?;
            }
            assert_eq!(
                replies.recv_timeout(Duration::from_millis(100)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            batch.file = node.file.try_clone()?;
            assert_eq!(node.sync_batch(export, batch), Err(IO));
            drop(serial);
            for _ in 0..4 {
                assert_eq!(replies.recv_timeout(Duration::from_secs(5)), Ok(Err(IO)));
            }
            Ok(())
        })
    })
}

// Kept: swaps the pending witness and inspects its descriptor, internal state with no wire path.
#[test]
fn failed_commit_fences_the_next_batch_without_losing_its_descriptor() -> Result<()> {
    fixture(|volume, node, path| {
        let export = &volume.writeback;
        assert_eq!(write(volume, node, 0, b"previous")?, 0);
        let queued = node.commit_target()?;
        let (serial, Commit::Flush(mut batch)) = node.begin_commit(export, queued)? else {
            return Err(IO);
        };
        assert!(node.sync.try_lock().is_err());
        let during = node.commit_target()?;
        assert_eq!(during, Target::InFlight);
        assert_eq!(write(volume, node, 0, b"nextdata")?, 0);
        assert_eq!(export.available(), PER_EXPORT - 2);
        // A dup shares both the file position and the writeback error cursor.
        // Mark the second description so we can also detect a later reopen.
        {
            let pending = lock(&node.pending)?;
            let next = pending.witness.as_ref().ok_or(IO)?;
            fs::seek(&next.file, fs::SeekFrom::Start(7))?;
            assert_eq!(fs::tell(&batch.file)?, 0);
        }
        batch.file = node.file.try_clone()?;
        assert_eq!(
            node.finish_commit(export, (serial, Commit::Flush(batch))),
            Err(IO)
        );
        assert_eq!(export.ready(), Err(IO));
        assert_eq!(export.available(), PER_EXPORT - 1);
        assert_eq!(node.flush_commit(export, queued), Err(IO));
        assert_eq!(node.flush_commit(export, during), Err(IO));
        assert_eq!(commit(volume, node), Err(IO));
        for requested in 0..=2 {
            assert_eq!(write(volume, node, requested, b"rejected"), Err(IO));
        }
        assert!(matches!(node.barrier(export), Err(IO)));
        assert_eq!(std::fs::read(path)?, b"nextdata");
        assert_eq!(descriptors(path)?, 2);
        {
            let pending = lock(&node.pending)?;
            assert_eq!(pending.taken, 1);
            assert_eq!(fs::tell(&pending.witness.as_ref().ok_or(IO)?.file)?, 7);
        }
        assert!(volume.drain().is_err());
        assert!(lock(&node.pending)?.is_empty());
        assert_eq!(export.ready(), Err(IO));
        assert_eq!(export.available(), PER_EXPORT);
        assert_eq!(descriptors(path)?, 1);
        Ok(())
    })
}

// Kept: counts the barriers one inode runs under thread contention, no wire view.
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
        assert_eq!(volume.writeback.available(), PER_EXPORT);
        let data = std::fs::read(path)?;
        assert_eq!(data.len(), 8);
        assert!(data.iter().all(|v| Some(v) == data.first()));
        Ok(())
    })
}

// Kept: reattaches a retained descriptor behind the server's back, internal state with no wire path.
#[test]
fn commit_after_independent_sync_and_reattach() -> Result<()> {
    fixture(|volume, node, path| {
        assert_eq!(write(volume, node, 0, b"modified")?, 0);
        // A different descriptor can finish writeback without clearing
        // this server's pending witness. Both COMMITs still have to work.
        std::fs::File::open(path)?.sync_all()?;
        assert!(matches!(node.commit_target()?, Target::Waiting(_)));
        //= rfc8881.txt#section-18.3.4
        //= type=test
        //# The COMMIT operation is similar in operation and semantics to the
        //# POSIX fsync() [22] system interface that synchronizes a file's state
        //# with the disk (file data and metadata is flushed to disk or stable
        //# storage).  COMMIT performs the same operation for a client, flushing
        //# any unsynchronized data and metadata on the server to the server's
        //# disk or stable storage for the specified file.  Like fsync(), it may
        //# be that there is some modified data or no modified data to
        //# synchronize.  The data may have been synchronized by the server's
        //# normal periodic buffer synchronization activity.  COMMIT should
        //# return NFS4_OK, unless there has been an unexpected error.
        commit(volume, node)?;
        assert_eq!(node.commit_target()?, Target::Empty);
        commit(volume, node)?;

        // Reopen the stable file with no previous in-memory witnesses.
        // The separate paired crash trial establishes actual data loss.
        let next = Volume::new(path.parent().ok_or(BAD_XDR)?)?;
        let reopened = next.open_child(&next.root, b"file")?;
        assert_eq!(reopened.commit_target()?, Target::Empty);
        //= rfc8881.txt#section-18.3.4
        //= type=test
        //# The server implementation of COMMIT is reasonably simple.  If the
        //# server receives a full file COMMIT request, that is, starting at
        //# offset zero and count zero, it should do the equivalent of applying
        //# fsync() to the entire file.  Otherwise, it should arrange to have the
        //# modified data in the range specified by offset and count to be
        //# flushed to stable storage.  In both cases, any metadata associated
        //# with the file must be flushed to stable storage before returning.  It
        //# is not an error for there to be nothing to flush on the server.  This
        //# means that the data and metadata that needed to be flushed have
        //# already been flushed or lost during the last server failure.
        commit(&next, &reopened)?;
        assert_eq!(std::fs::read(path)?, b"modified");
        Ok(())
    })
}

// Kept: finishes a commit with a substituted descriptor, internal state with no wire path.
#[test]
fn clean_commit_checks_the_sync_result() -> Result<()> {
    fixture(|volume, node, _| {
        let export = &volume.writeback;
        let (guard, Commit::Empty(_)) = node.begin_commit(export, node.commit_target()?)? else {
            return Err(IO);
        };
        // A real sync on this O_PATH descriptor must fail even on a clean file.
        let bad = Commit::Empty(node.file.try_clone()?);
        assert_eq!(node.finish_commit(export, (guard, bad)), Err(IO));
        assert_eq!(export.ready(), Err(IO));
        Ok(())
    })
}

mod independent;
mod stateright;

// Kept: cited by name in the Duvet COMMIT-pilot evidence (verify/duvet/evidence.py ARGUMENT_TEST, test_commit_pilot.py); its wire twin is nfs::tests::volume::writeback_wire::wb_commit_consumes_exactly_twelve_bytes.
#[test]
fn commit_consumes_exactly_twelve_bytes_before_flush() -> Result<()> {
    fixture(|volume, node, _| {
        assert_eq!(write(volume, node, 0, b"pending")?, 0);
        let before = node.commit_target()?;
        assert!(matches!(before, Target::Waiting(_)));
        let mut files = volume.compound(ClientId(2));
        files.set(Handle::Real(node.clone()));
        let mut args = Output::default();
        args.quad(0x0102_0304_0506_0708);
        args.word(0x090a_0b0c);
        let mut reply = Output::default();
        reply.word(53);
        let prefix = reply.0.clone();
        for len in 0..12 {
            let partial = args.0.get(..len).ok_or(BAD_XDR)?;
            let mut input = Input(partial);
            assert_eq!(
                files.operation(5, &mut input, &mut reply, Budget::UNLIMITED),
                Err(BAD_XDR)
            );
            assert_eq!(input.0, partial);
            assert_eq!(reply.0, prefix);
            assert_eq!(node.commit_target()?, before);
        }
        args.word(10);
        let mut input = Input(&args.0);
        files.operation(5, &mut input, &mut reply, Budget::for_test(16, 1, 10066))?;
        assert_eq!(input.0, 10_u32.to_be_bytes());
        assert_eq!(reply.0, [prefix.as_slice(), &volume.verifier].concat());
        assert_eq!(node.commit_target()?, Target::Empty);
        Ok(())
    })
}

// Kept: pure errno-to-status table; no client can inject an errno.
#[test]
fn linux_errno_is_translated_before_commit_filters_storage_errors() {
    use rustix::io::Errno;
    let export = Writeback::default();
    // Feed both filesystem APIs through the actual pre-barrier error path.
    for (errno, status, commit_status) in [
        (Errno::STALE, 70, 70),
        (Errno::PERM, 1, 13),
        (Errno::ACCESS, 13, 13),
        (Errno::MFILE, 10008, 10008),
        (Errno::NFILE, 10008, 10008),
        (Errno::NOMEM, 10008, 10008),
        (Errno::ROFS, 30, 10006),
        (Errno::NAMETOOLONG, 63, 10006),
        (Errno::NOTEMPTY, 66, 10006),
        (Errno::DQUOT, 69, 10006),
    ] {
        let error = Status::from(io::Error::from(errno));
        assert_eq!(error, Status(status), "{errno}");
        assert_eq!(Status::from(errno), error);
        assert_eq!(export.commit_error(error), Status(commit_status), "{errno}");
    }
    assert_eq!(export.ready(), Ok(()));
}

// Kept: pure errno-to-status table; no client can inject an errno.
#[test]
fn unrelated_linux_errno_cannot_become_stale_by_number() {
    use rustix::io::Errno;
    // On Linux x86-64 these collide with NFS STALE, DQUOT, NOTEMPTY and NAMETOOLONG.
    let export = Writeback::default();
    for errno in [Errno::COMM, Errno::SRMNT, Errno::REMOTE, Errno::NOSR] {
        let error = Status::from(io::Error::from(errno));
        assert_eq!(error, IO, "{errno}");
        assert_eq!(Status::from(errno), error);
        assert_eq!(export.commit_error(error), IO);
    }
}

fn io_status(files: &mut Files<'_>, op: u32, args: &Output) -> Result<Vec<u8>> {
    let mut out = Output::default();
    files.operation(op, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    Ok(out.0)
}

fn write_args(offset: u64, stable: u32, data: &[u8]) -> Result<Output> {
    let mut arg = Output::default();
    arg.words(&[0; 4]);
    arg.quad(offset);
    arg.word(stable);
    arg.opaque(data)?;
    Ok(arg)
}
