//! WRITE and COMMIT against the server: each request runs the path a COMPOUND
//! does. A test that needs two of them at one moment holds a flush at its
//! fsync, or a write before its `pwrite`, and watches the others park.

use crate::core::ObjectId;
use crate::status::{ACCESS, BAD_STATE, DELAY, IO};
use crate::volume::{execute::PER_EXPORT, tests::Served, *};
use crate::{ids::ClientId, nfs::seam};
use std::{
    path::PathBuf,
    sync::mpsc,
    thread::ScopedJoinHandle,
    time::{Duration, Instant},
};

const LIMIT: Duration = Duration::from_secs(5);

/// An export holding "file", whose contents are "original".
struct Export(PathBuf);

impl Export {
    fn new() -> Result<Self> {
        let root =
            std::env::temp_dir().join(format!("glidenfs-sync-{:x}", u64::from_be_bytes(random()?)));
        std::fs::create_dir(&root)?;
        std::fs::write(root.join("file"), b"original")?;
        Ok(Self(root))
    }
}

impl Drop for Export {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A server with every test client's session made: a fenced export makes none.
fn served(root: &Path) -> Result<Served> {
    let volume = Served::new(root)?;
    for client in 0..8 {
        volume.compound(ClientId(client));
    }
    Ok(volume)
}

fn fixture(test: impl FnOnce(&Served, ObjectId, &Path) -> Result<()>) -> Result<()> {
    let export = Export::new()?;
    let volume = served(&export.0)?;
    let file = lookup(&volume, b"file")?;
    test(&volume, file, &export.0.join("file"))
}

fn lookup(volume: &Served, name: &[u8]) -> Result<ObjectId> {
    volume.child(volume.root_id(), name)
}

/// The file "other" beside `path`, holding `bytes`.
fn other(volume: &Served, path: &Path, bytes: &[u8]) -> Result<ObjectId> {
    std::fs::write(path.with_file_name("other"), bytes)?;
    lookup(volume, b"other")
}

/// A duplicate of the O_PATH descriptor that pins `id`: fsync on it fails.
fn pin(volume: &Served, id: ObjectId) -> Result<File> {
    Ok(volume.export.core.view(id).ok_or(IO)?.pin.try_clone()?)
}

/// (unflushed writes, flushes that took writes, whether a flush runs).
fn flush_state(volume: &Served, id: ObjectId) -> Result<(bool, u64, bool)> {
    volume
        .export
        .core
        .state_for_test(|state| state.flush_for_test(id))
        .ok_or(IO)
}

fn witness(volume: &Served, id: ObjectId) -> Option<std::sync::Arc<data::Descriptor>> {
    volume
        .export
        .core
        .state_for_test(|state| state.witness_for_test(id))
}

fn pending(volume: &Served, id: ObjectId) -> bool {
    witness(volume, id).is_some()
}

/// Make the pending witness of `id` an O_PATH descriptor, so that the next
/// flush of what it speaks for fails. It stays charged to the export.
fn break_witness(volume: &Served, id: ObjectId) -> Result<()> {
    let file = pin(volume, id)?;
    let permit = volume.writeback.permit().ok_or(IO)?;
    let broken = data::Descriptor::witness(file, permit);
    let done = volume
        .export
        .core
        .state_for_test(|state| state.set_witness_for_test(id, broken));
    if done { Ok(()) } else { Err(IO) }
}

/// A flush or stable write held at its next fsync.
struct HeldSync {
    reached: mpsc::Receiver<u64>,
    release: mpsc::Sender<Option<File>>,
}

impl HeldSync {
    fn arm(volume: &Served) -> Self {
        let (at, reached) = mpsc::channel();
        let (release, gate) = mpsc::channel::<Option<File>>();
        volume.writeback.hook_next_sync(Box::new(move |file| {
            let _ = at.send(rustix::fs::tell(file).unwrap_or(u64::MAX));
            gate.recv_timeout(LIMIT).ok().flatten()
        }));
        Self { reached, release }
    }

    /// The position of the descriptor the fsync holds.
    fn wait(&self) -> Result<u64> {
        self.reached.recv_timeout(LIMIT).map_err(|_| IO)
    }

    /// Let the fsync run, on `instead` when there is one.
    fn release(&self, instead: Option<File>) -> Result<()> {
        self.release.send(instead).map_err(|_| IO)
    }
}

/// Wait until `count` requests are parked: (for the file, for its flush).
fn parked(volume: &Served, id: ObjectId, count: (usize, usize)) -> Result<()> {
    let end = Instant::now() + LIMIT;
    loop {
        let waiting = volume
            .export
            .core
            .state_for_test(|state| state.waiting_for_test(id));
        if waiting == count {
            return Ok(());
        }
        if Instant::now() > end {
            assert_eq!(waiting, count, "parked requests");
        }
        std::thread::yield_now();
    }
}

fn join<T>(thread: ScopedJoinHandle<'_, Result<T>>) -> Result<T> {
    thread.join().map_err(|_| IO)?
}

fn write(volume: &Served, id: ObjectId, stable: u32, data: &[u8]) -> Result<u32> {
    write_at(volume, id, 0, stable, data)
}

fn write_at(volume: &Served, id: ObjectId, offset: u64, stable: u32, data: &[u8]) -> Result<u32> {
    let (committed, verifier) = write_reply(volume, ClientId(1), id, offset, stable, data)?;
    assert_eq!(verifier, volume.verifier);
    Ok(committed)
}

fn write_reply(
    volume: &Served,
    client: ClientId,
    id: ObjectId,
    offset: u64,
    stable: u32,
    data: &[u8],
) -> Result<(u32, [u8; 8])> {
    let mut files = volume.compound(client);
    files.set(Handle::Real(id));
    let reply = io_status(&mut files, 38, &write_args(offset, stable, data)?)?;
    let mut x = Input(&reply);
    assert_eq!(x.word()? as usize, data.len());
    let committed = x.word()?;
    const ALLOWED: [(u32, u32); 6] = include!("../../../../../verify/fixtures/write-stability.in");
    assert!(ALLOWED.contains(&(stable, committed)));
    let verifier = x.fixed()?;
    x.end()?;
    Ok((committed, verifier))
}

fn commit(volume: &Served, id: ObjectId) -> Result<()> {
    assert_eq!(commit_reply(volume, ClientId(2), id)?, volume.verifier);
    Ok(())
}

fn commit_reply(volume: &Served, client: ClientId, id: ObjectId) -> Result<[u8; 8]> {
    let mut files = volume.compound(client);
    files.set(Handle::Real(id));
    let mut out = Output::default();
    files.operation(5, &mut Input(&[0; 12]), &mut out, Budget::UNLIMITED)?;
    out.0.try_into().map_err(|_| BAD_XDR)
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

// Kept: cited by name in the Duvet COMMIT-pilot evidence (verify/duvet/evidence.py INSTANCE_TESTS, with its tests.rs link annotation); its wire twin is nfs::tests::volume::writeback_wire::wb_one_write_verifier_across_clients_files_and_stability_levels.
#[test]
fn one_write_verifier_across_clients_files_and_stability_levels() -> Result<()> {
    fixture(|volume, first, path| {
        let second = other(volume, path, b"original")?;
        assert_ne!(first, second);
        let (a, b) = (ClientId(1), ClientId(2));

        // Pin the first clean COMMIT reply before either client writes.
        let expected = commit_reply(volume, a, first)?;
        assert_eq!(expected, volume.verifier);
        for (client, id) in [(a, first), (b, second)] {
            let reply = write_reply(volume, client, id, 0, 0, b"unstable")?;
            assert_eq!(reply, (0, expected));
        }
        // The other client flushes only the first file. A stable WRITE
        // drains the second file and leaves a clean COMMIT for its writer.
        assert_eq!(commit_reply(volume, b, first)?, expected);
        assert!(!flush_state(volume, first)?.0);
        assert!(pending(volume, second));
        let (level, verifier) = write_reply(volume, a, second, 0, 1, b"datasync")?;
        assert!(matches!(level, 1 | 2));
        assert_eq!(verifier, expected);
        assert!(!flush_state(volume, second)?.0);
        assert_eq!(commit_reply(volume, b, second)?, expected);

        let reply = write_reply(volume, b, first, 0, 2, b"filesync")?;
        assert_eq!(reply, (2, expected));
        assert!(!flush_state(volume, first)?.0);
        assert_eq!(commit_reply(volume, a, first)?, expected);
        assert_eq!(std::fs::read(path)?, b"filesync");
        assert_eq!(std::fs::read(path.with_file_name("other"))?, b"datasync");
        Ok(())
    })
}

// Kept: compares the retained witness descriptors of two inodes, internal state with no wire path.
#[test]
fn commit_syncs_only_the_selected_witness() -> Result<()> {
    fn witness_fd(volume: &Served, id: ObjectId) -> Result<i32> {
        let file = witness(volume, id).ok_or(IO)?;
        assert_eq!(file.metadata()?.ino(), volume.inode(id)?);
        Ok(file.as_raw_fd())
    }

    let (a, b) = (ClientId(1), ClientId(2));
    for (writer, caller) in [(a, b), (b, a)] {
        for fault in [None, Some(a), Some(b)] {
            fixture(|volume, first, path| {
                let second = other(volume, path, b"original")?;
                assert_ne!(volume.inode(first)?, volume.inode(second)?);
                assert_ne!(first, second);
                for (client, id, bytes) in [(a, first, b"left"), (b, second, b"next")] {
                    let reply = write_reply(volume, client, id, 0, 0, bytes)?;
                    assert_eq!(reply, (0, volume.verifier));
                    assert_eq!(flush_state(volume, id)?, (true, 0, false));
                    // A retained O_PATH descriptor fails only if actually synced.
                    if fault == Some(client) {
                        break_witness(volume, id)?;
                    }
                }

                // The caller selects the other writer's file, leaving its own dirty.
                let (selected, left) = if writer == a {
                    (first, second)
                } else {
                    (second, first)
                };
                let retained = witness_fd(volume, left)?;
                assert_ne!(witness_fd(volume, selected)?, retained);
                let mut files = volume.compound(caller);
                let mut put = Output::default();
                put.opaque(&selected)?;
                let mut out = Output::default();
                files.operation(22, &mut Input(&put.0), &mut out, Budget::UNLIMITED)?;
                assert!(out.0.is_empty());
                let result = files.operation(5, &mut Input(&[0; 12]), &mut out, Budget::UNLIMITED);
                if fault == Some(writer) {
                    assert_eq!(result, Err(IO));
                    assert!(out.0.is_empty());
                    assert_eq!(volume.writeback.ready(), Err(IO));
                    assert!(volume.export.core.fenced());
                } else {
                    result?;
                    volume.writeback.ready()?;
                    assert_eq!(out.0, volume.verifier);
                    assert!(!flush_state(volume, selected)?.0);
                }
                assert_eq!(flush_state(volume, selected)?, (false, 1, false));
                assert!(!pending(volume, selected));
                assert_eq!(flush_state(volume, left)?, (true, 0, false));
                assert_eq!(witness_fd(volume, left)?, retained);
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
            let volume = Served::new(root)?;
            let id = lookup(&volume, b"file")?;
            let before = commit_reply(&volume, client, id)?;
            //= rfc8881.txt#section-18.32.3
            //= type=test
            //# This cookie MUST be unchanged during a single
            //# instance of the NFSv4.1 server and MUST be unique between instances
            //# of the NFSv4.1 server.
            assert!(seen.insert(before));
            let reply = write_reply(&volume, client, id, 0, 2, b"original")?;
            assert_eq!(reply, (2, before));
            assert_eq!(commit_reply(&volume, client, id)?, before);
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

    fn select_open(files: &mut Files<'_>, id: ObjectId) -> Result<StateId> {
        let mut put = Output::default();
        put.opaque(&id)?;
        assert!(call(files, 22, &put.0)?.is_empty());
        let mut args = Output::default();
        args.words(&[0, 3, 0, 0, 0]);
        args.opaque(&id)?;
        args.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
        let mut out = Output::default();
        files.reclaimed()?;
        files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
        StateId::decode(&mut Input(&out.0))
    }

    fn check(files: &mut Files<'_>, id: ObjectId, state: StateId) -> Result<()> {
        assert!(matches!(*files.handle()?, Handle::Real(at) if at == id));
        let current = files
            .state
            .map(|id| StateId::from_state(id, files.volume.boot));
        assert_eq!(current, Some(state));
        let mut expected = Output::default();
        expected.opaque(&id)?;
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
            let saved = other(volume, path, b"other")?;
            assert_ne!(current, saved);
            assert_eq!(write(volume, saved, 0, b"saved")?, 0);
            if dirty {
                assert_eq!(write(volume, current, 0, b"current")?, 0);
            }
            let mut files = volume.compound(ClientId(2));
            let first = select_open(&mut files, saved)?;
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
            assert_eq!(pending(volume, current), dirty);
            assert_eq!(call(&mut files, 5, &[0; 12])?, volume.verifier);
            check(&mut files, current, second)?;
            assert!(!pending(volume, current));
            assert!(pending(volume, saved));

            close_current(&mut files)?;
            grants(&mut files, 0, BAD_STATE.0)?;
            assert!(call(&mut files, 31, &[])?.is_empty()); // RESTOREFH
            check(&mut files, saved, first)?;
            let mut read = Output::default();
            first.encode(&mut read);
            read.words(&[0, 0, 5]);
            let mut data = Output::default();
            data.word(1); // EOF
            data.opaque(b"saved")?;
            assert_eq!(call(&mut files, 25, &read.0)?, data.0);
            assert!(pending(volume, saved));
            assert_eq!(call(&mut files, 5, &[0; 12])?, volume.verifier);
            check(&mut files, saved, first)?;
            assert!(!pending(volume, saved));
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
    fixture(|volume, id, _| {
        let mut files = volume.compound(ClientId(2));
        files.set(Handle::Real(id));
        for overflow in [10066, 10067] {
            // After opcode and status, reserve the verifier and the next
            // operation's error. SETATTR includes an empty attrsset bitmap.
            for (next, fit) in [(None, 8), (Some(10), 16), (Some(34), 20)] {
                assert_eq!(write(volume, id, 0, b"unstable")?, 0);
                let before = flush_state(volume, id)?;
                assert!(before.0 && pending(volume, id));
                let mut args = Output::default();
                args.words(&[0; 3]);
                if let Some(op) = next {
                    args.word(op);
                }
                let budget = |room| Budget::for_test(room, u32::from(next.is_some()), overflow);
                let mut out = Output::default();
                for room in [fit - 4, fit - 1] {
                    let short = files.operation(5, &mut Input(&args.0), &mut out, budget(room));
                    assert_eq!(flush_state(volume, id)?, before);
                    assert!(pending(volume, id));
                    assert_eq!(short, Err(Status(overflow)));
                    assert!(out.0.is_empty());
                }
                files.operation(5, &mut Input(&args.0), &mut out, budget(fit))?;
                assert_eq!(out.0, volume.verifier);
                assert!(!flush_state(volume, id)?.0 && !pending(volume, id));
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

// Kept: counts this process's open descriptors, no wire view.
#[test]
fn anonymous_unstable_writes_share_one_descriptor_until_commit() -> Result<()> {
    fixture(|volume, id, path| {
        let initial = descriptors(path)?;
        assert_eq!(initial, 1);
        write(volume, id, 0, b"")?;
        assert_eq!(descriptors(path)?, initial);
        for value in [1, 2, 3] {
            assert_eq!(write(volume, id, 0, &[value; 8])?, 0);
            assert_eq!(descriptors(path)?, initial + 1);
        }
        commit(volume, id)?;
        assert_eq!(descriptors(path)?, initial);
        assert_eq!(std::fs::read(path)?, [3; 8]);
        Ok(())
    })
}

// Kept: takes the export's writeback permits directly, no wire view.
#[test]
fn budget_exhaustion_requires_stable_writes_until_permits_return() -> Result<()> {
    fixture(|volume, id, path| {
        let permits: Vec<_> = (0..PER_EXPORT)
            .filter_map(|_| volume.writeback.permit())
            .collect();
        assert_eq!(permits.len(), PER_EXPORT);
        assert!(volume.writeback.permit().is_none());
        assert_eq!(write(volume, id, 0, b"overflow")?, 2);
        assert_eq!(descriptors(path)?, 1);
        drop(permits);
        assert_eq!(write(volume, id, 0, b"unstable")?, 0);
        assert_eq!(descriptors(path)?, 2);
        assert_eq!(write(volume, id, 1, b"stronger")?, 2);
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
    let pool = crate::pool::Pool::new(execute::SHAPE, 9)?;
    let exports = (0..9)
        .map(|i| pool.share(i).map(execute::Writeback::new))
        .collect::<Option<Vec<_>>>()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let (last, hammerers) = exports.split_last().ok_or(io::ErrorKind::InvalidInput)?;
    let mut held = Vec::new();
    for export in hammerers {
        held.extend(std::iter::from_fn(|| export.permit()));
    }
    let own: Vec<_> = std::iter::from_fn(|| last.permit()).collect();
    assert_eq!(own.len(), 1024 / 9);
    Ok(())
}

// Kept: swaps the pending witness for an O_PATH descriptor, internal state with no wire path.
#[test]
fn stable_write_reports_an_older_witness_failure_before_commit() -> Result<()> {
    for stable in [1, 2] {
        fixture(|volume, id, path| {
            assert_eq!(write(volume, id, 0, b"previous")?, 0);
            // Fault only the retained descriptor. The anonymous stable WRITE
            // gets a fresh writable description and touches a different block.
            break_witness(volume, id)?;
            volume.writeback.ready()?;
            let mut files = volume.compound(ClientId(2));
            files.set(Handle::Real(id));
            let mut out = Output::default();
            let args = write_args(4096, stable, b"next")?;
            let result = files.operation(38, &mut Input(&args.0), &mut out, Budget::UNLIMITED);
            assert_eq!(result, Err(IO), "stable_how={stable}");
            assert!(out.0.is_empty());
            assert_eq!(volume.writeback.ready(), Err(IO));
            assert!(volume.export.core.fenced());

            // The store ran before the old witness failed. A fresh successful
            // fsync cannot clear the fence or make the first COMMIT succeed.
            let mut bytes = [0; 4];
            File::open(path)?.read_exact_at(&mut bytes, 4096)?;
            assert_eq!(&bytes, b"next");
            let pinned = volume.export.core.view(id).ok_or(IO)?.pin;
            disk::caller::open(&ForCaller::new(volume.own()), &pinned, 2)?.sync_all()?;
            assert_eq!(commit(volume, id), Err(IO));
            // State keeps the witness of a fenced export until it is dropped
            // (the replaced server released it in the failing drain).
            assert!(pending(volume, id));
            assert_eq!(volume.writeback.available(), PER_EXPORT - 1);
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
/// barrier must not return success: the export is fenced in the step that ends
/// it. All eight writers answer IO.
fn concurrent_stable_writers_of_one_inode_all_fail_once_a_barrier_failed() -> Result<()> {
    const WRITERS: u64 = 8;
    fixture(|volume, id, _| {
        assert_eq!(write(volume, id, 0, b"previous")?, 0);
        break_witness(volume, id)?;
        let start = std::sync::Barrier::new(usize::try_from(WRITERS).or(Err(IO))?);
        let answers: Vec<Result<(u32, [u8; 8])>> = std::thread::scope(|scope| {
            let writers: Vec<_> = (0..WRITERS)
                .map(|i| {
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        write_reply(volume, ClientId(i), id, 4096 * (i + 1), 2, b"next")
                    })
                })
                .collect();
            writers
                .into_iter()
                .map(|w| w.join().unwrap_or(Err(DELAY)))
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
        let export = execute::Writeback::new(crate::pool::Share::solo(execute::SHAPE));
        let first = crate::report::reported();
        let failure = export.finish(Err(io::Error::from_raw_os_error(errno)));
        assert_eq!(
            crate::report::reported(),
            first + 1,
            "first failure reported"
        );
        assert_eq!(
            failure.map_err(|e| super::commit_error(e.status, export.ready().is_err())),
            Err(IO)
        );
        assert_eq!(export.ready(), Err(IO));
        // Only the first failure is reported: the export is already fenced.
        let before = crate::report::reported();
        let again = export.finish(Err(io::Error::from_raw_os_error(errno)));
        assert!(again.is_err());
        assert_eq!(crate::report::reported(), before);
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
    fixture(|volume, id, path| {
        std::fs::write(path.with_file_name("clean"), b"clean")?;
        let clean = lookup(volume, b"clean")?;
        assert_eq!(write(volume, id, 0, b"first")?, 0);
        break_witness(volume, id)?;
        assert_eq!(commit(volume, id), Err(IO));
        for target in [id, clean] {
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

// Kept: holds one inode's COMMIT in flight while another's fails, which no COMPOUND can arrange.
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
            let second = other(volume, path, b"original")?;
            assert_ne!(volume.inode(first)?, volume.inode(second)?);
            assert_eq!(write(volume, first, 0, b"first")?, 0);
            if !matches!(case, Case::Empty) {
                assert_eq!(write(volume, second, 0, b"second")?, 0);
            }
            std::thread::scope(|scope| -> Result<()> {
                let held = HeldSync::arm(volume);
                let admitted = scope.spawn(move || commit_reply(volume, ClientId(3), second));
                held.wait()?;
                let (dirty, taken, running) = flush_state(volume, second)?;
                let batch = u64::from(!matches!(case, Case::Empty));
                assert_eq!((dirty, taken, running), (false, batch, true), "{case:?}");
                // The covered request waits for the flush that will answer it.
                let covered = if matches!(case, Case::Covered) {
                    let follower = scope.spawn(move || commit_reply(volume, ClientId(4), second));
                    parked(volume, second, (0, 1))?;
                    Some(follower)
                } else {
                    None
                };
                // Keep the second inode's flush while the first fails fsync on O_PATH.
                volume.writeback.ready()?;
                break_witness(volume, first)?;
                assert_eq!(commit(volume, first), Err(IO));
                assert_eq!(volume.writeback.ready(), Err(IO));
                if let Some(follower) = covered {
                    assert_eq!(join(follower), Err(IO), "{case:?}");
                }
                held.release(None)?;
                assert_eq!(join(admitted), Err(IO), "{case:?}");
                Ok(())
            })?;

            // A late completion must not clear the fence for fresh calls,
            // even when the original inode can sync again on a fresh fd.
            let pinned = volume.export.core.view(first).ok_or(IO)?.pin;
            disk::caller::open(&ForCaller::new(volume.own()), &pinned, 2)?.sync_all()?;
            assert_eq!(volume.writeback.ready(), Err(IO));
            let before = std::fs::read(path)?;
            for requested in 0..=2 {
                assert_eq!(commit(volume, second), Err(IO));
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
    let export = Export::new()?;
    let path = export.0.join("file");
    let beside = export.0.join("other");
    let volume = served(&export.0)?;
    let id = lookup(&volume, b"file")?;
    let second = other(&volume, &path, b"abcdef")?;
    assert_eq!(write(&volume, id, 0, b"first")?, 0);
    assert_eq!(write(&volume, second, 0, b"second")?, 0);
    // Substitute an O_PATH descriptor to produce one real fsync
    // error. The KVM test separately exercises actual delayed EIO.
    break_witness(&volume, id)?;
    assert_eq!(commit(&volume, id), Err(IO));
    assert_eq!(commit(&volume, id), Err(IO));
    assert_eq!(commit(&volume, second), Err(IO));
    assert_eq!(write(&volume, second, 0, b"rejected"), Err(IO));
    assert_eq!(std::fs::read(&beside)?, b"second");
    assert_eq!(descriptors(&beside)?, 2);
    assert!(volume.export.drain().is_err());
    // Only the untouched file's witness is still owed. Drain flushes through
    // it and State holds it until the server is dropped.
    assert_eq!(volume.writeback.available(), PER_EXPORT - 1);
    fixture(|neighbor, healthy, _| {
        assert_ne!(neighbor.verifier, volume.verifier);
        assert_eq!(write(neighbor, healthy, 0, b"healthy")?, 0);
        commit(neighbor, healthy)
    })?;
    drop(volume);
    assert_eq!(descriptors(&beside)?, 0);
    Ok(())
}

// Kept: holds one commit batch in flight, which no COMPOUND can arrange.
#[test]
fn next_unstable_write_keeps_its_own_witness_during_commit() -> Result<()> {
    fixture(|volume, id, path| {
        assert_eq!(write(volume, id, 0, b"previous")?, 0);
        std::thread::scope(|scope| -> Result<()> {
            let held = HeldSync::arm(volume);
            let leader = scope.spawn(move || commit_reply(volume, ClientId(3), id));
            held.wait()?;
            assert_eq!(flush_state(volume, id)?, (false, 1, true));
            let during = scope.spawn(move || commit_reply(volume, ClientId(4), id));
            parked(volume, id, (0, 1))?;
            // The WRITE is not blocked by the held COMMIT.
            assert_eq!(write(volume, id, 0, b"nextdata")?, 0);
            assert_eq!(flush_state(volume, id)?, (true, 1, true));
            assert_eq!(descriptors(path)?, 3);
            held.release(None)?;
            join(leader)?;
            join(during)?;
            Ok(())
        })?;
        assert_eq!(descriptors(path)?, 2);
        assert!(pending(volume, id));
        commit(volume, id)?;
        assert_eq!(descriptors(path)?, 1);
        assert_eq!(std::fs::read(path)?, b"nextdata");
        Ok(())
    })
}

// Kept: holds one commit batch in flight, which no COMPOUND can arrange.
#[test]
fn commit_keeps_disjoint_extensions_pending_across_an_older_flush() -> Result<()> {
    for (offset, count) in [(0, 0), (0, 3), (4097, 0), (4097, 4099)] {
        fixture(|volume, id, path| {
            assert_eq!(write(volume, id, 0, b"old data")?, 0);
            std::thread::scope(|scope| -> Result<()> {
                let held = HeldSync::arm(volume);
                let leader = scope.spawn(move || commit_reply(volume, ClientId(3), id));
                held.wait()?;
                let follower = scope.spawn(move || commit_reply(volume, ClientId(4), id));
                parked(volume, id, (0, 1))?;

                // The first batch has detached. A follower that observed it
                // before the file grew must leave the later UNSTABLE writes
                // pending.
                assert_eq!(write(volume, id, 0, b"new")?, 0);
                assert_eq!(write_at(volume, id, 4097, 0, b"middle")?, 0);
                assert_eq!(write_at(volume, id, 8193, 0, b"tail")?, 0);
                assert_eq!(flush_state(volume, id)?, (true, 1, true));
                let barriers = volume.barriers_for_test();
                held.release(None)?;
                join(leader)?;
                join(follower)?;
                assert_eq!(volume.barriers_for_test(), barriers);
                Ok(())
            })?;
            assert_eq!(flush_state(volume, id)?, (true, 1, false));
            assert!(pending(volume, id));

            // GlideNFS uses one whole-file sync even for a smaller range.
            let mut files = volume.compound(ClientId(2));
            files.set(Handle::Real(id));
            let mut args = Output::default();
            args.quad(offset);
            args.word(count);
            let mut out = Output::default();
            files.operation(5, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
            assert_eq!(out.0, volume.verifier);
            assert_eq!(flush_state(volume, id)?, (false, 2, false));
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

// Kept: reads the pending batch counters across a permission change, internal state with no wire path.
#[test]
fn revoked_commit_keeps_the_writeback_error_for_an_authorized_flush() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode =
        |path: &Path, mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));

    fixture(|volume, id, path| {
        assert_eq!(write(volume, id, 0, b"previous")?, 0);
        // A COMMIT that the running flush would answer still needs access.
        std::thread::scope(|scope| -> Result<()> {
            let held = HeldSync::arm(volume);
            let leader = scope.spawn(move || commit_reply(volume, ClientId(3), id));
            held.wait()?;
            mode(path, 0o400)?;
            assert_eq!(commit(volume, id), Err(ACCESS));
            mode(path, 0o600)?;
            held.release(None)?;
            join(leader)?;
            Ok(())
        })?;
        assert_eq!(write(volume, id, 0, b"nextdata")?, 0);
        let target = flush_state(volume, id)?;
        // Only this descriptor fails fsync. Reopening it would lose the error.
        break_witness(volume, id)?;
        // External chmod skips the NFS SETATTR drain barrier.
        mode(path, 0o400)?;
        assert_eq!(commit(volume, id), Err(ACCESS));
        assert_eq!(flush_state(volume, id)?, target);
        assert!(!target.2);
        assert_eq!(volume.writeback.available(), PER_EXPORT - 1);
        volume.writeback.ready()?;
        mode(path, 0o600)?;
        assert_eq!(commit(volume, id), Err(IO));
        assert_eq!(volume.writeback.ready(), Err(IO));
        assert_eq!(volume.writeback.available(), PER_EXPORT);
        Ok(())
    })
}

/// Two COMMITs that arrived before the flush which takes `previous`, held
/// behind a second unstable write; a later write lands while that flush runs.
/// The one that waited must leave the later batch alone.
fn queued_behind_a_write(volume: &Served, id: ObjectId, start: u64) -> Result<()> {
    assert!(
        volume
            .export
            .core
            .state_for_test(|state| state.set_taken_for_test(id, start))
    );
    assert_eq!(write(volume, id, 0, b"previous")?, 0);
    std::thread::scope(|scope| -> Result<()> {
        let (at, reached) = mpsc::channel();
        let (release, gate) = mpsc::channel::<()>();
        let writer = scope.spawn(move || {
            let _armed = seam::arm_mid_anonymous_io(move || {
                let _ = at.send(());
                let _ = gate.recv_timeout(LIMIT);
            });
            write_reply(volume, ClientId(3), id, 0, 0, b"previous")
        });
        reached.recv_timeout(LIMIT).map_err(|_| IO)?;
        let held = HeldSync::arm(volume);
        let first = scope.spawn(move || commit_reply(volume, ClientId(4), id));
        parked(volume, id, (1, 0))?;
        let queued = scope.spawn(move || commit_reply(volume, ClientId(5), id));
        parked(volume, id, (2, 0))?;
        release.send(()).map_err(|_| IO)?;
        join(writer)?;
        held.wait()?;
        parked(volume, id, (0, 1))?;
        let next = start.wrapping_add(1);
        assert_eq!(flush_state(volume, id)?, (false, next, true));
        assert_eq!(write(volume, id, 0, b"nextdata")?, 0);
        let barriers = volume.barriers_for_test();
        held.release(None)?;
        join(first)?;
        join(queued)?;
        // The queued one ran no flush: the later batch is still pending.
        assert_eq!(volume.barriers_for_test(), barriers);
        assert_eq!(flush_state(volume, id)?, (true, next, false));
        Ok(())
    })
}

// Kept: holds queued commits across later writes, which no COMPOUND can arrange.
#[test]
fn queued_commit_never_consumes_a_later_batch() -> Result<()> {
    fixture(|volume, id, path| {
        queued_behind_a_write(volume, id, 0)?;
        assert_eq!(descriptors(path)?, 2);
        assert!(pending(volume, id));
        commit(volume, id)?;
        assert_eq!(descriptors(path)?, 1);
        Ok(())
    })
}

// Kept: orders threads inside one commit batch, which COMPOUND serialises.
#[test]
fn followers_wait_for_the_leader_and_share_its_failure() -> Result<()> {
    fixture(|volume, id, _| {
        assert_eq!(write(volume, id, 0, b"previous")?, 0);
        std::thread::scope(|scope| -> Result<()> {
            let held = HeldSync::arm(volume);
            let leader = scope.spawn(move || commit_reply(volume, ClientId(2), id));
            held.wait()?;
            // Two arrive while the flush covers all writes, two after another.
            let mut followers = Vec::new();
            for (count, client) in [3, 4].into_iter().enumerate() {
                followers.push(scope.spawn(move || commit_reply(volume, ClientId(client), id)));
                parked(volume, id, (0, count + 1))?;
            }
            assert_eq!(write(volume, id, 0, b"nextdata")?, 0);
            for (count, client) in [5, 6].into_iter().enumerate() {
                followers.push(scope.spawn(move || commit_reply(volume, ClientId(client), id)));
                parked(volume, id, (0, count + 3))?;
            }
            std::thread::sleep(Duration::from_millis(100));
            assert!(followers.iter().all(|f| !f.is_finished()));
            held.release(Some(pin(volume, id)?))?;
            assert_eq!(join(leader), Err(IO));
            for follower in followers {
                assert_eq!(join(follower), Err(IO));
            }
            Ok(())
        })
    })
}

// Kept: swaps the flushing and pending witnesses and inspects them, internal state with no wire path.
#[test]
fn failed_commit_fences_the_next_batch_without_losing_its_descriptor() -> Result<()> {
    fixture(|volume, id, path| {
        assert_eq!(write(volume, id, 0, b"previous")?, 0);
        std::thread::scope(|scope| -> Result<()> {
            let held = HeldSync::arm(volume);
            let leader = scope.spawn(move || commit_reply(volume, ClientId(3), id));
            // A dup shares both the file position and the writeback error
            // cursor. The batch's descriptor was never moved.
            assert_eq!(held.wait()?, 0);
            assert!(flush_state(volume, id)?.2);
            let during = scope.spawn(move || commit_reply(volume, ClientId(4), id));
            parked(volume, id, (0, 1))?;
            assert_eq!(write(volume, id, 0, b"nextdata")?, 0);
            assert_eq!(volume.writeback.available(), PER_EXPORT - 2);
            // Mark the second description so we can also detect a later reopen.
            let next = witness(volume, id).ok_or(IO)?;
            rustix::fs::seek(&**next, rustix::fs::SeekFrom::Start(7))?;
            held.release(Some(pin(volume, id)?))?;
            assert_eq!(join(leader), Err(IO));
            assert_eq!(join(during), Err(IO));
            Ok(())
        })?;
        assert_eq!(volume.writeback.ready(), Err(IO));
        assert_eq!(volume.writeback.available(), PER_EXPORT - 1);
        assert_eq!(commit(volume, id), Err(IO));
        for requested in 0..=2 {
            assert_eq!(write(volume, id, requested, b"rejected"), Err(IO));
        }
        // SETATTR, which drains the pending writes, is refused too.
        let mut files = volume.compound(ClientId(2));
        files.set(Handle::Real(id));
        let mut args = Output::default();
        args.words(&[0, 0, 0, 0, 2, 0, 2]);
        args.opaque(&0o600_u32.to_be_bytes())?;
        assert_eq!(io_status(&mut files, 34, &args), Err(IO));
        assert_eq!(std::fs::read(path)?, b"nextdata");
        assert_eq!(descriptors(path)?, 2);
        assert_eq!(flush_state(volume, id)?, (true, 1, false));
        let next = witness(volume, id).ok_or(IO)?;
        assert_eq!(rustix::fs::tell(&**next)?, 7);
        drop(next);
        assert!(volume.export.drain().is_err());
        assert_eq!(volume.writeback.ready(), Err(IO));
        // State holds the unflushed witness until the server is dropped.
        assert_eq!(volume.writeback.available(), PER_EXPORT - 1);
        assert_eq!(descriptors(path)?, 2);
        Ok(())
    })
}

// Kept: counts the barriers one inode runs under thread contention, no wire view.
#[test]
fn concurrent_writers_and_committers_share_one_inode_barrier() -> Result<()> {
    fixture(|volume, id, path| {
        std::thread::scope(|scope| -> Result<()> {
            let mut workers = Vec::new();
            for i in 0..8 {
                workers.push(scope.spawn(move || -> Result<()> {
                    // A client of its own: one request cannot run twice.
                    let client = ClientId(u64::from(i));
                    for _ in 0..32 {
                        if i % 2 == 0 {
                            write_reply(volume, client, id, 0, 0, &[i; 8])?;
                        } else {
                            commit_reply(volume, client, id)?;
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
        volume.export.drain()?;
        // Whatever the last write left pending, one COMMIT releases.
        commit(volume, id)?;
        assert_eq!(descriptors(path)?, 1);
        assert_eq!(volume.writeback.available(), PER_EXPORT);
        let data = std::fs::read(path)?;
        assert_eq!(data.len(), 8);
        assert!(data.iter().all(|v| Some(v) == data.first()));
        Ok(())
    })
}

/// Three COMMITs that arrive during a flush, after a later write, all get an
/// answer once it ends (RFC 8881 §18.3.3: COMMIT returns the status of the
/// flush).
// Kept: parks three COMMITs behind one held flush, which no COMPOUND can arrange.
#[test]
fn three_commits_parked_behind_a_flush_are_all_answered() -> Result<()> {
    fixture(|volume, id, _| {
        assert_eq!(write(volume, id, 0, b"previous")?, 0);
        std::thread::scope(|scope| -> Result<()> {
            let held = HeldSync::arm(volume);
            let leader = scope.spawn(move || commit_reply(volume, ClientId(2), id));
            held.wait()?;
            assert_eq!(write(volume, id, 0, b"nextdata")?, 0);
            let mut followers = Vec::new();
            for (count, client) in [3, 4, 5].into_iter().enumerate() {
                followers.push(scope.spawn(move || commit_reply(volume, ClientId(client), id)));
                parked(volume, id, (0, count + 1))?;
            }
            held.release(None)?;
            join(leader)?;
            for follower in followers {
                join(follower)?;
            }
            Ok(())
        })
    })
}

// Kept: reattaches a retained descriptor behind the server's back, internal state with no wire path.
#[test]
fn commit_after_independent_sync_and_reattach() -> Result<()> {
    fixture(|volume, id, path| {
        assert_eq!(write(volume, id, 0, b"modified")?, 0);
        // A different descriptor can finish writeback without clearing
        // this server's pending witness. Both COMMITs still have to work.
        std::fs::File::open(path)?.sync_all()?;
        assert!(flush_state(volume, id)?.0 && pending(volume, id));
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
        commit(volume, id)?;
        assert!(!flush_state(volume, id)?.0 && !pending(volume, id));
        commit(volume, id)?;

        // Reopen the stable file with no previous in-memory witnesses.
        // The separate paired crash trial establishes actual data loss.
        let next = Served::new(path.parent().ok_or(BAD_XDR)?)?;
        let reopened = lookup(&next, b"file")?;
        assert_eq!(flush_state(&next, reopened)?, (false, 0, false));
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
        commit(&next, reopened)?;
        assert_eq!(std::fs::read(path)?, b"modified");
        Ok(())
    })
}

// Kept: fails the fsync of a clean COMMIT, internal state with no wire path.
#[test]
fn clean_commit_checks_the_sync_result() -> Result<()> {
    fixture(|volume, id, _| {
        assert_eq!(flush_state(volume, id)?, (false, 0, false));
        // A real sync on this O_PATH descriptor must fail even on a clean file.
        let bad = pin(volume, id)?;
        volume
            .writeback
            .hook_next_sync(Box::new(move |_| Some(bad)));
        assert_eq!(commit(volume, id), Err(IO));
        assert_eq!(volume.writeback.ready(), Err(IO));
        assert!(volume.export.core.fenced());
        Ok(())
    })
}

mod independent;
mod stateright;

// Kept: cited by name in the Duvet COMMIT-pilot evidence (verify/duvet/evidence.py ARGUMENT_TEST, test_commit_pilot.py); its wire twin is nfs::tests::volume::writeback_wire::wb_commit_consumes_exactly_twelve_bytes.
#[test]
fn commit_consumes_exactly_twelve_bytes_before_flush() -> Result<()> {
    fixture(|volume, id, _| {
        assert_eq!(write(volume, id, 0, b"pending")?, 0);
        let before = flush_state(volume, id)?;
        assert!(before.0 && pending(volume, id));
        let mut files = volume.compound(ClientId(2));
        files.set(Handle::Real(id));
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
            assert_eq!(flush_state(volume, id)?, before);
        }
        args.word(10);
        let mut input = Input(&args.0);
        files.operation(5, &mut input, &mut reply, Budget::for_test(16, 1, 10066))?;
        assert_eq!(input.0, 10_u32.to_be_bytes());
        assert_eq!(reply.0, [prefix.as_slice(), &volume.verifier].concat());
        assert!(!flush_state(volume, id)?.0 && !pending(volume, id));
        Ok(())
    })
}

// Kept: pure errno-to-status table; no client can inject an errno.
#[test]
fn linux_errno_is_translated_before_commit_filters_storage_errors() {
    use rustix::io::Errno;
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
        assert_eq!(
            super::commit_error(error, false),
            Status(commit_status),
            "{errno}"
        );
    }
}

// Kept: pure errno-to-status table; no client can inject an errno.
#[test]
fn unrelated_linux_errno_cannot_become_stale_by_number() {
    use rustix::io::Errno;
    // On Linux x86-64 these collide with NFS STALE, DQUOT, NOTEMPTY and NAMETOOLONG.
    for errno in [Errno::COMM, Errno::SRMNT, Errno::REMOTE, Errno::NOSR] {
        let error = Status::from(io::Error::from(errno));
        assert_eq!(error, IO, "{errno}");
        assert_eq!(Status::from(errno), error);
        assert_eq!(super::commit_error(error, false), IO);
    }
}

// Kept: holds one flush at its fsync, which no COMPOUND can arrange.
#[test]
fn metadata_change_prevents_sharing_an_older_sync() -> Result<()> {
    fixture(|volume, id, _| {
        assert_eq!(write(volume, id, 0, b"previous")?, 0);
        std::thread::scope(|scope| -> Result<()> {
            let held = HeldSync::arm(volume);
            let leader = scope.spawn(move || commit_reply(volume, ClientId(2), id));
            held.wait()?;
            let mut files = volume.compound(ClientId(3));
            files.set(Handle::Real(id));
            io_status(&mut files, 32, &Output::default())?; // SAVEFH
            files.set(Handle::Real(volume.root_id()));
            let mut name = Output::default();
            name.opaque(b"link")?;
            io_status(&mut files, 11, &name)?; // LINK
            let (synced, _) = volume.barriers_for_test();
            let follower = scope.spawn(move || commit_reply(volume, ClientId(4), id));
            parked(volume, id, (0, 1))?;
            held.release(None)?;
            join(leader)?;
            join(follower)?;
            // The older flush began before the LINK: it is not shared.
            assert_eq!(volume.barriers_for_test().0, synced + 1);
            Ok(())
        })
    })
}
