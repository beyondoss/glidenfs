//! The batch model replays one inode, two callers and an optional overtaker
//! on a fresh file, against the server: `State` decides what each COMMIT
//! does. The fence model overlaps two inodes on one export.
//! The epoch model explores restarts with simulated storage.
//! Kernel writeback, lock fairness and actual crashes are outside these bounds.
use super::*;
use ::stateright::{Checker, Model, Property, StateRecorder};
use std::{collections::HashSet, os::unix::fs::PermissionsExt};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Step {
    Begin,
    Finish,
    Observe,
    Write,
    Link,
    Overtake,
    Allow,
    Deny,
    Fail,
}

use Step::*;

fn terminal(steps: &[Step]) -> bool {
    matches!(steps.last(), Some(Allow | Deny | Fail | Overtake))
}

struct Batches;

impl Model for Batches {
    // History matters even when two paths end with identical file contents.
    type State = Vec<Step>;
    type Action = Step;

    fn init_states(&self) -> Vec<Self::State> {
        vec![Vec::new()]
    }

    fn actions(&self, steps: &Self::State, actions: &mut Vec<Step>) {
        if terminal(steps) {
            return;
        }
        if steps.len() < 5 {
            for action in [Begin, Finish, Observe, Write, Link] {
                if !(steps.contains(&action) || (action == Finish && !steps.contains(&Begin))) {
                    actions.push(action);
                }
            }
        } else {
            actions.extend([Allow, Deny, Fail]);
            // A third COMMIT can take a second batch seen by the follower:
            // one that waits, like it, for a write made during the flush.
            if steps
                .iter()
                .filter(|s| matches!(s, Begin | Write | Observe | Finish))
                .copied()
                .eq([Begin, Write, Observe, Finish])
            {
                actions.push(Overtake);
            }
        }
    }

    fn next_state(&self, steps: &Self::State, action: Step) -> Option<Self::State> {
        let mut next = steps.clone();
        next.push(action);
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![Property::<Self>::always(
            "a follower requires successful coverage, current access and a healthy export",
            |_, steps| !terminal(steps) || fixture(|v, id, p| replay(v, id, p, steps)).is_ok(),
        )]
    }
}

#[track_caller]
fn require(valid: bool) -> Result<()> {
    if !valid {
        eprintln!("require failed at {}", std::panic::Location::caller());
    }
    if valid { Ok(()) } else { Err(IO) }
}

fn link(volume: &Served, id: ObjectId) -> Result<()> {
    let mut files = volume.stranger(ClientId(7));
    files.set(Handle::Real(id));
    io_status(&mut files, 32, &Output::default())?; // SAVEFH
    files.set(Handle::Real(volume.root_id()));
    let mut name = Output::default();
    name.opaque(b"alias")?;
    io_status(&mut files, 11, &name).map(drop)
}

// Count acknowledged writes and the flushes each reply needs, from the history
// alone: a successful flush earns credit only through its start.
fn replay(volume: &Served, id: ObjectId, path: &Path, steps: &[Step]) -> Result<()> {
    require(write(volume, id, 0, b"previous")? == 0)?;
    let end = *steps.last().ok_or(IO)?;
    let mut revision = 1;
    let mut start = 0;
    let mut synced = 0;
    let mut syncs = 0;
    let before = volume.barriers_for_test().0;
    std::thread::scope(|scope| -> Result<()> {
        let mut held = None;
        let mut leader = None;
        // (thread, the writes it must cover, whether it may succeed)
        let mut follower: Option<(std::thread::ScopedJoinHandle<'_, _>, u64, bool)> = None;
        let mut overtaker = None;
        let mut failed = false;
        // A LINK while the flush ran: that flush speaks for no later COMMIT.
        let mut linked = false;
        for step in steps.iter().take(5) {
            match step {
                Begin => {
                    let gate = HeldSync::arm(volume);
                    leader = Some(scope.spawn(move || commit_reply(volume, ClientId(3), id)));
                    gate.wait()?;
                    held = Some(gate);
                    start = revision;
                    syncs += 1;
                }
                Finish => {
                    let gate = held.take().ok_or(IO)?;
                    failed = end == Fail;
                    let bad = if failed { Some(pin(volume, id)?) } else { None };
                    gate.release(bad)?;
                    let answer = join(leader.take().ok_or(IO)?);
                    require(answer == if failed { Err(IO) } else { Ok(volume.verifier) })?;
                    // The step that ended the flush decided every COMMIT parked
                    // behind it, and one may now flush on its own thread. Let
                    // them finish before the next step: its flush takes exactly
                    // the writes made so far, and LINK's count holds no flush
                    // but its own.
                    for thread in follower.iter().map(|f| &f.0).chain(&overtaker) {
                        while !thread.is_finished() {
                            std::thread::yield_now();
                        }
                    }
                    if !failed {
                        synced = synced.max(start);
                        // A follower with something to flush has flushed.
                        if let Some((_, observed, linked)) = &follower
                            && (*observed > start || *linked)
                            && end != Overtake
                        {
                            synced = revision;
                        }
                    }
                }
                Observe => {
                    let in_flight = held.is_some();
                    let dirty = revision > start;
                    if end == Overtake {
                        overtaker =
                            Some(scope.spawn(move || commit_reply(volume, ClientId(4), id)));
                        parked(volume, id, (0, 1))?;
                        syncs += 1;
                    }
                    if end == Deny {
                        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))?;
                        require(commit_reply(volume, ClientId(5), id) == Err(ACCESS))?;
                        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
                        continue;
                    }
                    let thread = scope.spawn(move || commit_reply(volume, ClientId(5), id));
                    if in_flight {
                        parked(volume, id, (0, 1 + usize::from(overtaker.is_some())))?;
                        // Waiting costs a flush only for writes no one else
                        // takes, or a change made since the flush began.
                        syncs += usize::from((dirty || linked) && end != Overtake && end != Fail);
                        follower = Some((thread, revision, linked));
                    } else {
                        let answer = join(thread);
                        require(answer == if failed { Err(IO) } else { Ok(volume.verifier) })?;
                        if !failed {
                            synced = revision;
                            syncs += 1;
                        }
                    }
                }
                Write => {
                    let answer = write(volume, id, 0, b"nextdata");
                    require(answer == if failed { Err(IO) } else { Ok(0) })?;
                    if !failed {
                        revision += 1;
                    }
                }
                Link => {
                    // LINK makes itself durable: its own flushes are not a
                    // COMMIT's.
                    let flushed = volume.barriers_for_test().0;
                    let answer = link(volume, id);
                    require(answer == if failed { Err(IO) } else { Ok(()) })?;
                    syncs += volume.barriers_for_test().0 - flushed;
                    linked = held.is_some();
                }
                _ => return Err(IO),
            }
        }
        if let Some(thread) = overtaker {
            join(thread)?;
            // It flushed every write made before it arrived.
            synced = revision;
        }
        if let Some((thread, observed, _)) = follower {
            let answer = join(thread);
            if failed {
                require(answer == Err(IO))?;
            } else {
                require(answer == Ok(volume.verifier))?;
                require(synced >= observed)?;
            }
        }
        require(failed == (end == Fail))
    })?;
    require(volume.barriers_for_test().0 - before == syncs)?;
    if end == Fail {
        require(commit(volume, id) == Err(IO))?;
        require(volume.export.core.fenced())?;
        return require(volume.export.drain().is_err());
    }
    require(pending(volume, id) == (revision > synced))?;
    commit(volume, id)?;
    require(!pending(volume, id))?;
    require(volume.writeback.available() == PER_EXPORT)?;
    let expected: &[u8] = if steps.contains(&Write) {
        b"nextdata"
    } else {
        b"previous"
    };
    require(std::fs::read(path)? == expected)
}

/// Both cases are arranged behind a held FILE_SYNC write, which drains the
/// pending writes while the COMMIT waits for the file.
#[test]
fn queued_commit_rechecks_pending_after_stable_drain() -> Result<()> {
    for fresh_write in [false, true] {
        fixture(|volume, id, _| {
            assert_eq!(write(volume, id, 0, b"previous")?, 0);
            assert_eq!(flush_state(volume, id)?, (true, 0, false));
            let barriers = volume.barriers_for_test();
            std::thread::scope(|scope| -> Result<()> {
                let held = HeldSync::arm(volume);
                // FILE_SYNC drains the earlier witness.
                let stable =
                    scope.spawn(move || write_reply(volume, ClientId(3), id, 0, 2, b"filedata"));
                held.wait()?;
                let mut fresh = None;
                if fresh_write {
                    fresh =
                        Some(scope.spawn(move || {
                            write_reply(volume, ClientId(4), id, 0, 0, b"nextdata")
                        }));
                    parked(volume, id, (1, 0))?;
                }
                let queued = scope.spawn(move || commit_reply(volume, ClientId(5), id));
                parked(volume, id, (1 + usize::from(fresh_write), 0))?;
                held.release(None)?;
                assert_eq!(join(stable)?.0, 2);
                if let Some(fresh) = fresh {
                    assert_eq!(join(fresh)?.0, 0);
                }
                assert_eq!(join(queued)?, volume.verifier);
                Ok(())
            })?;
            // The write and the drain are the only flushes: the queued COMMIT
            // looked again, found its writes flushed, and left the later one.
            assert_eq!(volume.barriers_for_test(), (barriers.0 + 2, barriers.1));
            assert_eq!(flush_state(volume, id)?, (fresh_write, 1, false));
            assert_eq!(pending(volume, id), fresh_write);
            assert_eq!(
                volume.writeback.available(),
                PER_EXPORT - usize::from(fresh_write)
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn queued_commit_preserves_new_witness_across_counter_wrap() -> Result<()> {
    fixture(|volume, id, _| {
        // The count wraps to 0 as the flush ahead of the queued COMMIT takes
        // its batch.
        queued_behind_a_write(volume, id, u64::MAX)?;
        assert_eq!(flush_state(volume, id)?, (true, 0, false));
        commit(volume, id)?;
        assert_eq!(flush_state(volume, id)?, (false, 1, false));
        assert_eq!(volume.writeback.available(), PER_EXPORT);
        Ok(())
    })
}

#[test]
fn commit_coverage_under_reordering() {
    let (record, states) = StateRecorder::new_with_accessor();
    let checker = Batches.checker().visitor(record).spawn_bfs().join();
    assert!(checker.is_done());
    checker.assert_properties();
    let histories: HashSet<_> = states().into_iter().filter(|s| terminal(s)).collect();
    // Five events ordered only by Begin < Finish.
    for end in [Allow, Deny, Fail] {
        assert_eq!(
            histories.iter().filter(|h| h.last() == Some(&end)).count(),
            60
        );
    }
    // Begin < Write < Observe < Finish, times 5 link positions.
    assert_eq!(
        histories
            .iter()
            .filter(|h| h.last() == Some(&Overtake))
            .count(),
        5
    );
    eprintln!(
        "{} unique states, {} terminal histories",
        checker.unique_state_count(),
        histories.len()
    );
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Race {
    WriteFirst,
    WriteSecond,
    FailFirst,
    FinishSecond,
    FollowSecond,
}

struct Fence;

impl Model for Fence {
    type State = Vec<Race>;
    type Action = Race;

    fn init_states(&self) -> Vec<Self::State> {
        vec![Vec::new()]
    }

    fn actions(&self, history: &Self::State, out: &mut Vec<Race>) {
        use Race::*;
        for action in [
            WriteFirst,
            WriteSecond,
            FailFirst,
            FinishSecond,
            FollowSecond,
        ] {
            if !history.contains(&action)
                && (action != FollowSecond || history.contains(&FinishSecond))
            {
                out.push(action);
            }
        }
    }

    fn next_state(&self, history: &Self::State, action: Race) -> Option<Self::State> {
        let mut next = history.clone();
        next.push(action);
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![Property::<Self>::always(
            "a failed sync fences both inodes without consuming later writes",
            |_, history| history.len() < 5 || fixture(|v, id, p| race(v, id, p, history)).is_ok(),
        )]
    }
}

// Start two flushes with a follower waiting on the second. Delay the first
// fsync error until FailFirst. O_PATH exercises the real error path, without
// simulating device loss. Read back live bytes only.
fn race(volume: &Served, first: ObjectId, path: &Path, history: &[Race]) -> Result<()> {
    use Race::*;
    let second = other(volume, path, b"original")?;
    let beside = path.with_file_name("other");
    require(volume.inode(first)? != volume.inode(second)?)?;
    for id in [first, second] {
        require(write(volume, id, 0, b"previous")? == 0)?;
    }
    // Derive the permitted successes solely from the scheduled error.
    let mut expected = Ok(());
    std::thread::scope(|scope| -> Result<()> {
        let fail = HeldSync::arm(volume);
        let failing = scope.spawn(move || commit_reply(volume, ClientId(3), first));
        fail.wait()?;
        let good = HeldSync::arm(volume);
        let healthy = scope.spawn(move || commit_reply(volume, ClientId(4), second));
        good.wait()?;
        let queued = scope.spawn(move || commit_reply(volume, ClientId(5), second));
        parked(volume, second, (0, 1))?;
        let (mut failing, mut healthy, mut queued) = (Some(failing), Some(healthy), Some(queued));
        // What the waiting follower was told, by the first event to reach it.
        let mut answered = Ok(());
        for step in history {
            match step {
                FailFirst => {
                    fail.release(Some(pin(volume, first)?))?;
                    require(join(failing.take().ok_or(IO)?) == Err(IO))?;
                    expected = Err(IO);
                }
                FinishSecond => {
                    good.release(None)?;
                    let answer = join(healthy.take().ok_or(IO)?);
                    require(answer.map(drop) == expected)?;
                    answered = expected;
                }
                FollowSecond => {
                    let follower = join(queued.take().ok_or(IO)?);
                    require(follower.map(drop) == answered)?;
                    // A COMMIT arriving on a fenced export. A healthy one
                    // would take the batch the checks below look for.
                    if expected.is_err() {
                        require(commit_reply(volume, ClientId(6), second) == Err(IO))?;
                    }
                }
                WriteFirst | WriteSecond => {
                    let id = if *step == WriteFirst { first } else { second };
                    require(
                        write_at(volume, id, 4, 0, b"next")
                            == if expected.is_ok() { Ok(0) } else { Err(IO) },
                    )?;
                }
            }
            require(volume.writeback.ready() == expected)?;
            require(volume.export.core.fenced() == expected.is_err())?;
        }
        Ok(())
    })?;

    let before_failure = history.iter().take_while(|&&step| step != FailFirst);
    let mut retained = 0;
    for (id, file, step) in [
        (first, path, WriteFirst),
        (second, beside.as_path(), WriteSecond),
    ] {
        let written = before_failure.clone().any(|&s| s == step);
        retained += usize::from(written);
        require(commit(volume, id) == Err(IO))?;
        require(pending(volume, id) == written)?;
        require(std::fs::read(file)? == if written { b"prevnext" } else { b"previous" })?;
    }
    require(volume.export.drain().is_err())?;
    require(volume.writeback.available() == PER_EXPORT - retained)
}

#[test]
fn delayed_sync_failure_fences_overlapping_writes_and_commits() {
    let (record, states) = StateRecorder::new_with_accessor();
    let checker = Fence
        .checker()
        .threads(1)
        .visitor(record)
        .spawn_bfs()
        .join();
    assert!(checker.is_done());
    checker.assert_properties();
    // Five events, with only FinishSecond < FollowSecond constrained by sync.
    let histories: HashSet<_> = states().into_iter().filter(|s| s.len() == 5).collect();
    assert_eq!(histories.len(), 60);
}

// One exclusive writer, one fixed mask, no rollback after directory sync. Every
// start draws the same nonce, so only the counter tells words apart. A restore
// is not modelled: the drawn nonce covers it (wirefx `restored`).
// Assume file sync precedes rename. Until directory sync completes, the
// committed name can recover either the old or new contents.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Cut {
    BeforeRename,
    RenamedOld,
    RenamedNew,
    DirectorySynced,
    Published,
}

struct Epochs;

impl Model for Epochs {
    type State = Vec<Cut>;
    type Action = Cut;

    fn init_states(&self) -> Vec<Self::State> {
        vec![Vec::new()]
    }

    fn actions(&self, history: &Self::State, out: &mut Vec<Cut>) {
        use Cut::*;
        if history.len() < 3 {
            out.extend([
                BeforeRename,
                RenamedOld,
                RenamedNew,
                DirectorySynced,
                Published,
            ]);
        }
    }

    fn next_state(&self, history: &Self::State, cut: Cut) -> Option<Self::State> {
        let mut next = history.clone();
        next.push(cut);
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![Property::<Self>::always(
            "a restart cannot reuse an issued verifier or wrap the durable epoch",
            |_, history| {
                epochs_unique(0, history, false) && epochs_unique(MAX_EPOCH - 4, history, false)
            },
        )]
    }
}

use glidenfs_kernels::change::MAX_EPOCH;

fn epochs_unique(mut durable: u64, history: &[Cut], publish_at_rename: bool) -> bool {
    use glidenfs_kernels::{
        change::seed,
        commit::{encode_epoch, next_epoch},
    };
    const NONCE: u64 = 0x1234_5678;
    const MASK: u64 = 0x8000_1234_5678_ffff;
    let mut issued = HashSet::new();
    // Publish once before the cuts, then try serving again after the last.
    for cut in [Cut::Published]
        .into_iter()
        .chain(history.iter().copied())
        .chain([Cut::Published])
    {
        // As `epoch::reserve`: refused before anything is written.
        let Some((next, start)) =
            next_epoch(durable).and_then(|next| Some((next, seed(next, NONCE)?)))
        else {
            return durable == MAX_EPOCH;
        };
        if durable >= MAX_EPOCH || next != durable + 1 {
            return false;
        }
        if matches!(cut, Cut::RenamedNew | Cut::DirectorySynced | Cut::Published) {
            durable = next;
        }
        if cut == Cut::Published || (publish_at_rename && cut != Cut::BeforeRename) {
            let verifier = encode_epoch(start, MASK);
            if verifier ^ MASK != start || !issued.insert(verifier) {
                return false;
            }
        }
    }
    true
}

#[test]
fn write_verifier_survives_interrupted_reservations() {
    // Negative control. Publishing at rename can expose the same verifier
    // twice if recovery sees the old name and retries the reservation.
    assert!(!epochs_unique(0, &[Cut::RenamedOld], true));
    let checker = Epochs.checker().spawn_bfs().join();
    assert!(checker.is_done());
    checker.assert_properties();
    assert_eq!(checker.unique_state_count(), 1 + 5 + 25 + 125);
}
