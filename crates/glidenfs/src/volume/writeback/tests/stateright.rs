//! One inode, initial UNSTABLE WRITE, two callers and an optional overtaker.
//! Stateright chooses orders at the boundaries where pending is unlocked.
//! Replay real Rust transitions on a fresh file. Kernel writeback, lock
//! fairness and crashes are outside this bound.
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
    matches!(steps.last(), Some(Allow | Deny | Fail))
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
                if steps.contains(&action) || (action == Finish && !steps.contains(&Begin)) {
                    continue;
                }
                actions.push(action);
                if action == Finish && steps.len() == 4 {
                    // All mutations and the follower snapshot precede the fence.
                    actions.push(Fail);
                }
            }
        } else {
            actions.extend([Allow, Deny]);
            // A third COMMIT can take a second batch seen by the follower.
            if steps
                .iter()
                .filter(|s| matches!(s, Begin | Write | Observe | Overtake))
                .copied()
                .eq([Begin, Write, Observe])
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
            |_, steps| !terminal(steps) || fixture(|v, n, p| replay(v, n, p, steps)).is_ok(),
        )]
    }
}

fn require(valid: bool) -> Result<()> {
    if valid { Ok(()) } else { Err(IO) }
}

// Count acknowledged mutations independently of pending.taken and generation.
// Each successful sync earns credit only through its start. A link affects
// the required revision without creating a new writeback descriptor.
fn replay(volume: &Volume, node: &Arc<Node>, path: &Path, steps: &[Step]) -> Result<()> {
    let export = &volume.writeback;
    require(write(volume, node, 0, b"previous")? == 0)?;
    let mut revision = 1;
    let mut last_write = revision;
    let mut start = 0;
    let mut synced = 0;
    let mut detaches = 0;
    let mut active = None;
    let mut snapshot = None;
    for step in steps {
        match step {
            Begin => {
                let leader = node.commit_target()?;
                require(leader == Target::Waiting(detaches))?;
                let batch = node.begin_commit(export, leader)?;
                require(matches!(batch.1, Commit::Flush(_)))?;
                detaches += 1;
                active = Some(batch);
                start = revision;
            }
            Finish => {
                node.finish_commit(export, active.take().ok_or(IO)?)?;
                synced = start;
            }
            Observe => {
                let target = node.commit_target()?;
                let expected = if last_write > start {
                    Target::Waiting(detaches)
                } else if active.is_some() && revision == start {
                    Target::InFlight
                } else {
                    Target::Empty
                };
                require(target == expected)?;
                snapshot = Some((target, revision, synced == 0));
            }
            Write | Overtake => {
                let bytes = if *step == Overtake {
                    commit(volume, node)?;
                    detaches += 1;
                    synced = revision;
                    b"lastdata"
                } else {
                    b"nextdata"
                };
                require(write(volume, node, 0, bytes)? == 0)?;
                revision += 1;
                last_write = revision;
            }
            Link => {
                node.modify(|| std::fs::hard_link(path, path.with_file_name("alias")))?;
                revision += 1;
            }
            Fail => {
                let (guard, Commit::Flush(mut witness)) = active.take().ok_or(IO)? else {
                    return Err(IO);
                };
                // Force a real fsync error using the pinned O_PATH descriptor.
                witness.file = node.file.try_clone()?;
                require(node.finish_commit(export, (guard, Commit::Flush(witness))) == Err(IO))?;
                let (target, _, _) = snapshot.ok_or(IO)?;
                require(node.flush_commit(export, target) == Err(IO))?;
                require(commit(volume, node) == Err(IO))?;
                require(lock(&node.pending)?.taken == detaches)?;
                require(lock(&node.pending)?.witness.is_some() == (last_write > start))?;
                require(volume.drain().is_err())?;
                return require(export.available.load(Ordering::Relaxed) == PER_EXPORT);
            }
            Allow | Deny => break,
        }
        require(lock(&node.pending)?.taken == detaches)?;
    }
    let (target, observed, before_finish) = snapshot.ok_or(IO)?;
    let dirty = last_write > synced;
    if steps.last() == Some(&Deny) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))?;
        require(node.flush_commit(export, target) == Err(Status(13)))?;
        require(lock(&node.pending)?.witness.is_some() == dirty)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    } else {
        let batch = node.begin_commit(export, target)?;
        let shared = matches!(batch.1, Commit::Covered);
        // Check sharing separately from the safety property. An extra
        // sync can satisfy durability while losing the batching benefit.
        require(shared == ((before_finish || steps.contains(&Overtake)) && synced >= observed))?;
        require(matches!(batch.1, Commit::Flush(_)) == (!shared && dirty))?;
        detaches += u64::from(!shared && dirty);
        node.finish_commit(export, batch)?;
        if !shared {
            synced = revision;
        }
        require(synced >= observed)?;
        require(lock(&node.pending)?.witness.is_some() == (last_write > synced))?;
    }
    require(lock(&node.pending)?.taken == detaches)?;
    commit(volume, node)?;
    require(lock(&node.pending)?.taken == detaches + u64::from(last_write > synced))?;
    require(export.available.load(Ordering::Relaxed) == PER_EXPORT)?;
    let expected = if steps.contains(&Overtake) {
        b"lastdata"
    } else {
        b"nextdata"
    };
    require(std::fs::read(path)? == expected)
}

#[test]
fn queued_commit_rechecks_pending_after_stable_drain() -> Result<()> {
    for fresh_write in [false, true] {
        fixture(|volume, node, _| {
            let export = &volume.writeback;
            assert_eq!(write(volume, node, 0, b"previous")?, 0);
            let queued = node.commit_target()?;
            assert_eq!(queued, Target::Waiting(0));
            // FILE_SYNC drains the earlier witness without detaching a COMMIT batch.
            assert_eq!(write(volume, node, 2, b"filedata")?, 2);
            assert_eq!(node.commit_target()?, Target::Empty);
            assert_eq!(lock(&node.pending)?.taken, 0);
            if fresh_write {
                assert_eq!(write(volume, node, 0, b"nextdata")?, 0);
                assert_eq!(node.commit_target()?, Target::Waiting(0));
            }
            let batch = node.begin_commit(export, queued)?;
            if fresh_write {
                assert!(matches!(batch.1, Commit::Flush(_)));
            } else {
                assert!(matches!(batch.1, Commit::Empty(_)));
            }
            node.finish_commit(export, batch)?;
            assert_eq!(lock(&node.pending)?.taken, u64::from(fresh_write));
            assert_eq!(node.commit_target()?, Target::Empty);
            assert_eq!(export.available.load(Ordering::Relaxed), PER_EXPORT);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn queued_commit_preserves_new_witness_across_counter_wrap() -> Result<()> {
    fixture(|volume, node, _| {
        let export = &volume.writeback;
        lock(&node.pending)?.taken = u64::MAX;
        assert_eq!(write(volume, node, 0, b"previous")?, 0);
        let queued = node.commit_target()?;
        assert_eq!(queued, Target::Waiting(u64::MAX));
        commit(volume, node)?;
        assert_eq!(lock(&node.pending)?.taken, 0);
        assert_eq!(write(volume, node, 0, b"nextdata")?, 0);
        assert_eq!(node.commit_target()?, Target::Waiting(0));
        let batch = node.begin_commit(export, queued)?;
        assert!(matches!(batch.1, Commit::Covered));
        node.finish_commit(export, batch)?;
        assert_eq!(node.commit_target()?, Target::Waiting(0));
        commit(volume, node)?;
        assert_eq!(lock(&node.pending)?.taken, 1);
        assert_eq!(node.commit_target()?, Target::Empty);
        assert_eq!(export.available.load(Ordering::Relaxed), PER_EXPORT);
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
    for end in [Allow, Deny] {
        let cases = histories.iter().filter(|h| h.last() == Some(&end));
        // Five events ordered only by Begin < Finish. Overtakes also
        // require Begin < Write < Observe, giving 3 orders times 5 link positions.
        assert_eq!(cases.clone().filter(|h| !h.contains(&Overtake)).count(), 60);
        assert_eq!(cases.filter(|h| h.contains(&Overtake)).count(), 15);
    }
    // For a failed sync in final position the other four events are free.
    assert_eq!(
        histories.iter().filter(|h| h.last() == Some(&Fail)).count(),
        24
    );
    eprintln!(
        "{} unique states, {} terminal histories",
        checker.unique_state_count(),
        histories.len()
    );
}
