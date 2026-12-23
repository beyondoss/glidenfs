//! Stateright drives `supervise::step` against one export's process, its
//! marker on disk and a controller.
//!
//! The world is modelled apart from what the supervisor believes: whether a
//! process exists, whether it serves without the marker having been read,
//! and whether the marker is durable. The supervisor does to the world only
//! what an [`Action`] says. The environment may at any time: let a ready
//! process beat or die, let a starting one become ready or die, end a marker
//! write either way, revoke, shut down, and let time pass in one of the steps
//! the kernel's deadlines distinguish.
//!
//! Histories are unbounded: the kernel only compares times with each other,
//! so each state is rebased to one instant ([`rebase`]) and the state space
//! closes. Bounds: one export, one revocation request, and time passing in the
//! steps of [`STEPS`]. Exports do not interact in the kernel. Not covered:
//! heartbeat and pipe transport, cgroups, and a supervisor that itself dies.
use glidenfs_kernels::supervise::{
    Action, DRAIN_MS, End, Event, Export, HANG_MS, MAX_DELAY_MS, Phase, RESTARTS, STABLE_MS, new,
    step, stopped,
};
use stateright::{Checker, Model, Property};

/// Time passing before a tick: none, short of a deadline, past any.
const STEPS: [u64; 3] = [0, HANG_MS / 2, MAX_DELAY_MS];
/// The instant every state is rebased to.
const NOW: u64 = STABLE_MS + HANG_MS;

/// The same export seen at [`NOW`]: a time already reached is now, and an age
/// past its threshold is the threshold.
fn rebase(mut e: Export, now: u64) -> Export {
    let due = |at: u64| NOW + at.saturating_sub(now);
    let since_then = |at: u64, cap: u64| NOW - now.saturating_sub(at).min(cap);
    e.phase = match e.phase {
        Phase::Waiting { due: at } => Phase::Waiting { due: due(at) },
        Phase::Draining { deadline } => Phase::Draining {
            deadline: due(deadline),
        },
        Phase::Serving { since, beat } => Phase::Serving {
            since: since_then(since, STABLE_MS),
            beat: since_then(beat, HANG_MS),
        },
        phase => phase,
    };
    e
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Process {
    None,
    Running,
    /// Told to stop; it drains, and its exit is still to be seen.
    Draining,
    /// Killed; its exit is still to be seen.
    Killed,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct World {
    kernel: Export,
    now: u64,
    process: Process,
    marker: bool,
    /// A process has served and no drain has synced the data since.
    unsynced: bool,
    /// The folder is a restored copy and its old client records are there.
    stale: bool,
    /// The running process was started to discard them and has not yet.
    discarding: bool,
    /// Records this instance's clients wrote are on disk.
    records: bool,
    /// The last word of busy or idle the launcher heard.
    heard: Option<bool>,
    /// Times the launcher was told the export serves.
    announced: u8,
    /// The controller asked to revoke.
    asked: bool,
    /// Set when the supervisor did something no state should allow.
    broken: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Step {
    Wait(u64),
    Ready,
    /// The process discards the client records, before it serves.
    Discard,
    Beat(bool),
    /// The process is reaped; whether it ran its drain to the end.
    Die {
        drained: bool,
    },
    Revoke,
    /// The process persists the marker and acknowledges.
    Acknowledge,
    /// The supervisor's marker write ends.
    Persisted(bool),
    Stop,
}

struct Supervised;

fn apply(world: &mut World, event: Event) {
    let (next, action) = step(world.kernel, event, world.now);
    world.kernel = next;
    match action {
        Action::Spawn => {
            if world.process != Process::None {
                world.broken = Some("a second process");
            } else if world.asked && !world.marker {
                world.broken = Some("a process started before the revocation was durable");
            } else if next.stopping {
                world.broken = Some("a process started during shutdown");
            }
            world.process = Process::Running;
            world.discarding = next.discard;
        }
        Action::Terminate => world.process = Process::Draining,
        Action::Kill => world.process = Process::Killed,
        Action::Announce => world.announced += 1,
        Action::Tell { busy } => {
            if world.heard == Some(busy) {
                world.broken = Some("said the same word twice");
            } else if world.announced == 0 {
                world.broken = Some("busy or idle before ready");
            } else if next.stopping {
                world.broken = Some("busy or idle after a stop");
            }
            world.heard = Some(busy);
        }
        Action::Answer { revoked } => {
            if revoked && !world.marker {
                world.broken = Some("acknowledged without a marker");
            }
        }
        Action::Persist if world.process != Process::None => {
            world.broken = Some("marker written beside a live process");
        }
        Action::Nothing | Action::Persist | Action::GiveUp => {}
    }
}

impl Model for Supervised {
    type State = World;
    type Action = Step;

    fn init_states(&self) -> Vec<World> {
        [false, true]
            .into_iter()
            .map(|restored| World {
                kernel: rebase(new(restored), 0),
                stale: restored,
                discarding: false,
                records: false,
                now: NOW,
                process: Process::None,
                marker: false,
                unsynced: false,
                announced: 0,
                heard: None,
                asked: false,
                broken: None,
            })
            .collect()
    }

    fn actions(&self, world: &World, actions: &mut Vec<Step>) {
        actions.extend(STEPS.map(Step::Wait));
        match world.process {
            Process::Running => {
                // A process started to discard does so before it serves.
                actions.push(if world.discarding {
                    Step::Discard
                } else {
                    Step::Ready
                });
                actions.extend([true, false].map(Step::Beat));
                actions.extend([true, false].map(|drained| Step::Die { drained }));
                if world.asked && !world.marker {
                    actions.push(Step::Acknowledge);
                }
            }
            Process::Draining => {
                actions.push(if world.discarding {
                    Step::Discard
                } else {
                    Step::Ready
                });
                actions.extend([true, false].map(|drained| Step::Die { drained }));
            }
            Process::Killed => actions.push(Step::Die { drained: false }),
            Process::None => {}
        }
        if !world.asked {
            actions.push(Step::Revoke);
        }
        if matches!(world.kernel.phase, Phase::Persisting { .. }) {
            actions.extend([Step::Persisted(true), Step::Persisted(false)]);
        }
        if !world.kernel.stopping {
            actions.push(Step::Stop);
        }
    }

    fn next_state(&self, world: &World, action: Step) -> Option<World> {
        let mut world = *world;
        match action {
            Step::Wait(ms) => {
                world.now += ms;
                apply(&mut world, Event::Tick);
            }
            Step::Discard => {
                if world.records {
                    world.broken = Some("this instance's records were discarded");
                }
                world.stale = false;
                world.discarding = false;
                apply(&mut world, Event::Discarded);
            }
            Step::Ready => {
                if world.stale {
                    world.broken = Some("served beside a restored copy's records");
                }
                world.records = true;
                world.unsynced = true;
                apply(&mut world, Event::Ready);
            }
            Step::Beat(busy) => apply(&mut world, Event::Beat { busy }),
            Step::Die { drained } => {
                // Only a drain it was asked for is one the supervisor counts.
                if drained && world.process == Process::Draining {
                    world.unsynced = false;
                }
                world.process = Process::None;
                apply(&mut world, Event::Exited { success: drained });
            }
            Step::Revoke => {
                world.asked = true;
                apply(&mut world, Event::Revoke);
            }
            Step::Acknowledge => {
                world.marker = true;
                apply(&mut world, Event::Revoked);
            }
            Step::Persisted(durable) => {
                world.marker |= durable;
                apply(&mut world, Event::Persisted { durable });
            }
            Step::Stop => apply(&mut world, Event::Stop),
        }
        world.kernel = rebase(world.kernel, world.now);
        world.now = NOW;
        Some(world)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("the supervisor never breaks a rule", |_, w: &World| {
                w.broken.is_none()
            }),
            Property::always(
                "a process exists exactly while one is believed to",
                |_, w: &World| {
                    let believed = matches!(
                        w.kernel.phase,
                        Phase::Starting
                            | Phase::Serving { .. }
                            | Phase::Draining { .. }
                            | Phase::Killing
                    );
                    believed == (w.process != Process::None)
                },
            ),
            Property::always("the count of unstable exits is bounded", |_, w: &World| {
                w.kernel.failures <= RESTARTS + 1
            }),
            Property::always("clean is reported only of synced data", |_, w: &World| {
                stopped(w.kernel) != Some(End::Clean) || !w.unsynced
            }),
            Property::always("a report is made of no live process", |_, w: &World| {
                stopped(w.kernel).is_none() || w.process == Process::None
            }),
            Property::sometimes("a restored copy serves", |_, w: &World| {
                !w.stale && w.records && !w.kernel.discard
            }),
            Property::sometimes("an export is said idle after busy", |_, w: &World| {
                w.heard == Some(false) && w.kernel.failures > 0
            }),
            Property::always("serving is announced once", |_, w: &World| w.announced <= 1),
            Property::sometimes("a drained export is clean", |_, w: &World| {
                w.announced == 1 && stopped(w.kernel) == Some(End::Clean)
            }),
            Property::sometimes("a killed drain is said", |_, w: &World| {
                stopped(w.kernel) == Some(End::Killed)
            }),
            Property::sometimes("an export is given up", |_, w: &World| {
                w.kernel.phase == Phase::GaveUp
            }),
            Property::sometimes("a shutdown completes", |_, w: &World| {
                w.kernel.phase == Phase::Stopped
            }),
            Property::sometimes("a revoked export restarts closed", |_, w: &World| {
                w.marker && w.kernel.phase == Phase::Starting
            }),
        ]
    }
}

#[test]
fn the_supervisor_kernel_holds_under_every_interleaving() {
    Supervised
        .checker()
        .threads(std::thread::available_parallelism().map_or(1, usize::from))
        .spawn_bfs()
        .join()
        .assert_properties();
}

/// A crash loop, driven by the clock alone: the export is restarted with
/// growing delays, then given up.
#[test]
fn a_crash_loop_backs_off_and_ends() {
    for served in [false, true] {
        let (mut export, mut now, mut spawns, mut waits) = (new(false), 0, 0, Vec::new());
        let mut exited_at = 0;
        while export.phase != Phase::GaveUp {
            let (next, action) = step(export, Event::Tick, now);
            export = next;
            if action == Action::Spawn {
                waits.push(now - exited_at);
                spawns += 1;
                if served && spawns == 1 {
                    export = step(export, Event::Ready, now).0;
                }
                export = step(export, Event::Exited { success: false }, now).0;
                exited_at = now;
            }
            now += 100;
            assert!(now < 600_000 && spawns <= 100, "the loop never ended");
        }
        assert_eq!(spawns, if served { 11 } else { 6 });
        assert!(waits.is_sorted(), "{waits:?}");
    }
}

/// An export that served for the stable time starts a new count, so it
/// restarts at once however often it has crashed before.
#[test]
fn a_stable_export_restarts_at_once() {
    let mut export = new(false);
    let mut now = 0;
    for _ in 0..3 * RESTARTS {
        let (next, action) = step(export, Event::Tick, now);
        assert_eq!(action, Action::Spawn, "not restarted at once");
        export = step(next, Event::Ready, now).0;
        now += glidenfs_kernels::supervise::STABLE_MS;
        export = step(export, Event::Exited { success: false }, now).0;
        assert_eq!(export.failures, 1);
    }
    // A process that never drains is killed at the deadline.
    export = step(export, Event::Tick, now).0;
    export = step(export, Event::Stop, now).0;
    let (killing, action) = step(export, Event::Tick, now + DRAIN_MS);
    assert_eq!(action, Action::Kill);
    let gone = step(killing, Event::Exited { success: false }, now + DRAIN_MS).0;
    assert_eq!(stopped(gone), Some(End::Killed));
}
