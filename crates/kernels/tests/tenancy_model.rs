//! Stateright drives `tenancy::step` against one volume of the server.
//!
//! The world is modelled apart from what the kernel believes: whether an
//! instance is open and whether it has been drained. The server does to the
//! world only what an [`Action`] says. The environment may at any time: let an
//! opening succeed or fail, let a close drain or not, stop the volume, panic a
//! request, tick its clients, and let time pass, past a stop's deadline too:
//! the server then drops the instance and ignores what it says later.
//!
//! Histories are unbounded: the kernel only compares a time with the one an
//! instance began at, so both are kept as "young" or "stable". Not covered:
//! the threads, descriptors and control socket (crates/glidenfs/tests/control.rs).
use glidenfs_kernels::tenancy::{
    Action, End, Event, Phase, REOPENS, STABLE_MS, Tenancy, new, step,
};
use stateright::{Checker, Model, Property};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Instance {
    None,
    Opening,
    Open,
    Closing,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct World {
    kernel: Tenancy,
    instance: Instance,
    /// The instance served long enough for a panic to start a new count.
    old: bool,
    stop_asked: bool,
    announced: u8,
    /// The last instance that served was fenced and none drained since.
    fenced: bool,
    /// Panics of young instances in a row.
    young_trips: u32,
    broken: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Step {
    Opened,
    OpenFailed,
    Stop,
    Tripped,
    Closed(bool),
    Beat(bool),
    Age,
    /// A stop asked for has had its time.
    Overdue,
}

/// The instant an instance began at.
const START: u64 = 0;

struct Volume;

impl Model for Volume {
    type State = World;
    type Action = Step;

    fn init_states(&self) -> Vec<World> {
        vec![World {
            kernel: new(),
            instance: Instance::Opening,
            old: false,
            stop_asked: false,
            announced: 0,
            fenced: false,
            young_trips: 0,
            broken: None,
        }]
    }

    fn actions(&self, w: &World, steps: &mut Vec<Step>) {
        if matches!(w.kernel.phase, Phase::Stopped { .. }) {
            return;
        }
        steps.push(Step::Stop);
        if w.stop_asked {
            steps.push(Step::Overdue);
        }
        match w.instance {
            Instance::Opening => steps.extend([Step::Opened, Step::OpenFailed]),
            Instance::Open => steps.extend([
                Step::Tripped,
                Step::Beat(true),
                Step::Beat(false),
                Step::Age,
            ]),
            // A closing instance may still panic and tick.
            Instance::Closing => steps.extend([
                Step::Closed(true),
                Step::Closed(false),
                Step::Tripped,
                Step::Beat(true),
            ]),
            Instance::None => {}
        }
    }

    fn next_state(&self, w: &World, taken: Step) -> Option<World> {
        let mut n = *w;
        let now = if w.old { START + STABLE_MS } else { START };
        let event = match taken {
            Step::Age => {
                n.old = true;
                return Some(n);
            }
            Step::Opened => Event::Opened { now: START },
            Step::OpenFailed => Event::OpenFailed,
            Step::Stop => Event::Stop,
            Step::Tripped => Event::Tripped { now },
            Step::Closed(drained) => Event::Closed { drained },
            Step::Beat(busy) => Event::Beat { busy },
            Step::Overdue => Event::Overdue,
        };
        let (kernel, action) = step(w.kernel, event);
        n.kernel = kernel;
        match taken {
            Step::Stop => n.stop_asked = true,
            Step::Opened => {
                n.instance = Instance::Open;
                n.old = false;
            }
            Step::OpenFailed => n.instance = Instance::None,
            Step::Closed(drained) => {
                n.instance = Instance::None;
                n.fenced &= !drained;
            }
            Step::Tripped if w.instance == Instance::Open => {
                n.fenced = true;
                // Bounded, so that a kernel that never gives up is refused by a
                // property instead of growing the state space without end.
                n.young_trips = if w.old {
                    1
                } else {
                    (w.young_trips + 1).min(REOPENS + 2)
                };
            }
            Step::Overdue => {
                n.instance = Instance::None;
                if action == (Action::Finished { end: End::Clean }) {
                    n.broken = Some("said clean of a stop that was overdue");
                }
            }
            _ => {}
        }
        match action {
            Action::Open => {
                if n.instance != Instance::None {
                    n.broken = Some("opened beside an open instance");
                }
                n.instance = Instance::Opening;
            }
            Action::Close => {
                if n.instance != Instance::Open {
                    n.broken = Some("closed what does not serve");
                }
                n.instance = Instance::Closing;
            }
            Action::Announce => n.announced = (n.announced + 1).min(2),
            Action::Finished { end } => {
                if end == End::Clean && n.fenced {
                    n.broken = Some("said clean of a fenced instance");
                }
                if n.instance != Instance::None {
                    n.broken = Some("finished with an instance open");
                }
                if !n.stop_asked {
                    n.broken = Some("finished unasked");
                }
            }
            Action::Refuse | Action::GiveUp => {
                if n.instance != Instance::None {
                    n.broken = Some("gave up with an instance open");
                }
            }
            Action::Nothing | Action::Tell { .. } => {}
        }
        Some(n)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("nothing no state should allow", |_, w: &World| {
                w.broken.is_none()
            }),
            Property::always("announced once", |_, w: &World| w.announced <= 1),
            Property::always(
                "a volume that keeps panicking is not opened again",
                |_, w: &World| w.young_trips <= REOPENS + 1,
            ),
            Property::sometimes("stops clean", |_, w: &World| {
                w.kernel.phase == Phase::Stopped { end: End::Clean } && w.announced == 1
            }),
            Property::sometimes("is given up", |_, w: &World| w.kernel.phase == Phase::Down),
            Property::sometimes("serves after a panic", |_, w: &World| {
                matches!(w.kernel.phase, Phase::Serving { .. }) && w.young_trips > 0
            }),
        ]
    }
}

/// From every reachable state with a stop asked for, the server answering what
/// it was told reaches `Stopped`, whatever it answers, and so does the deadline
/// when it answers nothing.
#[test]
fn the_model_holds_and_every_stop_ends() {
    let checker = Volume.checker().spawn_bfs().join();
    checker.assert_properties();
    let mut seen = std::collections::HashSet::new();
    let mut todo = Volume.init_states();
    while let Some(w) = todo.pop() {
        if !seen.insert(w) {
            continue;
        }
        if w.stop_asked {
            assert!(stops(w, 3), "a stop that never ends: {w:?}");
            let late = Volume.next_state(&w, Step::Overdue);
            assert!(
                late.is_none_or(|n| matches!(n.kernel.phase, Phase::Stopped { .. })),
                "a stop that only its disk can end: {w:?}"
            );
        }
        let mut steps = Vec::new();
        Volume.actions(&w, &mut steps);
        todo.extend(steps.into_iter().filter_map(|s| Volume.next_state(&w, s)));
    }
}

/// Whether every way of answering reaches `Stopped`, or a refusal, in `left`
/// answers.
fn stops(w: World, left: u32) -> bool {
    if matches!(w.kernel.phase, Phase::Stopped { .. }) {
        return true;
    }
    let answers: &[Step] = match w.instance {
        Instance::Opening => &[Step::Opened, Step::OpenFailed],
        Instance::Closing => &[Step::Closed(true), Step::Closed(false)],
        // Down: the stop itself ends it.
        Instance::None => &[Step::Stop],
        // A serving instance with a stop asked for would have been told to close.
        Instance::Open => return false,
    };
    left > 0
        && answers
            .iter()
            .all(|&s| Volume.next_state(&w, s).is_some_and(|n| stops(n, left - 1)))
}
