//! The admission rule of a volume's calls (`kernels::inflight`), and a model
//! of the one wait it must never close into a ring: requests parked until a
//! holder gives a folder back, and the RELEASE that gives it back arriving at
//! a volume those requests have filled. The model calls the kernel; it does
//! not restate it. The park time-out is left out on purpose, so that progress
//! does not rest on it. `mut_inflight_*` turn these red.
use glidenfs_kernels::inflight::{
    CAPS, Caps, Held, STUCK_LEAST, STUCK_MILLIS, Verdict, answered, owner, owner_answered, park,
    request, short, stuck, unpark,
};
use stateright::{Checker, Model, Property};

/// §2.10.6.1 leaves the order of execution to the server; what it may not do
/// is keep the give-back its parked requests wait for from running.
#[test]
fn an_ownership_call_runs_however_full_the_volume_is() {
    let full = Held {
        requests: CAPS.requests,
        parked: CAPS.parked,
        owners: CAPS.owners - 1,
    };
    assert_eq!(owner(full, CAPS).1, Verdict::Run);
    assert_eq!(owner(owner(full, CAPS).0, CAPS).1, Verdict::Hold);
}

#[test]
fn a_full_volume_holds_a_plain_connection_and_delays_a_holders() {
    let full = Held {
        requests: CAPS.requests,
        ..Held::default()
    };
    assert_eq!(
        request(full, CAPS, false, false, false, false).1,
        Verdict::Hold
    );
    assert_eq!(
        request(full, CAPS, false, false, false, true).1,
        Verdict::Delay
    );
    let idle = Held::default();
    assert_eq!(
        request(idle, CAPS, true, false, false, false).1,
        Verdict::Delay
    );
    assert_eq!(
        request(idle, CAPS, false, false, true, false).1,
        Verdict::Delay
    );
    assert!(stuck(STUCK_LEAST, STUCK_MILLIS));
    assert!(!stuck(STUCK_LEAST - 1, STUCK_MILLIS));
    assert!(!stuck(STUCK_LEAST, STUCK_MILLIS - 1));
}

#[test]
fn the_parked_request_over_the_cap_is_not_parked() {
    let h = Held {
        requests: CAPS.requests,
        parked: CAPS.parked,
        owners: 0,
    };
    assert_eq!(park(h, CAPS), (h, false));
}

/// design-v2 "a slow or stuck volume": every request of every volume stuck,
/// and volumes keep coming. The server's threads are not all taken by the
/// first 64 of them: once half are, each new one holds [`Caps::short`].
#[test]
fn stuck_volumes_leave_threads_to_the_others() {
    // What the loop may give requests: 4,096 less 64.
    let most = 4032;
    let mut taken = 0;
    let stuck_volume = |taken: &mut usize| {
        let mut held = Held::default();
        loop {
            let tight = short(*taken, most);
            let (now, verdict) = request(held, CAPS, false, tight, *taken >= most, false);
            held = now;
            if verdict != Verdict::Run {
                return held.requests;
            }
            *taken += 1;
        }
    };
    for _ in 0..500 {
        stuck_volume(&mut taken);
    }
    assert!(taken < most, "{taken} threads taken");
    assert_eq!(stuck_volume(&mut taken), CAPS.short);
}

/// Caps small enough to fill.
const SMALL: Caps = Caps {
    requests: 3,
    parked: 2,
    owners: 1,
    short: 1,
};
/// Requests that need the lent folder, and ones that do not.
const NEEDY: usize = 4;
const PLAIN: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Call {
    Coming,
    Running,
    Parked,
    Done,
    /// Answered DELAY: the client sends it again later.
    Delayed,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct State {
    held: Held,
    calls: [Call; NEEDY + PLAIN],
    release: Call,
    /// The server is short of threads, for good once it is.
    short: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Action {
    Arrive(usize),
    Meet(usize),
    Finish(usize),
    Release,
    Released,
    RunShort,
}

struct Volume;

impl Model for Volume {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<State> {
        vec![State {
            held: Held::default(),
            calls: [Call::Coming; NEEDY + PLAIN],
            release: Call::Coming,
            short: false,
        }]
    }

    fn actions(&self, s: &State, actions: &mut Vec<Action>) {
        for (i, call) in s.calls.iter().enumerate() {
            match call {
                Call::Coming => actions.push(Action::Arrive(i)),
                // Its folder is still lent: it must park.
                Call::Running if i < NEEDY && s.release != Call::Done => {
                    actions.push(Action::Meet(i));
                }
                Call::Running => actions.push(Action::Finish(i)),
                Call::Parked if s.release == Call::Done => actions.push(Action::Finish(i)),
                Call::Parked | Call::Done | Call::Delayed => {}
            }
        }
        if !s.short {
            actions.push(Action::RunShort);
        }
        match s.release {
            Call::Coming => actions.push(Action::Release),
            Call::Running => actions.push(Action::Released),
            _ => {}
        }
    }

    fn next_state(&self, last: &State, action: Action) -> Option<State> {
        let mut s = last.clone();
        match action {
            Action::Arrive(i) => {
                let (held, verdict) = request(s.held, SMALL, false, s.short, false, false);
                s.held = held;
                *s.calls.get_mut(i)? = match verdict {
                    Verdict::Run => Call::Running,
                    // Held: it has not moved, and asks again.
                    Verdict::Hold => return None,
                    Verdict::Delay => Call::Delayed,
                };
            }
            Action::Meet(i) => {
                let (held, parked) = park(s.held, SMALL);
                s.held = if parked { held } else { answered(held, SMALL) };
                *s.calls.get_mut(i)? = if parked { Call::Parked } else { Call::Delayed };
            }
            Action::Finish(i) => {
                if *s.calls.get(i)? == Call::Parked {
                    s.held = unpark(s.held, SMALL);
                }
                s.held = answered(s.held, SMALL);
                *s.calls.get_mut(i)? = Call::Done;
            }
            Action::RunShort => s.short = true,
            Action::Release => {
                let (held, verdict) = owner(s.held, SMALL);
                if verdict != Verdict::Run {
                    return None;
                }
                (s.held, s.release) = (held, Call::Running);
            }
            Action::Released => {
                s.held = owner_answered(s.held, SMALL);
                s.release = Call::Done;
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("the caps hold", |_, s: &State| {
                s.held.requests <= SMALL.requests
                    && s.held.parked <= SMALL.parked
                    && s.held.owners <= SMALL.owners
            }),
            Property::eventually("every call is answered", |_, s: &State| {
                s.release == Call::Done
                    && s.calls
                        .iter()
                        .all(|c| matches!(c, Call::Done | Call::Delayed))
            }),
            Property::sometimes("the parked cap is reached", |_, s: &State| {
                s.held.parked == SMALL.parked
            }),
            Property::sometimes("the volume is full", |_, s: &State| {
                s.held.requests == SMALL.requests
            }),
        ]
    }
}

#[test]
fn every_call_is_answered_without_the_park_timeout() {
    Volume.checker().spawn_bfs().join().assert_properties();
}
