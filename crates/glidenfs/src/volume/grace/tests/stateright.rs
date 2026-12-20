//! Stateright chooses each client history, including expiry and restart.
//! Replay against private on-disk snapshots. Never derive the oracle from
//! the server's book, snapshot encoding or decision kernel.
use super::*;
use crate::status::{ACCESS, COMPLETE_ALREADY, GRACE, IO, NO_GRACE};
use ::stateright::{Checker, Model, Property, StateRecorder};
use std::collections::HashSet;

const CLIENTS: [(ClientId, &[u8]); 2] = [(A, b"first"), (B, b"second")];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Prior {
    Absent,
    Participant,
    FailedInstall,
    Holder,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Event {
    Silent,
    Finish,
    Retire,
    Replace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Prepare(Prior),
    Client(ClientId, Event),
    Expire,
    Restart,
}

// Preserve ordering in the state. Two paths can lead to identical live
// permissions yet leave different durable records after another boot.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
struct History {
    prior: Vec<Prior>,
    events: Vec<(ClientId, Event)>,
    expiry: Option<usize>,
    restarted: bool,
}

struct Recovery;

impl Model for Recovery {
    type State = History;
    type Action = Action;

    fn init_states(&self) -> Vec<History> {
        vec![History::default()]
    }

    fn actions(&self, state: &History, out: &mut Vec<Action>) {
        if state.restarted {
            return;
        }
        if state.prior.len() < CLIENTS.len() {
            out.extend(
                [
                    Prior::Absent,
                    Prior::Participant,
                    Prior::FailedInstall,
                    Prior::Holder,
                ]
                .map(Action::Prepare),
            );
            return;
        }
        if state.expiry.is_none() {
            out.push(Action::Expire);
        }
        for (id, _) in CLIENTS {
            if !state.events.iter().any(|(client, _)| *client == id) {
                out.extend(
                    [Event::Silent, Event::Finish, Event::Retire, Event::Replace]
                        .map(|event| Action::Client(id, event)),
                );
            }
        }
        if state.events.len() == CLIENTS.len() {
            out.push(Action::Restart);
        }
    }

    fn next_state(&self, old: &History, action: Action) -> Option<History> {
        let mut state = old.clone();
        match action {
            Action::Prepare(prior) => state.prior.push(prior),
            Action::Client(id, event) => state.events.push((id, event)),
            Action::Expire => state.expiry = Some(state.events.len()),
            Action::Restart => state.restarted = true,
        }
        Some(state)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![Property::<Self>::always(
            "reclaim rights and grace survive two boots",
            |_, h| !h.restarted || fixture(|path| replay(path, h)).is_ok(),
        )]
    }
}

fn require(matches: bool) -> Result<()> {
    if matches { Ok(()) } else { Err(IO) }
}

// The oracle tracks whether each client should hold grace open and
// whether it previously installed state. An install failure must not
// create reclaim authority even if its reservation reached disk.
fn replay(path: &Path, h: &History) -> Result<()> {
    let mut enrolled = HashSet::new();
    let mut holders = HashSet::new();
    let v = server(path)?;
    for ((id, name), prior) in CLIENTS.into_iter().zip(&h.prior) {
        v.confirm(id, name, 1, None)?;
        if *prior != Prior::Absent {
            v.complete(id)?;
            enrolled.insert(id);
        }
        match prior {
            Prior::Holder => {
                Grant::install(v.grant(id, false)?, || Ok(()))?;
                holders.insert(id);
            }
            Prior::FailedInstall => {
                let failed: Result<()> = Grant::install(v.grant(id, false)?, || Err(ACCESS));
                require(failed == Err(ACCESS))?;
            }
            _ => {}
        }
    }
    drop(v);
    let v = server(path)?;
    for (id, name) in CLIENTS {
        v.confirm(id, name, 1, None)?;
        check_client(&v, id, &enrolled, &holders)?;
    }
    let mut waiting = enrolled.clone();
    for step in 0..=h.events.len() {
        if h.expiry == Some(step) {
            let grace = v.grace.as_ref().ok_or(IO)?;
            let end = grace.deadline.get().copied().ok_or(IO)?;
            drop(grace.enter(|| end)?);
            for id in waiting.drain() {
                enrolled.remove(&id);
                holders.remove(&id);
            }
        }
        check(&v, &waiting, &holders)?;
        if let Some(&(id, event)) = h.events.get(step) {
            match event {
                Event::Silent => continue,
                Event::Finish => {
                    v.complete(id)?;
                    enrolled.insert(id);
                    require(v.complete(id) == Err(COMPLETE_ALREADY))?;
                }
                Event::Retire | Event::Replace => {
                    if event == Event::Retire {
                        v.withdraw(|client| client == id)?;
                    } else {
                        let (_, name) = CLIENTS.into_iter().find(|(c, _)| *c == id).ok_or(IO)?;
                        let successor = ClientId(id.0 + 2);
                        v.confirm(successor, name, 2, Some(id))?;
                        require(v.grant(successor, true).map(drop) == Err(NO_GRACE))?;
                    }
                    enrolled.remove(&id);
                    holders.remove(&id);
                }
            }
            waiting.remove(&id);
            check(&v, &waiting, &holders)?;
        }
    }
    drop(v);
    let v = server(path)?;
    // A client that has not even confirmed yet can hold grace open.
    for (id, name) in CLIENTS {
        v.confirm(id, name, 1, None)?;
        check_client(&v, id, &enrolled, &holders)?;
        require(matches!(v.grant(id, false), Err(GRACE)))?;
        v.complete(id)?;
        enrolled.remove(&id);
        check_client(&v, id, &enrolled, &holders)?;
        if !enrolled.is_empty() {
            require(matches!(v.grant(id, false), Err(GRACE)))?;
        }
    }
    for (id, _) in CLIENTS {
        let grant = v.grant(id, false)?;
        if holders.contains(&id) {
            require(grant.is_none())?;
        } else {
            require(matches!(grant, Some(Grant::First(..))))?;
        }
    }
    check(&v, &enrolled, &holders)
}

fn check(v: &Volume, waiting: &HashSet<ClientId>, holders: &HashSet<ClientId>) -> Result<()> {
    for (id, _) in CLIENTS {
        check_client(v, id, waiting, holders)?;
    }
    Ok(())
}

fn check_client(
    v: &Volume,
    id: ClientId,
    waiting: &HashSet<ClientId>,
    holders: &HashSet<ClientId>,
) -> Result<()> {
    let ordinary = if waiting.is_empty() {
        Ok(())
    } else {
        Err(GRACE)
    };
    require(v.ordinary_io() == ordinary)?;
    let reclaim = if waiting.contains(&id) && holders.contains(&id) {
        Ok(())
    } else {
        Err(NO_GRACE)
    };
    require(v.grant(id, true).map(drop) == reclaim)
}

#[test]
#[ignore = "Stateright replays real snapshots, run with TMPDIR=/dev/shm"]
fn two_restarts() {
    let (visit, states) = StateRecorder::new_with_accessor();
    let checker = Recovery.checker().visitor(visit).spawn_bfs().join();
    assert!(checker.is_done());
    checker.assert_properties();
    let terminal: HashSet<_> = states().into_iter().filter(|s| s.restarted).collect();
    let original = terminal
        .iter()
        .filter(|s| {
            !s.prior.contains(&Prior::FailedInstall)
                && matches!(s.events.as_slice(), [(A, _), (B, _)])
        })
        .count();
    eprintln!(
        "{} unique states, {} terminal histories, {original} original",
        checker.unique_state_count(),
        terminal.len()
    );
    assert_eq!(original, 576);
    assert_eq!(terminal.len(), 2048);
}
