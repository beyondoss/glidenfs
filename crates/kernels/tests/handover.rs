//! The two servers of a handover over the socket between them, with a crash of
//! either at every step and a failure of any kind, through the production
//! steps (`kernels::handover`).
use glidenfs_kernels::handover::{
    New, NewDoes, NewEvent, Old, OldDoes, OldEvent, new_step, old_step,
};
use stateright::{Checker, Model, Property};

/// What the old server has put on the socket, in order.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Msg {
    State,
    Commit,
    Abort,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct World {
    old: Old,
    new: New,
    old_alive: bool,
    new_alive: bool,
    /// Not yet read by the successor.
    to_new: Vec<Msg>,
    /// The successor's `Ready` is on its way.
    ready: bool,
    /// The successor read the end of the socket.
    ended: bool,
    /// Something went wrong: a crash or a failure.
    faulted: bool,
    committed: bool,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum Step {
    Ask,
    ReadNew,
    ReadReady,
    OldFails,
    NewFails,
    CrashOld,
    CrashNew,
    /// The successor finds the socket ended, its sender gone.
    Eof,
}

struct Handover;

fn old_does(w: &mut World, event: OldEvent) {
    let (old, does) = old_step(w.old, event);
    w.old = old;
    match does {
        OldDoes::Nothing => {}
        OldDoes::Stop => w.to_new.push(Msg::State),
        OldDoes::SendCommit => {
            // A closed peer refuses the send.
            let sent = w.new_alive && w.new != New::Gone;
            if sent {
                w.to_new.push(Msg::Commit);
                w.committed = true;
            }
            old_does(w, OldEvent::Committed { sent });
        }
        OldDoes::Resume => {
            if w.new_alive {
                w.to_new.push(Msg::Abort);
            }
            w.ready = false;
        }
        // Its process ends, and its end of the socket with it.
        OldDoes::Exit => w.old_alive = false,
    }
}

fn new_does(w: &mut World, event: NewEvent) {
    let (new, does) = new_step(w.new, event);
    w.new = new;
    match does {
        NewDoes::SayReady => w.ready = true,
        NewDoes::Nothing | NewDoes::Serve | NewDoes::Exit => {}
    }
}

impl Model for Handover {
    type State = World;
    type Action = Step;

    fn init_states(&self) -> Vec<World> {
        vec![World {
            old: Old::Serving,
            new: New::Loading,
            old_alive: true,
            new_alive: true,
            to_new: Vec::new(),
            ready: false,
            ended: false,
            faulted: false,
            committed: false,
        }]
    }

    fn actions(&self, w: &World, out: &mut Vec<Step>) {
        let listening = w.new_alive && matches!(w.new, New::Loading | New::Ready);
        if w.old_alive {
            if w.old == Old::Serving && w.new == New::Loading && w.to_new.is_empty() && w.new_alive
            {
                out.push(Step::Ask);
            }
            if w.ready {
                out.push(Step::ReadReady);
            }
            if w.old == Old::Stopped {
                out.push(Step::OldFails);
            }
            out.push(Step::CrashOld);
        }
        if listening {
            if !w.to_new.is_empty() {
                out.push(Step::ReadNew);
            } else if !w.old_alive && !w.ended {
                out.push(Step::Eof);
            }
            out.push(Step::NewFails);
        }
        if w.new_alive {
            out.push(Step::CrashNew);
        }
    }

    fn next_state(&self, w: &World, step: Step) -> Option<World> {
        let mut w = w.clone();
        match step {
            Step::Ask => old_does(&mut w, OldEvent::Asked),
            Step::ReadReady => {
                w.ready = false;
                old_does(&mut w, OldEvent::Ready);
            }
            Step::OldFails => {
                w.faulted = true;
                old_does(&mut w, OldEvent::Failed);
            }
            Step::ReadNew => match w.to_new.remove(0) {
                Msg::State => new_does(&mut w, NewEvent::Loaded),
                Msg::Commit => new_does(&mut w, NewEvent::Commit),
                Msg::Abort => new_does(&mut w, NewEvent::Abort),
            },
            Step::Eof => {
                w.ended = true;
                new_does(&mut w, NewEvent::Lost { dead: true });
            }
            Step::NewFails => {
                w.faulted = true;
                new_does(&mut w, NewEvent::Failed);
                // The old one reads the end of the socket.
                old_does(&mut w, OldEvent::Failed);
            }
            Step::CrashOld => {
                w.faulted = true;
                w.old_alive = false;
                w.ready = false;
            }
            Step::CrashNew => {
                w.faulted = true;
                w.new_alive = false;
                w.ready = false;
                w.to_new.clear();
                if w.old_alive {
                    old_does(&mut w, OldEvent::Failed);
                }
            }
        }
        Some(w)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("at most one serves", |_, w: &World| {
                !(serving_old(w) && w.new_alive && w.new == New::Serving)
            }),
            Property::always("a committed server never serves again", |_, w: &World| {
                !(w.committed && serving_old(w))
            }),
            // The refusal's liveness partner: with nothing wrong, the new one
            // ends up serving.
            Property::eventually("without a fault the successor serves", |_, w: &World| {
                w.faulted || w.new == New::Serving
            }),
            // Before a commit, a lost or failed successor leaves the old one
            // serving.
            Property::eventually(
                "somebody serves unless a commit or a crash",
                |_, w: &World| {
                    serving_old(w) && !w.new_alive
                        || w.committed
                        || !w.old_alive
                        || !w.faulted
                        || serving_old(w) && w.new == New::Gone
                },
            ),
            // A killed old server whose successor held everything loses
            // nothing.
            Property::sometimes(
                "the successor takes over from a killed server",
                |_, w: &World| w.faulted && !w.committed && !w.old_alive && w.new == New::Serving,
            ),
            Property::sometimes("a failed handover resumes", |_, w: &World| {
                w.faulted && serving_old(w) && w.new == New::Gone
            }),
        ]
    }
}

fn serving_old(w: &World) -> bool {
    w.old_alive && w.old == Old::Serving
}

#[test]
fn exactly_one_server_serves_through_every_crash() {
    Handover.checker().spawn_bfs().join().assert_properties();
}
