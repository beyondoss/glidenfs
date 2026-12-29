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
    /// The old server has let go of the socket, alive or not.
    closed: bool,
    /// Something went wrong: a crash or a failure.
    faulted: bool,
    crashed: bool,
    committed: bool,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum Step {
    Ask,
    ReadNew,
    ReadReady,
    /// The old server gives up and says so.
    OldFails,
    /// It gives up and its word does not arrive.
    OldFailsSilently,
    /// The successor is ready and the commit cannot be sent to it.
    CommitUnsent,
    NewFails,
    CrashOld,
    CrashNew,
    /// The successor finds the socket ended with neither commit nor abort.
    Eof,
}

struct Handover;

/// The old server's step and what it then does, as `server::takeover` does
/// it. `deliver`: whether the socket takes what is sent.
fn old_does(w: &mut World, event: OldEvent, deliver: bool) {
    let (old, does) = old_step(w.old, event);
    w.old = old;
    let heard = deliver && w.new_alive && w.new != New::Gone;
    match does {
        OldDoes::Nothing => {}
        OldDoes::Stop => w.to_new.push(Msg::State),
        OldDoes::SendCommit => {
            if heard {
                w.to_new.push(Msg::Commit);
                w.committed = true;
            }
            old_does(w, OldEvent::Committed { sent: heard }, deliver);
        }
        OldDoes::Resume => {
            if heard {
                w.to_new.push(Msg::Abort);
            }
            w.ready = false;
            w.closed = true;
        }
        // Its process ends, and its end of the socket with it.
        OldDoes::Exit => {
            w.old_alive = false;
            w.closed = true;
        }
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
            closed: false,
            faulted: false,
            crashed: false,
            committed: false,
        }]
    }

    fn actions(&self, w: &World, out: &mut Vec<Step>) {
        progress(w, out);
        if w.old_alive {
            out.push(Step::CrashOld);
        }
        if w.new_alive {
            out.push(Step::CrashNew);
        }
    }

    fn next_state(&self, w: &World, step: Step) -> Option<World> {
        let mut w = w.clone();
        match step {
            Step::Ask => old_does(&mut w, OldEvent::Asked, true),
            Step::ReadReady => {
                w.ready = false;
                old_does(&mut w, OldEvent::Ready, true);
            }
            Step::CommitUnsent => {
                w.ready = false;
                w.faulted = true;
                old_does(&mut w, OldEvent::Ready, false);
            }
            Step::OldFails | Step::OldFailsSilently => {
                w.faulted = true;
                old_does(&mut w, OldEvent::Failed, step == Step::OldFails);
            }
            Step::ReadNew => match w.to_new.remove(0) {
                Msg::State => new_does(&mut w, NewEvent::Loaded),
                Msg::Commit => new_does(&mut w, NewEvent::Commit),
                Msg::Abort => new_does(&mut w, NewEvent::Abort),
            },
            Step::Eof => {
                let dead = !w.old_alive;
                new_does(&mut w, NewEvent::Lost { dead });
            }
            Step::NewFails => {
                w.faulted = true;
                new_does(&mut w, NewEvent::Failed);
                // The old one reads the end of the socket.
                if w.old_alive {
                    old_does(&mut w, OldEvent::Failed, false);
                }
            }
            Step::CrashOld => {
                w.faulted = true;
                w.crashed = true;
                w.old_alive = false;
                w.closed = true;
                w.ready = false;
            }
            Step::CrashNew => {
                w.faulted = true;
                w.crashed = true;
                w.new_alive = false;
                w.ready = false;
                w.to_new.clear();
                if w.old_alive {
                    old_does(&mut w, OldEvent::Failed, false);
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
            // However a handover fails, once nothing more happens somebody
            // serves; only a crash can leave nobody.
            Property::always("a failure leaves somebody serving", |_, w: &World| {
                let mut more = Vec::new();
                progress(w, &mut more);
                !more.is_empty()
                    || w.crashed
                    || serving_old(w)
                    || w.new_alive && w.new == New::Serving
            }),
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

/// What can happen without a crash.
fn progress(w: &World, out: &mut Vec<Step>) {
    let listening = w.new_alive && matches!(w.new, New::Loading | New::Ready);
    if w.old_alive {
        let fresh = w.new == New::Loading && w.to_new.is_empty() && !w.closed;
        if w.old == Old::Serving && fresh && w.new_alive {
            out.push(Step::Ask);
        }
        if w.ready {
            out.push(Step::ReadReady);
            out.push(Step::CommitUnsent);
        }
        if w.old == Old::Stopped {
            out.push(Step::OldFails);
            out.push(Step::OldFailsSilently);
        }
    }
    if listening {
        if !w.to_new.is_empty() {
            out.push(Step::ReadNew);
        } else if w.closed {
            out.push(Step::Eof);
        }
        // Taking the state up can fail; once ready, only the socket can,
        // which is an `Eof` to it.
        if w.new == New::Loading {
            out.push(Step::NewFails);
        }
    }
}

fn serving_old(w: &World) -> bool {
    w.old_alive && w.old == Old::Serving
}

#[test]
fn exactly_one_server_serves_through_every_crash() {
    Handover.checker().spawn_bfs().join().assert_properties();
}
