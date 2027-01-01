//! A client's calls against one server, through the production decisions of
//! both: `client_call` says what becomes of a transmission, `session_replay`
//! what the server does with one. Connections fail, late copies arrive, the
//! server is too busy or puts an operation off, and the server and the client
//! each die. The client's part is `Client::finish` and `Slots` of
//! `crates/client`: a slot is its call's until the call is over, and is taken
//! last in, first out.
//!
//! A client that gives up on a silent server is not here: it has none.
//!
//! One thing is assumed of the network ([`Calls::drained`]): the server takes
//! nothing more from a failed connection once it has taken a request of the
//! same slot from a newer one. Without that a request can run twice, which
//! `a_copy_left_behind_a_step_back_runs_twice` holds to be so.
#![allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "the model's own fixed tables: two slots, two calls"
)]
use glidenfs_kernels::{
    client_call::{self, Class, Next, Seen, Step},
    session_replay::{self, Phase, Retry, Verdict, replayable},
    status::{BAD_SESSION, DELAY, FALSE_RETRY, MISORDERED, OK, RETRY_UNCACHED_REP},
};
use stateright::{Checker, HasDiscoveries, Model, Property};

const SLOTS: usize = 2;
const CALLS: usize = 2;

/// A transmission on its way to the server. One whose connection has failed is
/// still there: a late copy.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Sent {
    call: u8,
    /// Which of the calls made on this program's behalf: one made anew is
    /// other bytes.
    build: u8,
    /// The client process that sent it.
    life: u8,
    session: u8,
    slot: u8,
    sequence: u32,
    /// Its reply is read: the connection it went by has not failed, and its
    /// process lives.
    heard: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Out {
    slot: u8,
    session: u8,
    sequence: u32,
    step: Step,
    unanswered: bool,
    reply: Option<Seen>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Call {
    /// To be made, or made anew.
    Waiting,
    Out(Out),
    Over,
}

/// What the server holds of one slot.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Slot {
    phase: Phase,
    /// The request last accepted.
    request: Option<Sent>,
    /// Its reply, if it is over.
    reply: u32,
}

const NEW: Slot = Slot {
    phase: Phase::New,
    request: None,
    reply: OK,
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Budget {
    lost: u8,
    busy: u8,
    put_off: u8,
    server: u8,
    client: u8,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct World {
    // The server.
    session: u8,
    slots: [Slot; SLOTS],
    // The network: a set.
    wire: Vec<Sent>,
    // The client. `stored` and `known` (the session) are kept memory, which
    // outlives a process.
    life: u8,
    known: u8,
    stored: [u32; SLOTS],
    free: Vec<u8>,
    calls: [Call; CALLS],
    builds: [u8; CALLS],
    // What happened: each change carried out, by call, session and the life of
    // the sender.
    ran: Vec<(u8, u8, u8)>,
    left: Budget,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Action {
    Start(u8),
    Deliver(Sent),
    /// The same, to a server too busy to take it.
    Busy(Sent),
    /// The request running on a slot ends: done, or put off by an operation.
    Serve(u8, bool),
    /// The client reads what came back for a call.
    Read(u8),
    /// The connection fails.
    Lose(u8),
    ServerDies,
    ClientDies,
}

struct Calls {
    classes: [Class; CALLS],
    /// A copy of a failed connection never arrives after what a newer one
    /// brought for the same slot.
    drained: bool,
}

fn send(w: &mut World, call: u8, out: Out) {
    let i = usize::from(call);
    let sent = Sent {
        call,
        build: w.builds[i],
        life: w.life,
        session: out.session,
        slot: out.slot,
        sequence: out.sequence,
        heard: true,
    };
    w.calls[i] = Call::Out(out);
    if let Err(at) = w.wire.binary_search(&sent) {
        w.wire.insert(at, sent);
    }
}

/// No reply is read any more of what `call` has sent, or of anything.
fn unheard(w: &mut World, call: Option<u8>) {
    let of = |sent: &Sent| call.is_none_or(|call| sent.call == call);
    for sent in w.wire.iter_mut().filter(|s| of(s)) {
        sent.heard = false;
    }
    for slot in &mut w.slots {
        if let Some(sent) = slot.request.as_mut().filter(|s| of(s)) {
            sent.heard = false;
        }
    }
    w.wire.sort_unstable();
    w.wire.dedup();
}

/// `sent`'s reply, if its call still waits for it.
fn answer(w: &mut World, sent: Sent, seen: Seen) {
    let i = usize::from(sent.call);
    if sent.heard
        && let Call::Out(out) = &mut w.calls[i]
    {
        out.reply = Some(seen);
    }
}

impl Calls {
    /// `Client::finish`, one turn of its loop.
    fn read(&self, w: &mut World, call: u8) {
        let i = usize::from(call);
        let class = self.classes[i];
        let Call::Out(mut out) = w.calls[i] else {
            return;
        };
        let Some(seen) = out.reply.take() else {
            return;
        };
        out.unanswered |= seen == Seen::Nothing;
        let slot = usize::from(out.slot);
        let over = |w: &mut World, then: Call| {
            w.calls[i] = then;
            w.free.push(out.slot);
        };
        let anew = |w: &mut World| {
            w.builds[i] += 1;
            Call::Waiting
        };
        match client_call::next(seen, class, out.step) {
            Next::Finish => {
                if let Seen::Refused(status) = seen
                    && let Some(before) = client_call::unconsumed(out.sequence, status)
                {
                    w.stored[slot] = before;
                }
                over(w, Call::Over);
            }
            Next::Unknown => over(w, Call::Over),
            Next::Recover => {
                // A new session, whose slots are unused.
                if w.known != w.session {
                    w.known = w.session;
                    w.stored = [0; SLOTS];
                }
                let then = if client_call::may_repeat(class, out.unanswered) {
                    anew(w)
                } else {
                    Call::Over
                };
                over(w, then);
            }
            Next::Again | Next::AgainLater => {
                let then = anew(w);
                over(w, then);
            }
            Next::ResendLater | Next::Reconnect => send(w, call, out),
            Next::StepBack | Next::StepForward => {
                out.step = match client_call::next(seen, class, out.step) {
                    Next::StepBack => out.step.back(),
                    _ => Step::Forward,
                };
                out.sequence = out.step.sequence(out.sequence);
                w.stored[slot] = out.sequence;
                send(w, call, out);
            }
        }
    }

    /// SEQUENCE at the server.
    fn deliver(&self, w: &mut World, sent: Sent) {
        if self.drained && sent.heard {
            w.wire.retain(|old| old.heard || old.slot != sent.slot);
        }
        if sent.session != w.session {
            return answer(w, sent, Seen::Refused(BAD_SESSION));
        }
        let slot = w.slots[usize::from(sent.slot)];
        let same = Retry {
            request: slot
                .request
                .is_some_and(|r| (r.call, r.build) == (sent.call, sent.build)),
            caller: true,
        };
        let refused = match session_replay::decide(slot.phase, sent.sequence, same) {
            Verdict::Run => {
                w.slots[usize::from(sent.slot)] = Slot {
                    phase: session_replay::started(sent.sequence),
                    request: Some(sent),
                    reply: OK,
                };
                return;
            }
            Verdict::Replay => return answer(w, sent, Seen::Ran(slot.reply)),
            Verdict::RetryUncached => return answer(w, sent, Seen::Ran(RETRY_UNCACHED_REP)),
            Verdict::Delay => DELAY,
            Verdict::Misordered => MISORDERED,
            Verdict::FalseRetry => FALSE_RETRY,
            Verdict::Retired => BAD_SESSION,
        };
        answer(w, sent, Seen::Refused(refused));
    }

    /// The operations of the request running on `slot` end. Its reply goes to
    /// the transmission it arrived by.
    fn serve(&self, w: &mut World, slot: u8, done: bool) {
        let at = &mut w.slots[usize::from(slot)];
        let (Phase::Running { serial }, Some(sent)) = (at.phase, at.request) else {
            return;
        };
        let class = self.classes[usize::from(sent.call)];
        at.phase = Phase::Done {
            serial,
            replayable: replayable(class.kept(), 2),
        };
        at.reply = if done { OK } else { DELAY };
        let reply = at.reply;
        if done && class.kept() {
            w.ran.push((sent.call, sent.session, sent.life));
            w.ran.sort_unstable();
        }
        answer(w, sent, Seen::Ran(reply));
    }

    /// A new process: its calls that must not run twice go again, byte for
    /// byte, on their own slots; the others are made anew.
    fn client_dies(&self, w: &mut World) {
        unheard(w, None);
        w.life += 1;
        w.free = (0..SLOTS as u8).rev().collect();
        for call in 0..CALLS as u8 {
            let i = usize::from(call);
            let Call::Out(out) = w.calls[i] else {
                continue;
            };
            if self.classes[i] == Class::Once && out.session == w.known {
                w.free.retain(|slot| *slot != out.slot);
                let again = Out {
                    step: Step::AsSent,
                    unanswered: true,
                    reply: None,
                    ..out
                };
                send(w, call, again);
            } else if self.classes[i] == Class::Once {
                // Of a session since replaced: nobody can say.
                w.calls[i] = Call::Over;
            } else {
                w.builds[i] += 1;
                w.calls[i] = Call::Waiting;
            }
        }
    }

    fn step(&self, w: &mut World, action: Action) {
        match action {
            Action::Start(call) => {
                let Some(slot) = w.free.pop() else { return };
                let i = usize::from(slot);
                w.stored[i] = w.stored[i].wrapping_add(1);
                let out = Out {
                    slot,
                    session: w.known,
                    sequence: w.stored[i],
                    step: Step::AsSent,
                    unanswered: false,
                    reply: None,
                };
                send(w, call, out);
            }
            Action::Deliver(sent) => {
                w.wire.retain(|s| *s != sent);
                self.deliver(w, sent);
            }
            Action::Busy(sent) => {
                w.left.busy -= 1;
                w.wire.retain(|s| *s != sent);
                answer(w, sent, Seen::Refused(DELAY));
            }
            Action::Serve(slot, done) => {
                w.left.put_off -= u8::from(!done);
                self.serve(w, slot, done);
            }
            Action::Read(call) => self.read(w, call),
            Action::Lose(call) => {
                w.left.lost -= 1;
                let i = usize::from(call);
                // What comes by the old connection is not read.
                unheard(w, Some(call));
                if let Call::Out(out) = &mut w.calls[i] {
                    out.reply = Some(Seen::Nothing);
                }
            }
            Action::ServerDies => {
                w.left.server -= 1;
                unheard(w, None);
                w.session += 1;
                w.slots = [NEW; SLOTS];
                for i in 0..CALLS {
                    if let Call::Out(out) = &mut w.calls[i]
                        && out.reply.is_none()
                    {
                        out.reply = Some(Seen::Nothing);
                    }
                }
            }
            Action::ClientDies => {
                w.left.client -= 1;
                self.client_dies(w);
            }
        }
    }

    /// Whether every call ends if nothing more goes wrong and the server
    /// answers: everyone gets a turn, round after round.
    fn ends(&self, world: &World) -> bool {
        let mut w = world.clone();
        for _ in 0..64 {
            for slot in 0..SLOTS as u8 {
                self.serve(&mut w, slot, true);
            }
            for sent in w.wire.clone() {
                self.step(&mut w, Action::Deliver(sent));
            }
            for call in 0..CALLS as u8 {
                self.read(&mut w, call);
                if w.calls[usize::from(call)] == Call::Waiting {
                    self.step(&mut w, Action::Start(call));
                }
            }
            if w.calls.iter().all(|c| *c == Call::Over) {
                return true;
            }
        }
        false
    }
}

impl Model for Calls {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        vec![World {
            session: 0,
            slots: [NEW; SLOTS],
            wire: Vec::new(),
            life: 0,
            known: 0,
            stored: [0; SLOTS],
            free: (0..SLOTS as u8).rev().collect(),
            calls: [Call::Waiting; CALLS],
            builds: [0; CALLS],
            ran: Vec::new(),
            left: Budget {
                lost: 1,
                busy: 1,
                put_off: 1,
                server: 1,
                client: 1,
            },
        }]
    }

    fn actions(&self, w: &World, actions: &mut Vec<Action>) {
        for call in 0..CALLS as u8 {
            match w.calls[usize::from(call)] {
                Call::Waiting if !w.free.is_empty() => actions.push(Action::Start(call)),
                Call::Out(out) if out.reply.is_some() => actions.push(Action::Read(call)),
                Call::Out(_) if w.left.lost > 0 => actions.push(Action::Lose(call)),
                _ => {}
            }
        }
        for sent in &w.wire {
            actions.push(Action::Deliver(*sent));
            if w.left.busy > 0 {
                actions.push(Action::Busy(*sent));
            }
        }
        for slot in 0..SLOTS as u8 {
            if matches!(w.slots[usize::from(slot)].phase, Phase::Running { .. }) {
                actions.push(Action::Serve(slot, true));
                if w.left.put_off > 0 {
                    actions.push(Action::Serve(slot, false));
                }
            }
        }
        if w.left.server > 0 {
            actions.push(Action::ServerDies);
        }
        if w.left.client > 0 {
            actions.push(Action::ClientDies);
        }
    }

    fn next_state(&self, w: &World, action: Action) -> Option<World> {
        let mut next = w.clone();
        self.step(&mut next, action);
        (next != *w).then_some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("no request runs twice", |m: &Calls, w: &World| {
                (0..CALLS as u8).all(|call| {
                    let ran: Vec<_> = w.ran.iter().filter(|r| r.0 == call).collect();
                    // A change that must not run twice never does. A write may,
                    // of a server or a client that has died since.
                    let once = m.classes[usize::from(call)] == Class::Once;
                    ran.windows(2).all(|two| !once && two[0] != two[1])
                })
            }),
            Property::always(
                "no slot is given back while its request may still run",
                |_, w: &World| {
                    w.free.iter().all(|slot| {
                        let at = w.slots[usize::from(*slot)];
                        !matches!(at.phase, Phase::Running { .. })
                            || at.request.is_none_or(|r| r.life != w.life)
                    })
                },
            ),
            Property::always("every call ends if the server answers", |m: &Calls, w| {
                m.ends(w)
            }),
            Property::sometimes(
                "a resend meets its request still running",
                |_, w: &World| {
                    w.calls.iter().any(|c| {
                    matches!(c, Call::Out(o) if o.reply == Some(Seen::Refused(DELAY)) && o.unanswered
                        && matches!(w.slots[usize::from(o.slot)].phase, Phase::Running { .. }))
                })
                },
            ),
            // Only a request no successor sends again leaves its slot ahead
            // of the server.
            Property::sometimes("a slot is stepped back", |m: &Calls, w: &World| {
                m.classes == [Class::Once; CALLS]
                    || w.calls
                        .iter()
                        .any(|c| matches!(c, Call::Out(o) if matches!(o.step, Step::Back(_))))
            }),
            Property::sometimes("all end after every fault", |_, w: &World| {
                w.calls.iter().all(|c| *c == Call::Over)
                    && w.left.lost == 0
                    && w.left.server == 0
                    && w.left.client == 0
            }),
        ]
    }
}

/// `until`: the checker stops there, as a broken rule may leave no end of
/// states.
fn explored(classes: [Class; CALLS], drained: bool, until: HasDiscoveries) -> impl Checker<Calls> {
    let checked = Calls { classes, drained }
        .checker()
        .threads(std::thread::available_parallelism().map_or(4, usize::from))
        .finish_when(until)
        .spawn_bfs()
        .join();
    println!("{classes:?}: {} states", checked.unique_state_count());
    checked
}

fn check(classes: [Class; CALLS]) {
    explored(classes, true, HasDiscoveries::AnyFailures).assert_properties();
}

/// A finding, not a promise: a process dies with a request the server never
/// got, so the slot is ahead; the next call is refused, stepped back and run;
/// and the refused copy, still on the connection that failed, is then the next
/// in order.
#[test]
fn a_copy_left_behind_a_step_back_runs_twice() {
    let twice = "no request runs twice";
    let until = HasDiscoveries::AllOf([twice].into());
    explored([Class::Write, Class::Once], false, until).assert_any_discovery(twice);
}

#[test]
fn a_write_and_a_change_that_runs_once() {
    check([Class::Write, Class::Once]);
}

#[test]
fn two_writes() {
    check([Class::Write, Class::Write]);
}

#[test]
fn two_changes_that_run_once() {
    check([Class::Once, Class::Once]);
}

#[test]
fn a_write_and_a_read() {
    check([Class::Write, Class::Repeatable]);
}
