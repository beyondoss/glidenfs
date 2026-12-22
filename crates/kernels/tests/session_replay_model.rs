//! Stateright drives `session_replay` against one slot and one client.
//!
//! Every server step calls the production kernel: `decide`, `needs_identity`,
//! `started`, `record_reply`, `finished`. The server performs the mutation
//! exactly when the kernel returns `Run` (`Action::Execute`), so an
//! `Execution` is recorded on that verdict and the model cannot see a double
//! run the kernel does not order. What is independent of the kernel is the
//! check: the log is keyed by the client's own sequence ID and request, and the
//! properties compare it with what the client sent and received. The negative
//! control (`mut_replay_executes_twice`) shows this catches a double run.
//!
//! Bounds. One slot, one client, three operations on the slot in order
//! (slot reuse). Sequence IDs are the full 32 bits. Wraparound is reached by
//! starting the slot at 0xFFFFFFFE, so the three operations carry 0xFFFFFFFF,
//! 0, 1. The adversary has two lost messages, one duplicate of any message
//! ever sent, and one changed request on the sequence ID the server has accepted
//! (executing or finished).
//! Not covered: more than one slot, retirement, other sessions, request
//! encoding (one identity byte and a synthetic result here), and a delayed
//! duplicate that outlives 2^32 operations on the slot.
use glidenfs_kernels::session_replay::{
    Phase, Retry, Verdict, decide, finished, needs_identity, record_reply, started,
};
use stateright::{Checker, Model, Property};

const OPS: usize = 3;
const LOSSES: u8 = 2;
const DUPLICATES: u8 = 1;
const CHANGES: u8 = 1;
/// Content of the injected changed request. No client operation uses it.
const CHANGED: u8 = 99;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Ord, PartialOrd)]
struct Request {
    serial: u32,
    content: u8,
    cache: bool,
    ops: u32,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Body {
    Result(u32),
    Uncached,
    Refused(Verdict),
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Reply {
    serial: u32,
    to: u8,
    body: Body,
}
// Verdict has no Ord; order replies by their debug form to keep the net canonical.
impl PartialOrd for Reply {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Reply {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        format!("{self:?}").cmp(&format!("{other:?}"))
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Outcome {
    Result(u32),
    Uncached,
    Failed,
}

/// One real execution. The oracle for "at most once" and "same result".
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Execution {
    serial: u32,
    content: u8,
    result: u32,
}

/// What the server remembers beside the kernel's phase, as production keeps
/// the request bytes and the cached suffix.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Held {
    content: u8,
    result: u32,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct World {
    slot: Phase,
    held: Option<Held>,
    executions: Vec<Execution>,
    requests: Vec<Request>,
    replies: Vec<Reply>,
    sent: Vec<Request>,
    next_serial: u32,
    started: usize,
    pending: Option<Request>,
    outcomes: Vec<Outcome>,
    /// The request each outcome answers, in the same order.
    completed: Vec<Request>,
    losses: u8,
    duplicates: u8,
    changes: u8,
    /// A reply carried a result that is not the original one for that request.
    wrong_reply: bool,
    /// Verdicts the kernel has returned so far, for the coverage properties.
    seen: Vec<Verdict>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Step {
    Issue { cache: bool, ops: u32 },
    Retry,
    Duplicate(usize),
    Change,
    Serve(usize),
    Finish,
    LoseRequest(usize),
    LoseReply(usize),
    Receive(usize),
}

struct Replay {
    /// The slot's phase and the last result the server cached before the model.
    initial: Vec<(Phase, Option<Held>, u32)>,
}

impl Model for Replay {
    type State = World;
    type Action = Step;

    fn init_states(&self) -> Vec<World> {
        self.initial
            .iter()
            .map(|&(slot, held, next_serial)| World {
                slot,
                held,
                // An earlier execution on the slot, so a stale retry has an original.
                executions: match slot {
                    Phase::Done { serial, .. } => vec![Execution {
                        serial,
                        content: 50,
                        result: 1000,
                    }],
                    _ => Vec::new(),
                },
                requests: Vec::new(),
                replies: Vec::new(),
                sent: match slot {
                    Phase::Done { serial, .. } => vec![Request {
                        serial,
                        content: 50,
                        cache: true,
                        ops: 2,
                    }],
                    _ => Vec::new(),
                },
                next_serial,
                started: 0,
                pending: None,
                outcomes: Vec::new(),
                completed: Vec::new(),
                losses: 0,
                duplicates: 0,
                changes: 0,
                wrong_reply: false,
                seen: Vec::new(),
            })
            .collect()
    }

    fn actions(&self, w: &World, out: &mut Vec<Step>) {
        if w.outcomes.contains(&Outcome::Failed) {
            // A refused retry of a client that did nothing wrong ends the run.
            // The liveness property reports it.
            out.extend((0..w.replies.len()).map(Step::Receive));
            return;
        }
        if w.pending.is_none() && w.started < OPS {
            for cache in [false, true] {
                for ops in [1, 2] {
                    out.push(Step::Issue { cache, ops });
                }
            }
        }
        if let Some(p) = w.pending {
            // A timeout: nothing of this request is in the network and the
            // server is not still executing it.
            let alive = w.requests.iter().any(|r| r.serial == p.serial)
                || w.replies.iter().any(|r| r.serial == p.serial);
            if !alive && !matches!(w.slot, Phase::Running { .. }) {
                out.push(Step::Retry);
            }
            if w.changes < CHANGES && last_serial(w.slot) == Some(p.serial) {
                out.push(Step::Change);
            }
        }
        if w.duplicates < DUPLICATES {
            out.extend((0..w.sent.len()).map(Step::Duplicate));
        }
        out.extend((0..w.requests.len()).map(Step::Serve));
        if matches!(w.slot, Phase::Running { .. }) {
            out.push(Step::Finish);
        }
        if w.losses < LOSSES {
            out.extend((0..w.requests.len()).map(Step::LoseRequest));
            out.extend((0..w.replies.len()).map(Step::LoseReply));
        }
        out.extend((0..w.replies.len()).map(Step::Receive));
    }

    fn next_state(&self, w: &World, step: Step) -> Option<World> {
        let mut n = w.clone();
        match step {
            Step::Issue { cache, ops } => {
                // The client's own arithmetic, never the kernel's.
                let request = Request {
                    serial: w.next_serial,
                    content: u8::try_from(w.started).ok()? + 1,
                    cache,
                    ops,
                };
                n.pending = Some(request);
                n.started += 1;
                n.sent.push(request);
                n.requests.push(request);
            }
            Step::Retry => n.requests.push(w.pending?),
            Step::Duplicate(i) => {
                n.duplicates += 1;
                n.requests.push(*w.sent.get(i)?);
            }
            Step::Change => {
                n.changes += 1;
                let p = w.pending?;
                let request = Request {
                    content: CHANGED,
                    ..p
                };
                n.sent.push(request);
                n.requests.push(request);
            }
            Step::Serve(i) => {
                let m = n.requests.remove(i);
                let same = if needs_identity(w.slot, m.serial) {
                    w.held.map(|h| h.content) == Some(m.content)
                } else {
                    false
                };
                // One caller: the model varies requests, the test below varies callers.
                let verdict = decide(
                    w.slot,
                    m.serial,
                    Retry {
                        request: same,
                        caller: true,
                    },
                );
                if !n.seen.contains(&verdict) {
                    n.seen.push(verdict);
                    n.seen.sort_by_key(|v| format!("{v:?}"));
                }
                let body = match verdict {
                    Verdict::Run => {
                        n.slot = started(m.serial);
                        n.held = Some(Held {
                            content: m.content,
                            result: 0,
                        });
                        n.executions.push(Execution {
                            serial: m.serial,
                            content: m.content,
                            result: u32::try_from(w.executions.len()).ok()? + 1,
                        });
                        None
                    }
                    Verdict::Replay => Some(Body::Result(w.held?.result)),
                    Verdict::RetryUncached => Some(Body::Uncached),
                    v => Some(Body::Refused(v)),
                };
                if let Some(body) = body {
                    // A result or an uncached answer must be about an execution
                    // of exactly this request.
                    let original = w
                        .executions
                        .iter()
                        .find(|e| e.serial == m.serial && e.content == m.content);
                    match body {
                        Body::Result(r) if original.map(|e| e.result) != Some(r) => {
                            n.wrong_reply = true;
                        }
                        Body::Uncached if original.is_none() => n.wrong_reply = true,
                        _ => {}
                    }
                    n.replies.push(Reply {
                        serial: m.serial,
                        to: m.content,
                        body,
                    });
                }
            }
            Step::Finish => {
                let held = w.held?;
                let execution = w
                    .executions
                    .iter()
                    .rev()
                    .find(|e| e.content == held.content)?;
                let request = w
                    .sent
                    .iter()
                    .rev()
                    .find(|r| r.serial == execution.serial && r.content == execution.content)?;
                // The model uses a one-byte request and an execution number for
                // the suffix. A lone SEQUENCE has no suffix.
                let mut bytes = vec![request.content];
                let result = execution.result.to_be_bytes();
                let tail = if request.ops == 1 {
                    &[][..]
                } else {
                    &result[..]
                };
                let replayable = record_reply(&mut bytes, tail, request.cache, request.ops);
                n.slot = Phase::Done {
                    serial: request.serial,
                    replayable,
                };
                let expected = if request.cache { tail } else { &[][..] };
                n.wrong_reply |= n.slot != finished(request.serial, request.cache, request.ops)
                    || bytes.first() != Some(&request.content)
                    || bytes.get(1..) != Some(expected);
                n.held = Some(Held {
                    content: held.content,
                    result: execution.result,
                });
                n.replies.push(Reply {
                    serial: request.serial,
                    to: request.content,
                    body: Body::Result(execution.result),
                });
            }
            Step::LoseRequest(i) => {
                n.losses += 1;
                n.requests.remove(i);
            }
            Step::LoseReply(i) => {
                n.losses += 1;
                n.replies.remove(i);
            }
            Step::Receive(i) => {
                let r = n.replies.remove(i);
                if let Some(p) = w
                    .pending
                    .filter(|p| p.serial == r.serial && p.content == r.to)
                {
                    match r.body {
                        Body::Refused(Verdict::Delay) => {}
                        body => {
                            n.outcomes.push(match body {
                                Body::Result(x) => Outcome::Result(x),
                                Body::Uncached => Outcome::Uncached,
                                Body::Refused(_) => Outcome::Failed,
                            });
                            n.completed.push(p);
                            n.pending = None;
                            n.next_serial = p.serial.wrapping_add(1);
                        }
                    }
                }
            }
        }
        n.requests.sort();
        n.replies.sort();
        Some(n)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("at most one execution per sequence ID", |_, w: &World| {
                w.executions.iter().enumerate().all(|(i, a)| {
                    w.executions
                        .iter()
                        .skip(i + 1)
                        .all(|b| a.serial != b.serial)
                })
            }),
            Property::always("every reply is the original result", |_, w: &World| {
                !w.wrong_reply
            }),
            Property::always("the client sees the original result", |_, w: &World| {
                w.outcomes.iter().zip(&w.completed).all(|(o, q)| match o {
                    Outcome::Result(r) => w
                        .executions
                        .iter()
                        .any(|e| e.serial == q.serial && e.content == q.content && e.result == *r),
                    _ => true,
                })
            }),
            // §2.10.6.1.3: only a request that did not ask for caching may be
            // answered RETRY_UNCACHED_REP. One that did (or a lone SEQUENCE,
            // §2.10.6.1.1) must get its result.
            Property::always("a cached request never ends uncached", |_, w: &World| {
                w.outcomes
                    .iter()
                    .zip(&w.completed)
                    .all(|(o, q)| *o != Outcome::Uncached || !(q.cache || q.ops == 1))
            }),
            // Coverage: each hazard in the brief is reachable, so the safety
            // properties above are not vacuous.
            Property::sometimes("a cached retry replays", |_, w: &World| {
                w.seen.contains(&Verdict::Replay)
            }),
            Property::sometimes(
                "an uncached retry is refused as uncached",
                |_, w: &World| w.seen.contains(&Verdict::RetryUncached),
            ),
            Property::sometimes("a retry arrives while the slot is busy", |_, w: &World| {
                w.seen.contains(&Verdict::Delay)
            }),
            Property::sometimes("a changed request is a false retry", |_, w: &World| {
                w.seen.contains(&Verdict::FalseRetry)
            }),
            Property::sometimes("a stale request is misordered", |_, w: &World| {
                w.seen.contains(&Verdict::Misordered)
            }),
            Property::sometimes(
                "the sequence ID wraps to zero and executes",
                |_, w: &World| w.executions.iter().any(|e| e.serial == 0),
            ),
            Property::sometimes("a lost message is recovered by a retry", |_, w: &World| {
                w.losses > 0
                    && w.outcomes.iter().any(|o| matches!(o, Outcome::Result(_)))
                    && w.seen.contains(&Verdict::Replay)
            }),
            Property::sometimes("the slot is reused by all operations", |_, w: &World| {
                w.outcomes.len() == OPS
            }),
            Property::eventually("a well-behaved client completes", |_, w: &World| {
                w.outcomes.len() == OPS && !w.outcomes.contains(&Outcome::Failed)
            }),
        ]
    }
}

fn last_serial(slot: Phase) -> Option<u32> {
    match slot {
        Phase::Running { serial } | Phase::Done { serial, .. } => Some(serial),
        Phase::New | Phase::Retired => None,
    }
}

fn model() -> Replay {
    let top = u32::MAX - 1;
    Replay {
        initial: vec![
            (Phase::New, None, 1),
            (
                Phase::Done {
                    serial: top,
                    replayable: true,
                },
                Some(Held {
                    content: 50,
                    result: 1000,
                }),
                u32::MAX,
            ),
            (
                Phase::Done {
                    serial: top,
                    replayable: false,
                },
                Some(Held {
                    content: 50,
                    result: 1000,
                }),
                u32::MAX,
            ),
        ],
    }
}

#[test]
fn replay_holds() {
    let checker = model().checker().spawn_bfs().join();
    assert!(checker.is_done());
    println!("states: {} unique", checker.unique_state_count());
    checker.assert_properties();
}

/// With the negative control, the model must find a double execution.
#[cfg(feature = "mut_replay_executes_twice")]
#[test]
fn control_counterexample() {
    let checker = model().checker().target_max_depth(12).spawn_bfs().join();
    let path = checker.discovery("at most one execution per sequence ID");
    assert!(path.is_some(), "the control must be caught");
    for step in path.into_iter().flat_map(|p| p.into_actions()) {
        println!("{step:?}");
    }
}

/// RFC 8881 §2.10.6.1.3.1: "If the replier determines the users are different
/// between the original request and a retry, then the replier MUST return
/// NFS4ERR_SEQ_FALSE_RETRY." Whatever the slot cached, and whether or not the
/// retry's request bytes match, a retry by a different caller is a false
/// retry; the same caller keeps the replay verdicts. Calls the real kernel.
#[test]
fn a_retry_by_another_caller_is_a_false_retry() {
    for replayable in [true, false] {
        let slot = Phase::Done {
            serial: 7,
            replayable,
        };
        for request in [true, false] {
            let other = decide(
                slot,
                7,
                Retry {
                    request,
                    caller: false,
                },
            );
            assert_eq!(other, Verdict::FalseRetry, "{slot:?} request {request}");
            let same = decide(
                slot,
                7,
                Retry {
                    request,
                    caller: true,
                },
            );
            let want = match (request, replayable) {
                (false, _) => Verdict::FalseRetry,
                (true, true) => Verdict::Replay,
                (true, false) => Verdict::RetryUncached,
            };
            assert_eq!(same, want, "{slot:?} request {request}");
        }
    }
}

/// RFC 8881 §2.10.6.1.3.1: a retry with "different operations or different
/// arguments" is a false retry. Within `IDENTITY_BYTES` it is always seen, and
/// past them it is seen when the digest of the rest differs.
#[test]
fn a_request_that_differs_has_another_identity() {
    use glidenfs_kernels::session_replay::{IDENTITY_BYTES, identity};
    let request = vec![7u8; IDENTITY_BYTES];
    let mut other = request.clone();
    if let Some(last) = other.last_mut() {
        *last = 8;
    }
    assert_ne!(identity(&request, 0), identity(&other, 0));
    assert_eq!(identity(&request, 0), identity(&request.clone(), 0));
    // Equal length and prefix: only the tail's digest tells them apart.
    assert_ne!(identity(&request, 1), identity(&request, 2));
}
