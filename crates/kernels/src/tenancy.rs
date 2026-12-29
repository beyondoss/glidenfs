//! What becomes of one volume of the server: opened, served, closed, opened
//! again after a panic, or given up. One value per volume; [`step`] is the only
//! transition. The server owns the threads and the descriptors: it reports
//! what happened and does what the returned [`Action`] says.
//!
//! What Verus holds it to, with no bound on the history:
//! * a volume is opened only when no instance of it is open;
//! * it is announced at most once, when it first serves;
//! * a stop is reported [`End::Clean`] only if the instance it closed drained,
//!   or none ever served;
//! * one that keeps panicking is given up after [`REOPENS`] reopenings in a row;
//! * a stop ends: every step of the server that answers an action of a volume
//!   asked to stop brings it closer to [`Phase::Stopped`];
//! * and it ends without them: a stop that is overdue (its disk does not
//!   answer) is reported [`End::Failed`], never [`End::Clean`].
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// Milliseconds an instance must serve for its panic to start a new count.
pub const STABLE_MS: u64 = 30_000;
/// Reopenings in a row before a volume is given up.
pub const REOPENS: u32 = 5;

/// Where one volume is.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Phase {
    /// An instance is being opened.
    Opening,
    /// It serves, since this time.
    Serving { since: u64 },
    /// Stop asked for: its connections are being closed and it drains.
    Stopping,
    /// A panic fenced it: it is being closed and will be opened again.
    Reopening,
    /// It panicked too often: it is being closed for good.
    Failing,
    /// Given up: nothing is served and nothing is open.
    Down,
    /// Stopped: nothing is served and nothing is open.
    Stopped { end: End },
}

/// How the volume's data was left.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum End {
    /// The last instance drained, or none ever served.
    Clean,
    /// It was closed without draining all it had.
    Failed,
    /// A panic fenced the last instance that served.
    Crashed,
    /// The volume was given up.
    Down,
}

/// One volume.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Tenancy {
    pub phase: Phase,
    /// Reopenings in a row.
    pub trips: u32,
    /// An instance has served: it was announced.
    pub served: bool,
    /// A stop was asked for while an instance was being opened or closed.
    pub stop_asked: bool,
    /// What the server was last told of clients holding it.
    pub told: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Event {
    /// The instance asked for serves.
    Opened { now: u64 },
    /// No instance could be opened.
    OpenFailed,
    /// Stop asked for, of this volume or of the whole server.
    Stop,
    /// A panic fenced the instance.
    Tripped { now: u64 },
    /// The instance is gone. `drained`: everything it owed reached the disk.
    Closed { drained: bool },
    /// Whether a client holds the volume.
    Beat { busy: bool },
    /// The stop asked for has had all the time it gets.
    Overdue,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Action {
    Nothing,
    /// Open an instance.
    Open,
    /// Say the volume serves.
    Announce,
    /// Close the instance, then report [`Event::Closed`].
    Close,
    /// Say whether clients hold the volume.
    Tell { busy: bool },
    /// The first opening failed: refuse the volume and forget it.
    Refuse,
    /// Say the volume is given up.
    GiveUp,
    /// Say the volume has stopped, and forget it.
    Finished { end: End },
}

/// A volume just added: the server opens it.
pub open spec fn added() -> Tenancy {
    Tenancy { phase: Phase::Opening, trips: 0, served: false, stop_asked: false, told: None }
}

/// The value of a volume just added.
pub fn new() -> (t: Tenancy)
    ensures t == added(),
{
    Tenancy { phase: Phase::Opening, trips: 0, served: false, stop_asked: false, told: None }
}

/// An instance is open, or being opened or closed.
pub open spec fn open_at(p: Phase) -> bool {
    p is Opening || p is Serving || p is Stopping || p is Reopening || p is Failing
}

/// What the invariant of a reachable value is.
pub open spec fn wf(t: Tenancy) -> bool {
    &&& t.trips <= REOPENS + 1
    &&& (t.phase is Opening || t.phase is Serving || t.phase is Reopening ==> t.trips <= REOPENS)
    &&& (t.phase is Serving ==> t.served && !t.stop_asked)
    &&& (t.phase is Stopped || t.phase is Down ==> !t.stop_asked)
}

/// Steps left until a volume asked to stop has stopped.
pub open spec fn rank(t: Tenancy) -> nat {
    match t.phase {
        Phase::Opening => 2,
        Phase::Stopping | Phase::Reopening | Phase::Failing => 1,
        Phase::Serving { .. } => 2,
        Phase::Down | Phase::Stopped { .. } => 0,
    }
}

/// Whether `e` is the server finishing what an action asked of a volume in
/// phase `p`.
pub open spec fn answers(p: Phase, e: Event) -> bool {
    match p {
        Phase::Opening => e is Opened || e is OpenFailed,
        Phase::Stopping | Phase::Reopening | Phase::Failing => e is Closed,
        _ => false,
    }
}

/// The only transition.
pub fn step(t: Tenancy, event: Event) -> (r: (Tenancy, Action))
    requires wf(t),
    ensures
        wf(r.0),
        // Opened only when nothing of the volume is open.
        r.1 is Open ==> (t.phase is Reopening && event is Closed)
            || (t.phase is Opening && event is OpenFailed),
        r.1 is Open ==> r.0.phase is Opening,
        // Announced once.
        r.1 is Announce ==> !t.served && r.0.served && r.0.phase is Serving,
        t.served ==> r.0.served,
        // Clean only if the instance closed for a stop drained.
        r.1 == (Action::Finished { end: End::Clean }) ==> {
            ||| t.phase is Stopping && event == (Event::Closed { drained: true })
            ||| !t.served && event is OpenFailed
        },
        // A panic of an instance that has not served long counts.
        match (t.phase, event) {
            (Phase::Serving { since }, Event::Tripped { now }) =>
                now < since || now - since < STABLE_MS ==> r.0.trips == t.trips + 1,
            _ => true,
        },
        // A volume that keeps panicking is given up.
        r.1 is Open && t.phase is Reopening ==> t.trips <= REOPENS,
        // A stop is never lost: it closes what serves, or is remembered.
        event is Stop && t.phase is Serving ==> r.0.phase is Stopping && r.1 is Close,
        event is Stop && (t.phase is Opening || t.phase is Reopening) ==> r.0.stop_asked,
        event is Stop && t.phase is Down
            ==> r.1 == (Action::Finished { end: End::Down }),
        // Liveness: a volume that is to stop gets strictly closer with every
        // answer of the server, and is never turned back.
        (t.stop_asked || t.phase is Stopping) && answers(t.phase, event)
            ==> rank(r.0) < rank(t),
        (t.stop_asked || t.phase is Stopping) && !(r.0.phase is Stopped || r.1 is Refuse)
            ==> r.0.stop_asked || r.0.phase is Stopping,
        // And the step that ends it says so.
        t.stop_asked && answers(t.phase, event) && rank(r.0) == 0
            ==> r.1 is Finished || r.1 is Refuse,
        // Liveness: a volume that is to stop has stopped once its time is up,
        // whatever the server's other threads do, and never clean.
        (t.stop_asked || t.phase is Stopping) && event is Overdue
            ==> r.0.phase is Stopped && r.1 == (Action::Finished { end: End::Failed }),
        !(t.stop_asked || t.phase is Stopping) && event is Overdue ==> r.0 == t,
{
    let mut n = t;
    let action = match (t.phase, event) {
        (Phase::Opening, Event::Opened { now }) => {
            if t.stop_asked {
                n.phase = Phase::Stopping;
                n.stop_asked = false;
                Action::Close
            } else {
                n.phase = Phase::Serving { since: now };
                n.told = None;
                let first = !t.served;
                n.served = true;
                if first { Action::Announce } else { Action::Nothing }
            }
        },
        (Phase::Opening, Event::OpenFailed) => {
            if !t.served {
                n.phase = Phase::Stopped { end: End::Clean };
                n.stop_asked = false;
                if t.stop_asked {
                    Action::Finished { end: End::Clean }
                } else {
                    Action::Refuse
                }
            } else if t.stop_asked {
                n.phase = Phase::Stopped { end: End::Crashed };
                n.stop_asked = false;
                Action::Finished { end: End::Crashed }
            } else if t.trips < REOPENS {
                n.trips = t.trips + 1;
                Action::Open
            } else {
                n.phase = Phase::Down;
                Action::GiveUp
            }
        },
        (Phase::Serving { .. }, Event::Stop) => {
            n.phase = Phase::Stopping;
            Action::Close
        },
        (Phase::Serving { since }, Event::Tripped { now }) => {
            let trips = if now >= since && now - since >= STABLE_MS { 0 } else { t.trips };
            n.trips = trips + 1;
            n.phase = if n.trips <= REOPENS { Phase::Reopening } else { Phase::Failing };
            Action::Close
        },
        (Phase::Serving { .. }, Event::Beat { busy }) => {
            let same = match t.told {
                Some(was) => was == busy,
                None => false,
            };
            if same {
                Action::Nothing
            } else {
                n.told = Some(busy);
                Action::Tell { busy }
            }
        },
        (Phase::Opening, Event::Stop) | (Phase::Reopening, Event::Stop)
        | (Phase::Failing, Event::Stop) => {
            n.stop_asked = true;
            Action::Nothing
        },
        (Phase::Stopping, Event::Closed { drained }) => {
            let end = if drained { End::Clean } else { End::Failed };
            n.phase = Phase::Stopped { end };
            n.stop_asked = false;
            Action::Finished { end }
        },
        (Phase::Reopening, Event::Closed { .. }) => {
            if t.stop_asked {
                n.phase = Phase::Stopped { end: End::Crashed };
                n.stop_asked = false;
                Action::Finished { end: End::Crashed }
            } else {
                n.phase = Phase::Opening;
                Action::Open
            }
        },
        (Phase::Failing, Event::Closed { .. }) => {
            if t.stop_asked {
                n.phase = Phase::Stopped { end: End::Down };
                n.stop_asked = false;
                Action::Finished { end: End::Down }
            } else {
                n.phase = Phase::Down;
                Action::GiveUp
            }
        },
        (Phase::Opening, Event::Overdue) if t.stop_asked => {
            n.phase = Phase::Stopped { end: End::Failed };
            n.stop_asked = false;
            Action::Finished { end: End::Failed }
        },
        (Phase::Reopening, Event::Overdue) if t.stop_asked => {
            n.phase = Phase::Stopped { end: End::Failed };
            n.stop_asked = false;
            Action::Finished { end: End::Failed }
        },
        (Phase::Failing, Event::Overdue) if t.stop_asked => {
            n.phase = Phase::Stopped { end: End::Failed };
            n.stop_asked = false;
            Action::Finished { end: End::Failed }
        },
        (Phase::Stopping, Event::Overdue) => {
            n.phase = Phase::Stopped { end: End::Failed };
            n.stop_asked = false;
            Action::Finished { end: End::Failed }
        },
        (Phase::Down, Event::Stop) => {
            n.phase = Phase::Stopped { end: End::Down };
            n.stop_asked = false;
            Action::Finished { end: End::Down }
        },
        // Late words of an instance that is going or gone.
        _ => Action::Nothing,
    };
    (n, action)
}

} // verus!
