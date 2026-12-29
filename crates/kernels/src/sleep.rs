//! When a launcher stops an idle volume's export, releases its disk and
//! brings both back for the first caller. To the server, sleep is a `STOP` and
//! a wake is an `ADD`. One [`Volume`] per volume; [`step`] is the only
//! transition. The caller owns the server, the disk, the socket and the clock:
//! it reports what happened and does what the returned [`Action`] says.
//!
//! What the caller owes it:
//! * before doing an action it stores [`kept`] of the new value durably, and a
//!   launcher that restarts gives that back to [`recover`];
//! * it keeps the listening socket, and while a connection waits on it says
//!   [`Event::Called`] again and again (`poll`; never `accept` or a read);
//! * a `STOPPED` it did not ask for says that its server is ending: the
//!   [`Action::Start`] that follows is held back until the next server reads,
//!   and no [`Event::Down`] is said for the server that ended;
//! * an attach brings the disk to attached and mounted, whatever it finds; a
//!   release that fails leaves it so.
//!
//! What Verus holds it to, with no bound on the history, by the number of the
//! rule in `step`'s contract:
//! 1. a disk is released only after a clean stop the core asked for, with no
//!    start since;
//! 2. one attach, release or start at a time, and no attach of an attached
//!    disk;
//! 3. a token is given to one start: only a refused one hands it back, to be
//!    tried again and not stored;
//! 4. an unclean stop releases nothing and starts again without a token;
//! 5. a failed release leaves the disk attached and is tried again, and a
//!    call meanwhile starts the volume;
//! 6. a call to a resting or sleeping volume starts or attaches it;
//! 7. with a caller waiting and steps that succeed at last the volume wakes,
//!    tries never end, and a streak of failures is said once;
//! 8. no stop, and so no release, before the hold time has passed without a
//!    client. A clean stop nobody asked for starts the volume again.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// The longest wait before a try is made again.
pub const MAX_DELAY_MS: u64 = 30_000;

/// How a `STOPPED` said a volume's data was left.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum End {
    /// No instance ever served, or the last one drained.
    Clean,
    /// A server was killed with it open.
    Killed,
    /// Asked to stop, it did not drain all it had.
    Failed,
    /// A panic fenced the last instance that served.
    Crashed,
    /// It was given up.
    Down,
}

/// The wait before try number `failures`: none after the first failure, then
/// doubling from 100 ms up to the cap.
pub fn delay_ms(failures: u32) -> (ms: u64)
    ensures ms <= MAX_DELAY_MS, failures <= 1 ==> ms == 0,
{
    match failures {
        0 | 1 => 0,
        2 => 100,
        3 => 200,
        4 => 400,
        5 => 800,
        6 => 1_600,
        7 => 3_200,
        8 => 6_400,
        9 => 12_800,
        10 => 25_600,
        _ => MAX_DELAY_MS,
    }
}

fn after(now: u64, ms: u64) -> (at: u64)
    ensures at as int == if now + ms > u64::MAX { u64::MAX as int } else { now + ms },
{
    if now > u64::MAX - ms { u64::MAX } else { now + ms }
}

/// Failures in a row after which the launcher is told to raise an alert.
pub const ALERT_AFTER: u32 = 10;

/// What a failed attach, release or start is tried as again, with the state
/// token it has.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Try<T> {
    Release(Option<T>),
    Attach(Option<T>),
    Start(Option<T>),
}

/// Where one volume is. `T` is the token of the state the last clean stop
/// saved (`STOPPED ... clean TOKEN`); a phase has one only if a start from it
/// may use it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Phase<T> {
    /// Served; since when no client holds it, if none does.
    Awake { idle_since: Option<u64> },
    /// `STOP` sent. `again`: the server gave the export up or was lost, so
    /// whatever it answers, the volume is started again.
    Stopping { again: bool },
    /// Stopped clean, the disk still attached.
    Resting { token: Option<T> },
    /// Unmount and release under way.
    Releasing { token: Option<T> },
    /// Nothing left but the listening socket.
    Asleep { token: Option<T> },
    /// Attach and mount under way.
    Attaching { token: Option<T> },
    /// `ADD` sent.
    Starting { token: Option<T> },
    /// A step failed and is tried again once the clock reaches `due`.
    Waiting { due: u64, next: Try<T> },
}

/// One volume of a launcher.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Volume<T> {
    pub phase: Phase<T>,
    /// Failed steps since the volume was last served or released.
    pub failures: u32,
    /// How long no client may have held it before it is stopped.
    pub hold_ms: u64,
}

/// What happened.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Event<T> {
    /// Time passed.
    Tick,
    /// The server said `IDLE`.
    Idle,
    /// The server said `BUSY`.
    Busy,
    /// A connection waits on the listening socket.
    Called,
    /// The server said `STOPPED`; `unknown` is [`End::Down`].
    Stopped { end: End, token: Option<T> },
    /// The server said `DOWN`, or it is gone.
    Down,
    /// The release ended.
    Released { ok: bool },
    /// The attach ended.
    Attached { ok: bool },
    /// The server said `READY`.
    Ready,
    /// The server said `REFUSED ADD`: it took up nothing.
    Refused,
}

/// What the launcher must do now.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Action<T> {
    Nothing,
    /// Send `STOP`.
    Stop,
    /// Have the disk layer upload what it holds, unmount and release the disk.
    Release,
    /// Attach the disk and mount it.
    Attach,
    /// Send `LISTEN` and `ADD`, with `resume=` the token if there is one.
    Start { token: Option<T> },
    /// Step after step has failed: say so where it is seen. Tries go on.
    Alert,
}

pub open spec fn token_of<T>(next: Try<T>) -> Option<T> {
    match next {
        Try::Release(token) | Try::Attach(token) | Try::Start(token) => token,
    }
}

/// The token the value holds anywhere.
pub open spec fn held<T>(phase: Phase<T>) -> Option<T> {
    match phase {
        Phase::Resting { token } | Phase::Releasing { token } | Phase::Asleep { token }
        | Phase::Attaching { token } | Phase::Starting { token } => token,
        Phase::Waiting { next, .. } => token_of(next),
        Phase::Awake { .. } | Phase::Stopping { .. } => None,
    }
}

/// The token a launcher that restarts may still use. A start under way may
/// have read the state file, so its token is not stored; nor is one a refused
/// start handed back, which may be of a stop nobody asked for, and a stored
/// token is one the disk may be released under.
pub open spec fn stored<T>(phase: Phase<T>) -> Option<T> {
    if phase is Starting || (phase is Waiting && phase->next is Start) {
        None
    } else {
        held(phase)
    }
}

/// The disk is attached and mounted.
pub open spec fn mounted<T>(phase: Phase<T>) -> bool {
    match phase {
        Phase::Asleep { .. } | Phase::Attaching { .. } => false,
        Phase::Waiting { next, .. } => !(next is Attach),
        _ => true,
    }
}

/// The last process stopped clean and nothing was started since: the disk may
/// be released.
pub open spec fn releasable<T>(phase: Phase<T>) -> bool {
    match phase {
        Phase::Resting { .. } | Phase::Releasing { .. } => true,
        Phase::Waiting { next, .. } => next is Release,
        _ => false,
    }
}

/// An export of this volume may run.
pub open spec fn served<T>(phase: Phase<T>) -> bool {
    phase is Awake || phase is Stopping || phase is Starting
}

/// How far from served. With a caller waiting, only a setback raises it.
pub open spec fn rank<T>(phase: Phase<T>) -> nat {
    match phase {
        Phase::Awake { .. } => 0,
        Phase::Starting { .. } => 1,
        Phase::Attaching { .. } => 2,
        Phase::Waiting { next: Try::Start(_), .. } => 2,
        Phase::Waiting { next: Try::Attach(_), .. } => 3,
        Phase::Asleep { .. } => 3,
        Phase::Releasing { .. } => 4,
        Phase::Resting { .. } => 5,
        Phase::Waiting { next: Try::Release(_), .. } => 5,
        Phase::Stopping { .. } => 6,
    }
}

/// The event that fairness owes a phase: a waiting connection is reported, a
/// step ends well, a `STOP` is answered, and the clock passes `due`.
pub open spec fn helps<T>(phase: Phase<T>, event: Event<T>, now: u64) -> bool {
    match phase {
        Phase::Awake { .. } => false,
        Phase::Stopping { .. } => event is Stopped,
        Phase::Resting { .. } | Phase::Asleep { .. } => event is Called,
        Phase::Releasing { .. } => event == (Event::<T>::Released { ok: true }),
        Phase::Attaching { .. } => event == (Event::<T>::Attached { ok: true }),
        Phase::Starting { .. } => event is Ready,
        Phase::Waiting { due, .. } => event is Tick && now >= due,
    }
}

/// What can put a volume further from served: a step that failed, or a server
/// that gave up or ended. Liveness assumes there are finitely many.
pub open spec fn setback<T>(phase: Phase<T>, event: Event<T>) -> bool {
    ||| event is Refused
    ||| event is Down
    ||| event == (Event::<T>::Released { ok: false })
    ||| event == (Event::<T>::Attached { ok: false })
    ||| event is Stopped && phase is Starting
}

/// The count one more failure leaves.
pub open spec fn one_more(failures: u32) -> u32 {
    if failures < u32::MAX { (failures + 1) as u32 } else { failures }
}

/// [`stored`], for the launcher.
pub fn kept<T: Copy>(v: Volume<T>) -> (token: Option<T>)
    ensures token == stored(v.phase),
{
    match v.phase {
        Phase::Resting { token } | Phase::Releasing { token } | Phase::Asleep { token }
        | Phase::Attaching { token } => token,
        Phase::Waiting { next: Try::Release(token), .. }
        | Phase::Waiting { next: Try::Attach(token), .. } => token,
        Phase::Waiting { next: Try::Start(_), .. }
        | Phase::Awake { .. } | Phase::Stopping { .. } | Phase::Starting { .. } => None,
    }
}

/// The volume of a launcher that starts: `token` is what it last stored of
/// [`kept`], `attached` whether the disk layer holds the disk, which it has
/// then mounted. A volume that never was served has neither.
pub fn recover<T: Copy>(token: Option<T>, attached: bool, hold_ms: u64) -> (v: Volume<T>)
    ensures
        v.failures == 0 && v.hold_ms == hold_ms,
        mounted(v.phase) == attached,
        // Without a token nothing says the last stop was clean: it is started.
        releasable(v.phase) <==> attached && token is Some,
        held(v.phase) == token,
        token is None ==> v.phase is Waiting && v.phase->due == 0
            && !(v.phase->next is Release),
{
    let phase = match (token, attached) {
        (Some(_), true) => Phase::Resting { token },
        (Some(_), false) => Phase::Asleep { token },
        (None, true) => Phase::Waiting { due: 0, next: Try::Start(None) },
        (None, false) => Phase::Waiting { due: 0, next: Try::Attach(None) },
    };
    Volume { phase, failures: 0, hold_ms }
}

/// The volume after a step that failed, to be tried as `next`.
fn fail<T: Copy>(v: Volume<T>, next: Try<T>, now: u64) -> (out: (Volume<T>, Action<T>))
    ensures
        out.0.hold_ms == v.hold_ms,
        out.0.failures == one_more(v.failures),
        out.0.phase is Waiting && out.0.phase->next == next,
        out.0.phase->due <= now + MAX_DELAY_MS,
        out.1 == (if out.0.failures == ALERT_AFTER && v.failures < ALERT_AFTER {
            Action::<T>::Alert
        } else {
            Action::<T>::Nothing
        }),
{
    let failures = if v.failures < u32::MAX { v.failures + 1 } else { v.failures };
    let due = after(now, delay_ms(failures));
    let action = if failures == ALERT_AFTER && v.failures < ALERT_AFTER {
        Action::Alert
    } else {
        Action::Nothing
    };
    (Volume { phase: Phase::Waiting { due, next }, failures, ..v }, action)
}

/// The volume after its process ended without a clean stop: started again,
/// at once the first time.
fn crashed<T: Copy>(v: Volume<T>, now: u64) -> (out: (Volume<T>, Action<T>))
    ensures
        out.0.hold_ms == v.hold_ms,
        out.0.failures == one_more(v.failures),
        v.failures == 0 ==> out.0.phase == (Phase::<T>::Starting { token: None })
            && out.1 == (Action::<T>::Start { token: None }),
        v.failures != 0 ==> out.0.phase is Waiting
            && out.0.phase->next == Try::<T>::Start(None)
            && out.0.phase->due <= now + MAX_DELAY_MS
            && out.1 == (if out.0.failures == ALERT_AFTER && v.failures < ALERT_AFTER {
                Action::<T>::Alert
            } else {
                Action::<T>::Nothing
            }),
{
    if v.failures == 0 {
        let phase = Phase::Starting { token: None };
        (Volume { phase, failures: 1, ..v }, Action::Start { token: None })
    } else {
        fail(v, Try::Start(None), now)
    }
}

fn start<T: Copy>(v: Volume<T>, token: Option<T>) -> (out: (Volume<T>, Action<T>))
    ensures
        out.0 == (Volume { phase: Phase::Starting { token }, ..v }),
        out.1 == (Action::<T>::Start { token }),
{
    (Volume { phase: Phase::Starting { token }, ..v }, Action::Start { token })
}

/// The one transition.
pub fn step<T: Copy>(v: Volume<T>, event: Event<T>, now: u64) -> (out: (Volume<T>, Action<T>))
    ensures
        out.0.hold_ms == v.hold_ms,
        // 1. Released only after a clean stop the core asked for, with no
        // start since, so never while a process may live. A token is stored
        // only while the disk may be released or is gone.
        out.1 is Release ==> releasable(v.phase) && !served(v.phase),
        releasable(out.0.phase) && !releasable(v.phase) ==>
            v.phase == (Phase::<T>::Stopping { again: false })
                && event is Stopped && event->end == End::Clean,
        stored(out.0.phase) is Some ==>
            releasable(out.0.phase) || !mounted(out.0.phase),
        // 2. One operation at a time: what is asked is under way, and only its
        // own end leaves it.
        out.1 is Release ==> out.0.phase is Releasing,
        out.1 is Attach ==> out.0.phase is Attaching && !mounted(v.phase),
        out.1 is Start ==> out.0.phase is Starting
            && (mounted(v.phase) || v.phase is Attaching),
        out.1 is Stop ==> out.0.phase is Stopping,
        v.phase is Releasing && !(event is Released) ==> out == (v, Action::<T>::Nothing),
        v.phase is Attaching && !(event is Attached) ==> out == (v, Action::<T>::Nothing),
        v.phase is Starting
            && !(event is Ready || event is Refused || event is Stopped || event is Down)
            ==> out == (v, Action::<T>::Nothing),
        v.phase is Stopping && !(event is Stopped || event is Down)
            ==> out == (v, Action::<T>::Nothing),
        // The disk goes by a release that succeeded and comes by an attach
        // that did.
        mounted(v.phase) && !mounted(out.0.phase) ==>
            v.phase is Releasing && event == (Event::<T>::Released { ok: true }),
        !mounted(v.phase) && mounted(out.0.phase) ==>
            v.phase is Attaching && event == (Event::<T>::Attached { ok: true }),
        // 3. A token comes from a clean stop alone, a start takes it, and
        // only a refusal gives it back.
        held(out.0.phase) is Some ==> held(out.0.phase) == held(v.phase)
            || event == (Event::<T>::Stopped { end: End::Clean, token: held(out.0.phase) }),
        out.1 is Start && out.1->Start_token is Some ==>
            (out.1->Start_token == held(v.phase)
                || event == (Event::<T>::Stopped { end: End::Clean, token: out.1->Start_token }))
                && !(v.phase is Starting),
        out.1 is Start ==> stored(out.0.phase) is None
            && held(out.0.phase) == out.1->Start_token,
        v.phase is Starting && !(event is Refused) && out.0.phase != v.phase
            ==> held(out.0.phase) is None,
        // 4. An unclean stop releases nothing and starts the volume again
        // without the token, at once the first time.
        event is Stopped && event->end != End::Clean && served(v.phase) ==>
            !releasable(out.0.phase) && held(out.0.phase) is None && (
                (out.0.phase is Starting && out.1 is Start)
                || (out.0.phase is Waiting && out.0.phase->next == Try::<T>::Start(None))),
        event is Stopped && event->end != End::Clean && served(v.phase) && v.failures == 0
            ==> out.1 == (Action::<T>::Start { token: None }),
        // A server that gave up or is lost is told to stop, and then started.
        event is Down && served(v.phase) ==>
            out.0.phase == (Phase::<T>::Stopping { again: true }) && out.1 is Stop,
        // 5. A failed release keeps the disk and is tried again; a call
        // meanwhile starts the volume.
        v.phase is Releasing && event == (Event::<T>::Released { ok: false }) ==>
            out.0.phase is Waiting && out.0.phase->next == Try::Release(held(v.phase)),
        v.phase is Waiting && v.phase->next is Release && event is Called ==>
            out.1 == (Action::<T>::Start { token: held(v.phase) }),
        // 6. No lost wake: a resting or sleeping volume answers a call at
        // once. Elsewhere the call changes nothing, so it is still waiting
        // when such a phase is entered.
        v.phase is Resting && event is Called ==>
            out.1 == (Action::<T>::Start { token: held(v.phase) }),
        v.phase is Asleep && event is Called ==>
            out.1 is Attach && held(out.0.phase) == held(v.phase),
        (v.phase is Stopping || v.phase is Releasing) && event is Called ==> out.0 == v,
        // 7. Liveness. The event fairness owes brings the volume nearer, only
        // a setback takes it further, and a try that is due is made.
        helps(v.phase, event, now) ==> rank(out.0.phase) < rank(v.phase),
        rank(v.phase) > 0 && !setback(v.phase, event) ==> rank(out.0.phase) <= rank(v.phase),
        v.phase is Waiting && event is Tick && now >= v.phase->due ==>
            out.1 is Release || out.1 is Attach || out.1 is Start,
        out.0.phase is Waiting && out.0.phase != v.phase
            ==> out.0.phase->due <= now + MAX_DELAY_MS,
        // A streak ends only with the volume served or released, and is said
        // once, when it gets long.
        out.0.failures < v.failures ==>
            (v.phase is Starting && event is Ready)
            || (v.phase is Releasing && event == (Event::<T>::Released { ok: true })),
        out.0.failures >= v.failures || out.0.failures == 0,
        out.1 is Alert <==> v.failures < ALERT_AFTER && out.0.failures == ALERT_AFTER,
        // 8. Stopped only after the hold time without a client, which
        // [`Event::Busy`] starts again. With rule 1, that is also the only way
        // to a release: a clean stop nobody asked for starts the volume again
        // with its token.
        out.0.phase == (Phase::<T>::Stopping { again: false }) && out.0.phase != v.phase ==>
            out.1 is Stop && !(event is Down),
        v.phase is Awake && event is Stopped && event->end == End::Clean ==>
            out.1 == (Action::<T>::Start { token: event->token }),
        out.1 is Stop && !(event is Down) ==> event is Tick
            && (v.phase matches Phase::Awake { idle_since: Some(since) }
                && now >= since && now - since >= v.hold_ms),
        out.0.phase matches Phase::Awake { idle_since: Some(since) } ==>
            v.phase == (Phase::<T>::Awake { idle_since: Some(since) })
                || since == now && (event is Idle || event is Ready),
        v.phase is Awake && event is Busy ==>
            out.0.phase == (Phase::<T>::Awake { idle_since: None }),
        // And it does sleep, also when its caller never becomes a client.
        v.phase is Starting && event is Ready ==>
            out.0.phase == (Phase::<T>::Awake { idle_since: Some(now) }),
        v.phase == (Phase::<T>::Awake { idle_since: None }) && event is Idle ==>
            out.0.phase == (Phase::<T>::Awake { idle_since: Some(now) }),
        (v.phase matches Phase::Awake { idle_since: Some(since) }
            && event is Tick && now >= since && now - since >= v.hold_ms) ==> out.1 is Stop,
{
    match (v.phase, event) {
        (Phase::Awake { idle_since: None }, Event::Idle) => {
            (Volume { phase: Phase::Awake { idle_since: Some(now) }, ..v }, Action::Nothing)
        },
        (Phase::Awake { .. }, Event::Busy) => {
            (Volume { phase: Phase::Awake { idle_since: None }, ..v }, Action::Nothing)
        },
        (Phase::Awake { idle_since: Some(since) }, Event::Tick)
            if now >= since && now - since >= v.hold_ms => {
            (Volume { phase: Phase::Stopping { again: false }, ..v }, Action::Stop)
        },
        // Not asked for: its server is ending, and clients may be there.
        (Phase::Awake { .. }, Event::Stopped { end, token }) => match end {
            End::Clean => start(v, token),
            End::Killed | End::Failed | End::Crashed | End::Down => crashed(v, now),
        },
        (Phase::Stopping { again: false }, Event::Stopped { end, token }) => match end {
            End::Clean => (Volume { phase: Phase::Resting { token }, ..v }, Action::Nothing),
            End::Killed | End::Failed | End::Crashed | End::Down => crashed(v, now),
        },
        (Phase::Stopping { again: true }, Event::Stopped { .. })
        | (Phase::Starting { .. }, Event::Stopped { .. }) => crashed(v, now),
        (Phase::Awake { .. }, Event::Down)
        | (Phase::Stopping { .. }, Event::Down)
        | (Phase::Starting { .. }, Event::Down) => {
            (Volume { phase: Phase::Stopping { again: true }, ..v }, Action::Stop)
        },
        (Phase::Starting { .. }, Event::Ready) => (
            Volume { phase: Phase::Awake { idle_since: Some(now) }, failures: 0, ..v },
            Action::Nothing,
        ),
        (Phase::Starting { token }, Event::Refused) => fail(v, Try::Start(token), now),
        (Phase::Resting { token }, Event::Called) => start(v, token),
        (Phase::Resting { token }, Event::Tick) => {
            (Volume { phase: Phase::Releasing { token }, ..v }, Action::Release)
        },
        (Phase::Releasing { token }, Event::Released { ok: true }) => {
            (Volume { phase: Phase::Asleep { token }, failures: 0, ..v }, Action::Nothing)
        },
        (Phase::Releasing { token }, Event::Released { ok: false }) => {
            fail(v, Try::Release(token), now)
        },
        (Phase::Asleep { token }, Event::Called) => {
            (Volume { phase: Phase::Attaching { token }, ..v }, Action::Attach)
        },
        (Phase::Attaching { token }, Event::Attached { ok: true }) => start(v, token),
        (Phase::Attaching { token }, Event::Attached { ok: false }) => {
            fail(v, Try::Attach(token), now)
        },
        (Phase::Waiting { next: Try::Release(token), .. }, Event::Called) => start(v, token),
        (Phase::Waiting { due, next }, Event::Tick) if now >= due => match next {
            Try::Release(token) => {
                (Volume { phase: Phase::Releasing { token }, ..v }, Action::Release)
            },
            Try::Attach(token) => {
                (Volume { phase: Phase::Attaching { token }, ..v }, Action::Attach)
            },
            Try::Start(token) => start(v, token),
        },
        _ => (v, Action::Nothing),
    }
}

/// Liveness (rule 7), with a caller waiting. Every phase short of served has
/// an event that fairness owes it. `step`'s contract says that event lowers
/// [`rank`] and that nothing but a [`setback`] raises it, so once the setbacks
/// stop the volume is served after at most six of those events.
pub proof fn every_phase_short_of_awake_is_helped<T>(phase: Phase<T>)
    requires !(phase is Awake),
    ensures
        exists|event: Event<T>, now: u64| helps(phase, event, now),
        0 < rank(phase) <= 6,
{
    match phase {
        Phase::Stopping { .. } => {
            assert(helps(phase, Event::<T>::Stopped { end: End::Clean, token: None }, 0));
        },
        Phase::Resting { .. } | Phase::Asleep { .. } => {
            assert(helps(phase, Event::<T>::Called, 0));
        },
        Phase::Releasing { .. } => {
            assert(helps(phase, Event::<T>::Released { ok: true }, 0));
        },
        Phase::Attaching { .. } => {
            assert(helps(phase, Event::<T>::Attached { ok: true }, 0));
        },
        Phase::Starting { .. } => {
            assert(helps(phase, Event::<T>::Ready, 0));
        },
        Phase::Waiting { due, .. } => {
            assert(helps(phase, Event::<T>::Tick, due));
        },
        Phase::Awake { .. } => {},
    }
}

} // verus!
