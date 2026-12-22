//! When the supervisor starts, stops and gives up on one export's server
//! process. One value per export; [`step`] is the only transition. The caller
//! owns the processes and clocks: it reports what happened and does what the
//! returned [`Action`] says.
//!
//! What Verus holds it to, with no bound on the history:
//! * a process is started only when none is alive, no shutdown was asked and
//!   no revocation is waiting to be made durable;
//! * consecutive unstable exits end in [`Phase::GaveUp`];
//! * a due restart happens at the next tick, and a child that ignores a
//!   termination request is killed.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// Milliseconds a child must stay ready for its exit to start a new count.
pub const STABLE_MS: u64 = 30_000;
/// Milliseconds without a heartbeat after which a ready child is hung.
pub const HANG_MS: u64 = 30_000;
/// Milliseconds a child has to drain after a termination request.
pub const DRAIN_MS: u64 = 30_000;
/// The longest wait before a restart.
pub const MAX_DELAY_MS: u64 = 30_000;
/// Restarts in a row before giving up on an export that has served.
pub const RESTARTS: u32 = 10;
/// The same for an export that was never ready: a bad volume or key.
pub const START_RESTARTS: u32 = 5;

/// Where one export's process is.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Phase {
    /// No process; one is started once the clock reaches `due`.
    Waiting { due: u64 },
    /// A process that has not said it is ready.
    Starting,
    /// A ready process, with when it became ready and last beat.
    Serving { since: u64, beat: u64 },
    /// Asked to drain; killed once the clock reaches `deadline`.
    Draining { deadline: u64 },
    /// Killed, not yet reaped.
    Killing,
    /// No process, and the supervisor is writing the revocation marker.
    /// `gave_up` when the export was already abandoned.
    Persisting { gave_up: bool },
    /// Abandoned: no process is ever started again.
    GaveUp,
    /// Shut down.
    Stopped,
}

/// One export under supervision.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Export {
    pub phase: Phase,
    /// Unstable exits in a row.
    pub failures: u32,
    /// Some process of this export has been ready.
    pub served: bool,
    /// A revocation was asked for and is not yet known to be durable.
    pub revoking: bool,
    /// Shutdown was asked for.
    pub stopping: bool,
}

/// What happened.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Event {
    /// Time passed.
    Tick,
    /// The process said it is ready.
    Ready,
    /// The process sent a heartbeat.
    Beat,
    /// The process was reaped.
    Exited,
    /// The controller revoked the export.
    Revoke,
    /// The process acknowledged the revocation as durable.
    Revoked,
    /// The supervisor's own marker write ended.
    Persisted { durable: bool },
    /// The supervisor is shutting down.
    Stop,
}

/// What the supervisor must do now.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Action {
    Nothing,
    /// Start a process.
    Spawn,
    /// Ask the process to drain and exit.
    Terminate,
    /// Kill the process.
    Kill,
    /// Write the revocation marker, off the supervisor's loop.
    Persist,
    /// Close the listener and report the export down.
    GiveUp,
    /// Tell the controller how the supervisor's own marker write ended.
    Answer { revoked: bool },
}

pub open spec fn alive(phase: Phase) -> bool {
    phase is Starting || phase is Serving || phase is Draining || phase is Killing
}

pub open spec fn limit(served: bool) -> u32 {
    if served { RESTARTS } else { START_RESTARTS }
}

/// What every reachable export satisfies.
pub open spec fn inv(e: Export) -> bool {
    &&& e.failures <= RESTARTS + 1
    // A revocation in flight is never left behind a restart timer or a stop.
    &&& (e.phase is Waiting ==> !e.revoking && !e.stopping)
    &&& (e.phase is Persisting ==> e.revoking)
    &&& (e.phase is Stopped ==> e.stopping)
}

/// A new export, started at the first tick.
pub fn new() -> (e: Export)
    ensures inv(e), e.phase == (Phase::Waiting { due: 0 }),
{
    Export {
        phase: Phase::Waiting { due: 0 },
        failures: 0,
        served: false,
        revoking: false,
        stopping: false,
    }
}

/// The wait before restart number `failures`: none after the first exit, then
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

/// The export after its process is gone for `failures` unstable exits.
fn restart(e: Export, failures: u32, now: u64) -> (out: (Export, Action))
    requires inv(e), !e.revoking, !e.stopping, failures <= RESTARTS + 1,
    ensures
        inv(out.0),
        out.0.failures == failures,
        out.0.served == e.served,
        !out.0.revoking && !out.0.stopping,
        over_limit(failures, e.served) ==> out.0.phase is GaveUp && out.1 is GiveUp,
        !over_limit(failures, e.served) ==> out.0.phase is Waiting && out.1 is Nothing,
{
    #[cfg(feature = "mut_supervise_never_gives_up")]
    let gives_up = false;
    #[cfg(not(feature = "mut_supervise_never_gives_up"))]
    let gives_up = failures > if e.served { RESTARTS } else { START_RESTARTS };
    if gives_up {
        (Export { phase: Phase::GaveUp, failures, ..e }, Action::GiveUp)
    } else {
        let due = after(now, delay_ms(failures));
        (Export { phase: Phase::Waiting { due }, failures, ..e }, Action::Nothing)
    }
}

pub open spec fn over_limit(failures: u32, served: bool) -> bool {
    failures > limit(served)
}

/// The count an exit at `now` leaves.
pub open spec fn counted(e: Export, now: u64) -> u32 {
    match e.phase {
        Phase::Serving { since, .. } if now >= since && now - since >= STABLE_MS => 1,
        _ => if e.failures <= RESTARTS { (e.failures + 1) as u32 } else { e.failures },
    }
}

fn exited(e: Export, now: u64) -> (out: (Export, Action))
    requires inv(e), alive(e.phase),
    ensures
        inv(out.0),
        !alive(out.0.phase),
        out.0.failures == counted(e, now),
        out.0.stopping == e.stopping,
        out.0.served == e.served,
        !(out.1 is Spawn),
        e.revoking ==>
            out.1 is Persist && out.0.phase is Persisting && out.0.revoking,
        !e.revoking && e.stopping ==> out.0.phase is Stopped,
        !e.revoking && !e.stopping && over_limit(counted(e, now), e.served) ==>
            out.0.phase is GaveUp,
        !e.revoking && !e.stopping && !over_limit(counted(e, now), e.served) ==>
            out.0.phase is Waiting,
{
    let failures = match e.phase {
        Phase::Serving { since, .. } if now >= since && now - since >= STABLE_MS => 1,
        _ => if e.failures <= RESTARTS { e.failures + 1 } else { e.failures },
    };
    #[cfg(feature = "mut_supervise_reopens_revoked")]
    let revoking = false;
    #[cfg(not(feature = "mut_supervise_reopens_revoked"))]
    let revoking = e.revoking;
    if revoking {
        // The dead process may not have written the marker: nothing starts
        // until the supervisor has.
        (
            Export { phase: Phase::Persisting { gave_up: false }, failures, ..e },
            Action::Persist,
        )
    } else if e.stopping {
        (Export { phase: Phase::Stopped, failures, revoking, ..e }, Action::Nothing)
    } else {
        restart(Export { revoking, ..e }, failures, now)
    }
}

/// The one transition.
pub fn step(e: Export, event: Event, now: u64) -> (out: (Export, Action))
    requires inv(e),
    ensures
        inv(out.0),
        // Never two processes, never one during shutdown or an unfinished
        // revocation.
        out.1 is Spawn ==>
            e.phase is Waiting && !e.stopping && !e.revoking && out.0.phase is Starting,
        // A process is left behind only by reaping it.
        alive(e.phase) && !(event is Exited) ==> alive(out.0.phase),
        !alive(e.phase) && alive(out.0.phase) ==> out.1 is Spawn,
        // Abandoned and shut down are final.
        e.phase is GaveUp && !(event is Revoke) ==> out.0.phase is GaveUp,
        e.phase is Stopped ==> !alive(out.0.phase),
        // A revocation is dropped only once the marker is known durable.
        e.revoking && !out.0.revoking ==>
            event is Revoked || event == (Event::Persisted { durable: true }),
        // A failed marker write abandons the export.
        e.phase is Persisting && event == (Event::Persisted { durable: false })
            ==> out.0.phase is GaveUp,
        // Exits: an unstable one is counted, and past the limit ends it.
        alive(e.phase) && event is Exited ==> out.0.failures == counted(e, now),
        alive(e.phase) && event is Exited && !e.revoking && !e.stopping
            && over_limit(counted(e, now), e.served) ==> out.0.phase is GaveUp,
        // Liveness: a due restart happens, and a deadline is enforced.
        event is Tick && (e.phase matches Phase::Waiting { due } && now >= due)
            ==> out.1 is Spawn,
        event is Tick && (e.phase matches Phase::Draining { deadline } && now >= deadline)
            ==> out.1 is Kill,
        event is Tick && (e.phase matches Phase::Serving { beat, .. }
            && now >= beat && now - beat >= HANG_MS) ==> out.1 is Kill,
        // Shutdown reaches every phase.
        event is Stop ==> out.0.stopping,
        out.0.stopping == (e.stopping || event is Stop),
        event is Stop && !e.stopping && (e.phase is Starting || e.phase is Serving)
            ==> out.1 is Terminate && out.0.phase is Draining,
        event is Stop && e.phase is Waiting ==> out.0.phase is Stopped,
{
    match (event, e.phase) {
        (Event::Tick, Phase::Waiting { due }) if now >= due => {
            (Export { phase: Phase::Starting, ..e }, Action::Spawn)
        },
        (Event::Tick, Phase::Serving { beat, .. }) if now >= beat && now - beat >= HANG_MS => {
            (Export { phase: Phase::Killing, ..e }, Action::Kill)
        },
        (Event::Tick, Phase::Draining { deadline }) if now >= deadline => {
            (Export { phase: Phase::Killing, ..e }, Action::Kill)
        },
        (Event::Ready, Phase::Starting) => (
            Export { phase: Phase::Serving { since: now, beat: now }, served: true, ..e },
            Action::Nothing,
        ),
        (Event::Beat, Phase::Serving { since, .. }) => (
            Export { phase: Phase::Serving { since, beat: now }, ..e },
            Action::Nothing,
        ),
        (Event::Exited, Phase::Starting)
        | (Event::Exited, Phase::Serving { .. })
        | (Event::Exited, Phase::Draining { .. })
        | (Event::Exited, Phase::Killing) => exited(e, now),
        (Event::Revoke, Phase::Waiting { .. }) => (
            Export { phase: Phase::Persisting { gave_up: false }, revoking: true, ..e },
            Action::Persist,
        ),
        (Event::Revoke, Phase::GaveUp) => (
            Export { phase: Phase::Persisting { gave_up: true }, revoking: true, ..e },
            Action::Persist,
        ),
        // A live process is told by the caller; the flag covers its death.
        (Event::Revoke, Phase::Starting)
        | (Event::Revoke, Phase::Serving { .. })
        | (Event::Revoke, Phase::Draining { .. })
        | (Event::Revoke, Phase::Killing) => (Export { revoking: true, ..e }, Action::Nothing),
        (Event::Revoked, Phase::Starting)
        | (Event::Revoked, Phase::Serving { .. })
        | (Event::Revoked, Phase::Draining { .. })
        | (Event::Revoked, Phase::Killing) => (Export { revoking: false, ..e }, Action::Nothing),
        (Event::Persisted { durable: false }, Phase::Persisting { .. }) => (
            Export { phase: Phase::GaveUp, ..e },
            Action::Answer { revoked: false },
        ),
        (Event::Persisted { durable: true }, Phase::Persisting { gave_up }) => {
            let phase = if gave_up {
                Phase::GaveUp
            } else if e.stopping {
                Phase::Stopped
            } else {
                // The replacement reads the marker and admits nothing.
                Phase::Waiting { due: after(now, delay_ms(e.failures)) }
            };
            (Export { phase, revoking: false, ..e }, Action::Answer { revoked: true })
        },
        (Event::Stop, Phase::Waiting { .. }) => {
            #[cfg(feature = "mut_supervise_restarts_in_shutdown")]
            return (Export { stopping: true, ..e }, Action::Nothing);
            #[cfg(not(feature = "mut_supervise_restarts_in_shutdown"))]
            (Export { phase: Phase::Stopped, stopping: true, ..e }, Action::Nothing)
        },
        (Event::Stop, Phase::Starting) | (Event::Stop, Phase::Serving { .. }) => (
            Export {
                phase: Phase::Draining { deadline: after(now, DRAIN_MS) },
                stopping: true,
                ..e
            },
            Action::Terminate,
        ),
        (Event::Stop, _) => (Export { stopping: true, ..e }, Action::Nothing),
        _ => (e, Action::Nothing),
    }
}

/// Liveness (a crash loop ends): each unstable exit raises the count until it
/// passes the limit, so at most `limit + 1` of them are restarted from any
/// state. The ranking is `limit + 1 - failures`.
pub proof fn unstable_exits_rank_down(e: Export, now: u64)
    requires inv(e), e.failures <= limit(e.served),
        !(e.phase matches Phase::Serving { since, .. } && now >= since && now - since >= STABLE_MS),
    ensures
        counted(e, now) == e.failures + 1,
        limit(e.served) + 1 - counted(e, now) < limit(e.served) + 1 - e.failures,
{
}

} // verus!
