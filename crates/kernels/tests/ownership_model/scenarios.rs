//! One scenario per concern, each small enough to close.
use crate::world::{At, NOTHING, Scenario, Use};
use crate::{
    ALONE, CUT, DURABLE, FULL, HANDED, LOCAL, LOST, RETURNED, REVOKED, SERVED, STREAMED, TWO, check,
};

/// Two holders on nested folders and a plain client: reads, writes, a move,
/// messages in any order.
#[test]
fn sharing() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::D]],
        files: [&[At::G], &[At::F]],
        plain: &[Use::Write(At::G), Use::Move(At::D)],
        asked: 1,
        writes: 2,
        fsyncs: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, RETURNED, SERVED, STREAMED]);
}

/// Two holders on separate folders.
#[test]
fn neighbours() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        plain: &[Use::Write(At::G)],
        asked: 1,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED, TWO]);
}

/// Messages lost, repeated and late, then lease end.
#[test]
fn lossy() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 1,
        fsyncs: 1,
        ticks: 2,
        drops: 1,
        dups: 1,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, RETURNED, SERVED, CUT, LOST]);
}

/// A rename across the grant's edge behind unsent changes.
#[test]
fn borders() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Read(At::F)],
        asked: 1,
        writes: 3,
        borders: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED]);
}

/// The holder crashes with changes unsent.
#[test]
fn holder_crash() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        fsyncs: 1,
        crashes: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, RETURNED, SERVED]);
}

/// The server restarts with changes unsynced and a delegation unreclaimed.
#[test]
fn server_restart() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Delegate(At::F), Use::Write(At::F)],
        asked: 2,
        writes: 2,
        fsyncs: 1,
        restarts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED]);
}

/// Pauses with and without the announcement; the holder's clock misses the
/// time it was stopped.
#[test]
fn pauses() {
    let scenario = Scenario {
        asks: [&[At::F], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        ticks: 2,
        pauses: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, RETURNED, SERVED, CUT, LOST]);
}

/// A copy of a holder that owns and has unsent changes.
#[test]
fn copies() {
    let scenario = Scenario {
        asks: [&[At::F], &[At::F]],
        files: [&[At::F], &[At::F]],
        plain: &[Use::Read(At::F)],
        asked: 1,
        writes: 2,
        ticks: 2,
        copies: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED, LOST]);
}

/// A copy announced first: the original gives everything back, so what is
/// copied owns nothing.
#[test]
fn announced_copies() {
    let scenario = Scenario {
        asks: [&[At::F], &[At::F]],
        files: [&[At::F], &[At::F]],
        plain: &[Use::Read(At::F)],
        asked: 1,
        writes: 2,
        copies: 1,
        pauses: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED]);
}

/// A lock held by a holder that stops.
#[test]
fn locks() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Lock],
        asked: 2,
        ticks: 2,
        pauses: 1,
        locks: [2, 0],
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, REVOKED, ALONE, HANDED]);
}

/// Two programs that lock: one owns the folder, the other asks the server.
#[test]
fn lockers() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[At::F]],
        plain: &[Use::Lock],
        asked: 1,
        ticks: 2,
        locks: [1, 1],
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, ALONE, HANDED]);
}

/// A file with names in two folders, one holder over both and another over
/// one of them.
#[test]
fn names() {
    let scenario = Scenario {
        asks: [&[At::D, At::X], &[At::X]],
        files: [&[At::F, At::Link], &[At::Link]],
        plain: &[Use::Read(At::Link)],
        linked: true,
        asked: 2,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED]);
}

/// The sandbox dies with changes unsent; the platform may or may not say so.
#[test]
fn deaths() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        ticks: 2,
        deaths: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED, CUT]);
}

/// The same file, when the holders have only seen one of its names: neither
/// may answer for it.
#[test]
fn unseen_name() {
    let scenario = Scenario {
        asks: [&[At::D], &[At::X]],
        files: [&[At::F], &[At::Link]],
        plain: &[Use::Read(At::Link)],
        linked: true,
        unseen: true,
        asked: 1,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, TWO]);
}

/// Room for one holder's unsent changes, and a log that holds one.
#[test]
fn limits() {
    let scenario = Scenario {
        asks: [&[At::D], &[At::X]],
        files: [&[At::F], &[At::Link]],
        plain: &[Use::Write(At::F)],
        room: 1,
        cap: 1,
        asked: 1,
        writes: 2,
        fsyncs: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED, FULL]);
}
