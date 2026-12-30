//! The situations where bugs have been, and in which of them a story really was, from its history alone. One that no story of a run was in
//! is a hole in the simulator, however green the run.

use crate::history::{Event, Object, Op, Outcome};
use std::collections::{BTreeMap, BTreeSet};

pub const SITUATIONS: [&str; 35] = [
    "kill during a WRITE",
    "kill during a COMMIT",
    "kill during an OPEN",
    "kill during a LOCK",
    "kill during a CLOSE",
    "kill during a change of names",
    "kill during a leave",
    "stop during a call",
    "killed again within a lease of a start",
    "link broken during a call",
    "a call sent again in its session",
    "two at once on a file: OPEN and OPEN",
    "two at once on a file: OPEN and CLOSE",
    "two at once on a file: OPEN and a size",
    "two at once on a file: CLOSE and a size",
    "two at once on a file: LOCK and LOCK",
    "two at once on a file: LOCK and UNLOCK",
    "two at once on a file: WRITE and WRITE",
    "two at once on a file: WRITE and READ",
    "two at once on a file while another client is cut off past its lease",
    "two leave at once",
    "a leave beside another client's call",
    "a lock denied",
    "a lock taken after its holder was cut off",
    "a holder told that it lost a file",
    "a lock kept over a kill",
    "a lock kept over a stop",
    "a lock asked for within a lease of a start",
    "a write not yet committed over a kill",
    "a write not yet committed over a stop",
    "a file unreadable at a start while a client holds it",
    "back to a copy",
    "a write answered after the copy, and gone",
    "a commit after going back to a copy",
    "names changed after going back to a copy",
];

fn object(op: &Op) -> Option<Object> {
    match op {
        Op::Write { object, .. } | Op::Commit { object } | Op::Read { object, .. } | Op::Lock { object, .. } | Op::Unlock { object } | Op::Test { object } | Op::Close { object } | Op::Resize { object } => Some(*object),
        Op::Open { .. } | Op::Leave | Op::Make { .. } | Op::Rename { .. } | Op::Unlink { .. } => None,
    }
}

struct Call<'a> {
    client: u8,
    op: &'a Op,
    asked: u64,
    done: u64,
    outcome: Option<&'a Outcome>,
}

/// The situations of [`SITUATIONS`] that this history was in. An OPEN names a file and the other calls an object, which a history does not
/// tie together: an OPEN beside a CLOSE or a size counts whichever files they were of.
pub fn reach(history: &[Event]) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    let mut calls: BTreeMap<u64, Call> = BTreeMap::new();
    let mut lease = 0;
    for e in history {
        match e {
            Event::Began { lease_s } => lease = u64::from(*lease_s) * 1_000_000,
            Event::Asked { client, id, at_us, op } => {
                calls.insert(*id, Call { client: *client, op, asked: *at_us, done: u64::MAX, outcome: None });
            }
            Event::Answered { id, at_us, outcome, resent, .. } => {
                if let Some(c) = calls.get_mut(id) {
                    (c.done, c.outcome) = (*at_us, Some(outcome));
                }
                if *resent {
                    out.insert("a call sent again in its session");
                }
            }
            _ => {}
        }
    }
    let during = |at: u64| calls.values().filter(move |c| c.asked < at && c.done > at);
    let ok = |c: &&Call| c.outcome == Some(&Outcome::Ok);
    // A lock is held from its answer until an unlock, a close or a loss.
    let locks: Vec<(u8, Object, u64, u64)> = calls
        .values()
        .filter(ok)
        .filter_map(|c| match c.op {
            Op::Lock { object, .. } => Some((c.client, *object, c.done)),
            _ => None,
        })
        .map(|(client, object, from)| {
            let given = calls.values().filter(|u| u.client == client && u.asked >= from && matches!(u.op, Op::Unlock { object: o } | Op::Close { object: o } if *o == object)).map(|u| u.asked);
            let lost = history.iter().filter_map(|e| match e {
                Event::Lost { client: c, object: o, at_us, .. } if *c == client && *o == object && *at_us >= from => Some(*at_us),
                _ => None,
            });
            (client, object, from, given.chain(lost).min().unwrap_or(u64::MAX))
        })
        .collect();
    let commits = |client: u8, object: Object, from: u64, to: u64| calls.values().filter(ok).any(|c| c.client == client && *c.op == Op::Commit { object } && c.asked >= from && c.done <= to);
    let unsaved = |at: u64| calls.values().filter(ok).any(|w| matches!(w.op, Op::Write { object, .. } if w.done < at && !commits(w.client, *object, w.done, at)));

    let (mut started, mut copied, mut stopped) = (None, None, 0);
    for e in history {
        match e {
            Event::Killed { at_us } => {
                for c in during(*at_us) {
                    out.insert(match c.op {
                        Op::Write { .. } => "kill during a WRITE",
                        Op::Commit { .. } => "kill during a COMMIT",
                        Op::Open { .. } => "kill during an OPEN",
                        Op::Lock { .. } => "kill during a LOCK",
                        Op::Close { .. } => "kill during a CLOSE",
                        Op::Make { .. } | Op::Rename { .. } | Op::Unlink { .. } => "kill during a change of names",
                        Op::Leave => "kill during a leave",
                        _ => continue,
                    });
                }
                if started.is_some_and(|s| at_us - s < lease) {
                    out.insert("killed again within a lease of a start");
                }
                if locks.iter().any(|l| l.2 < *at_us && l.3 == u64::MAX) {
                    out.insert("a lock kept over a kill");
                }
                if unsaved(*at_us) {
                    out.insert("a write not yet committed over a kill");
                }
            }
            Event::Stopped { at_us, .. } => {
                stopped = *at_us;
                if during(*at_us).next().is_some() {
                    out.insert("stop during a call");
                }
                if locks.iter().any(|l| l.2 < *at_us && l.3 == u64::MAX) {
                    out.insert("a lock kept over a stop");
                }
                if unsaved(*at_us) {
                    out.insert("a write not yet committed over a stop");
                }
            }
            Event::Unreadable { .. } if locks.iter().any(|l| l.2 < stopped && l.3 > stopped) => {
                out.insert("a file unreadable at a start while a client holds it");
            }
            Event::Started { at_us } => started = Some(*at_us),
            Event::Link { state, at_us, .. } if state != "Healthy" && during(*at_us).next().is_some() => {
                out.insert("link broken during a call");
            }
            Event::Lost { client, object, at_us, .. } => {
                out.insert("a holder told that it lost a file");
                if locks.iter().any(|a| a.0 == *client && a.1 == *object && a.3 == *at_us && locks.iter().any(|b| b.0 != *client && b.1 == *object && b.2 > a.2 && b.2 < *at_us)) {
                    out.insert("a lock taken after its holder was cut off");
                }
            }
            Event::Copied { at_us } => copied = Some(*at_us),
            Event::Restored { at_us } => {
                out.insert("back to a copy");
                let from = copied.unwrap_or(0);
                if calls.values().filter(ok).any(|w| matches!(w.op, Op::Write { .. }) && w.asked > from && w.done < *at_us) {
                    out.insert("a write answered after the copy, and gone");
                }
                for c in calls.values().filter(|c| c.asked > *at_us) {
                    match c.op {
                        Op::Commit { .. } => out.insert("a commit after going back to a copy"),
                        Op::Make { .. } | Op::Rename { .. } | Op::Unlink { .. } => out.insert("names changed after going back to a copy"),
                        _ => false,
                    };
                }
            }
            _ => {}
        }
    }
    let all: Vec<&Call> = calls.values().collect();
    // From a lease after a client's link broke, until it healed.
    let mut lapsed: Vec<(u8, u64, u64)> = Vec::new();
    for e in history {
        if let Event::Link { client, state, at_us } = e {
            if let Some(open) = lapsed.iter_mut().find(|l| l.0 == *client && l.2 == u64::MAX) {
                open.2 = *at_us;
            }
            if state != "Healthy" {
                lapsed.push((*client, at_us + lease, u64::MAX));
            }
        }
    }
    for (n, a) in all.iter().enumerate() {
        if matches!(a.op, Op::Lock { .. }) {
            if a.outcome == Some(&Outcome::Denied) {
                out.insert("a lock denied");
            }
            if history.iter().any(|e| matches!(e, Event::Started { at_us } if *at_us < a.asked && a.asked - at_us < lease)) {
                out.insert("a lock asked for within a lease of a start");
            }
        }
        // Asked in order: whatever overlaps `a` and was asked later comes before the first that was asked after its answer.
        for b in all[n + 1..].iter().take_while(|b| b.asked < a.done).filter(|b| b.client != a.client) {
            if *a.op == Op::Leave || *b.op == Op::Leave {
                out.insert(if a.op == b.op { "two leave at once" } else { "a leave beside another client's call" });
            }
            let open = |c: &Call| matches!(c.op, Op::Open { .. });
            if !open(a) && !open(b) && object(a.op) != object(b.op) {
                continue;
            }
            if lapsed.iter().any(|l| l.0 != a.client && l.0 != b.client && l.1 < b.asked && b.asked < l.2) {
                out.insert("two at once on a file while another client is cut off past its lease");
            }
            for (x, y) in [(a.op, b.op), (b.op, a.op)] {
                out.insert(match (x, y) {
                    (Op::Open { file: f }, Op::Open { file: g }) if f == g => "two at once on a file: OPEN and OPEN",
                    (Op::Open { .. }, Op::Close { .. }) => "two at once on a file: OPEN and CLOSE",
                    (Op::Open { .. }, Op::Resize { .. }) => "two at once on a file: OPEN and a size",
                    (Op::Close { .. }, Op::Resize { .. }) => "two at once on a file: CLOSE and a size",
                    (Op::Lock { .. }, Op::Lock { .. }) => "two at once on a file: LOCK and LOCK",
                    (Op::Lock { .. }, Op::Unlock { .. }) => "two at once on a file: LOCK and UNLOCK",
                    (Op::Write { .. }, Op::Write { .. }) => "two at once on a file: WRITE and WRITE",
                    (Op::Write { .. }, Op::Read { .. }) => "two at once on a file: WRITE and READ",
                    _ => continue,
                });
            }
        }
    }
    debug_assert!(out.iter().all(|s| SITUATIONS.contains(s)));
    out
}
