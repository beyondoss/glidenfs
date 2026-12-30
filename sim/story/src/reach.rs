//! The situations where bugs have been, and in which of them a story really was, from its history alone. One that no story of a run was in
//! is a hole in the simulator, however green the run.

use crate::check::{self, object};
use crate::history::{Event, Object, Op, Outcome};
use std::collections::{BTreeMap, BTreeSet};

pub const SITUATIONS: [&str; 47] = [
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
    "a file's name taken away while another client has it open",
    "a file without a name read or written by its holder",
    "a file without a name kept over a restart",
    "a removed file made again while the old one is open",
    "a change value asked again after a write",
    "an open refused beside one that is alone",
    "one client's calls at once: a write and a close",
    "one client's calls at once: a read and a close",
    "one client's calls at once: two writes, or a write and a read",
    "a sequence id used again by another user",
    "a size asked of a file another has alone",
    "a size asked of a file another has alone, within a lease of a start",
];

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
    let unsaved = |at: u64| calls.values().filter(ok).any(|w| matches!(w.op, Op::Write { object, stable: false, .. } if w.done < at && !commits(w.client, *object, w.done, at)));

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
                    (Op::Open { file: f, .. }, Op::Open { file: g, .. }) if f == g => "two at once on a file: OPEN and OPEN",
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
    let mut has: BTreeMap<(u8, Object), (u8, u64, u64)> = BTreeMap::new();
    for e in history {
        if let Event::Named { client, id, object } = e
            && let Some(Call { op: Op::Open { file, .. }, done, .. }) = calls.get(id)
        {
            let until = calls.values().filter(|c| c.client == *client && *c.op == Op::Close { object: *object } && c.asked >= *done).map(|c| c.asked).min();
            has.insert((*client, *object), (*file, *done, until.unwrap_or(u64::MAX)));
        }
    }
    for r in calls.values().filter(ok) {
        let Op::Remove { file } = r.op else { continue };
        for ((client, object), (_, from, until)) in has.iter().filter(|(_, h)| h.0 == *file && h.1 < r.asked && h.2 > r.done) {
            if *client != r.client {
                out.insert("a file's name taken away while another client has it open");
            }
            if calls.values().any(|c| c.client == *client && c.asked > r.done && c.asked < *until && matches!(c.op, Op::Read { object: o, .. } | Op::Write { object: o, .. } if o == object)) {
                out.insert("a file without a name read or written by its holder");
            }
            if history.iter().any(|e| matches!(e, Event::Killed { at_us } | Event::Stopped { at_us, .. } if *at_us > r.done && at_us < until)) {
                out.insert("a file without a name kept over a restart");
            }
            if has.iter().any(|((_, o), h)| o != object && h.0 == *file && h.1 > *from && h.1 < *until) {
                out.insert("a removed file made again while the old one is open");
            }
        }
    }
    for (n, a) in all.iter().enumerate() {
        if matches!(a.op, Op::Reuse { .. }) {
            out.insert("a sequence id used again by another user");
        }
        for b in all[n + 1..].iter().take_while(|b| b.asked < a.done).filter(|b| b.client == a.client && object(b.op) == object(a.op)) {
            out.insert(match (a.op, b.op) {
                (Op::Write { .. }, Op::Close { .. }) => "one client's calls at once: a write and a close",
                (Op::Read { .. }, Op::Close { .. }) => "one client's calls at once: a read and a close",
                (Op::Write { .. }, Op::Write { .. } | Op::Read { .. }) => "one client's calls at once: two writes, or a write and a read",
                _ => continue,
            });
        }
    }
    for w in calls.values().filter(ok).filter(|w| matches!(w.op, Op::Write { .. })) {
        let look = |c: &&Call| matches!(c.op, Op::Look { .. }) && object(c.op) == object(w.op);
        if calls.values().filter(look).any(|c| c.done < w.asked) && calls.values().filter(look).any(|c| c.asked > w.done) {
            out.insert("a change value asked again after a write");
        }
    }
    let starts: Vec<u64> = history.iter().filter_map(|e| if let Event::Started { at_us } = e { Some(*at_us) } else { None }).collect();
    for o in check::opens(history, &check::calls(history)).iter().filter(|o| o.alone) {
        for c in calls.values().filter(|c| c.client != o.client && *c.op == Op::Resize { object: o.object } && c.asked > o.done && c.asked < o.until) {
            out.insert("a size asked of a file another has alone");
            if starts.iter().any(|s| *s > o.done && c.done > *s && c.asked < s + lease) {
                out.insert("a size asked of a file another has alone, within a lease of a start");
            }
        }
    }
    if calls.values().any(|c| matches!(c.op, Op::Open { .. }) && c.outcome == Some(&Outcome::Denied)) {
        out.insert("an open refused beside one that is alone");
    }
    debug_assert!(out.iter().all(|s| SITUATIONS.contains(s)));
    out
}
