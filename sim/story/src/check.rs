//! The promises, each judged from the history alone.
//!
//! * `answered`: after everything heals, every call is answered.
//! * `read`: a read returns the newest write or one racing it.
//! * `durable`: as `read`, where the write that was passed over had its COMMIT answered.
//! * `locks`: two clients never hold conflicting locks.
//! * `once`: a call answered once is not done twice after a resend: a rename, unlink or create of a client's own name answers as
//!   the one execution does.
//! * `change`: a file's change value never goes back, and a write moves it.
//! * `shares`: nobody has a file open beside a client that opened it alone.
//! * `gone`: a file without a name stays for whoever has it open, and leaves with the last of them.
//! * `refused`: no call is refused that nothing in the story gives a reason to refuse.

use crate::history::{Event, Object, Op, Outcome};
use std::collections::BTreeMap;

/// `rule` and `kind` are the key shrinking preserves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    pub rule: String,
    pub kind: String,
    pub text: String,
}

/// NFS4ERR_STALE.
const STALE: u32 = 70;

pub(crate) fn broke(rule: &str, kind: &str, text: String) -> Violation {
    Violation { rule: rule.into(), kind: kind.into(), text }
}

pub(crate) struct Call {
    client: u8,
    op: Op,
    asked: u64,
    /// `u64::MAX`: never answered, so it may take effect at any later time.
    done: u64,
    outcome: Option<Outcome>,
    resent: bool,
}

pub(crate) fn calls(history: &[Event]) -> BTreeMap<u64, Call> {
    let mut out = BTreeMap::new();
    for e in history {
        match e {
            Event::Asked { client, id, at_us, op } => {
                out.insert(*id, Call { client: *client, op: op.clone(), asked: *at_us, done: u64::MAX, outcome: None, resent: false });
            }
            Event::Answered { id, at_us, outcome, resent, .. } => {
                if let Some(c) = out.get_mut(id) {
                    (c.done, c.outcome, c.resent) = (*at_us, Some(outcome.clone()), *resent);
                }
            }
            _ => {}
        }
    }
    out
}

pub fn judge(history: &[Event]) -> Result<(), Violation> {
    let calls = calls(history);
    answered(history)?;
    reads(history, &calls)?;
    locks(history, &calls)?;
    kept(history, &calls)?;
    changes(history, &calls)?;
    directory(history, &calls)?;
    let opens = opens(history, &calls);
    shares(history, &calls, &opens)?;
    gone_files(history, &calls, &opens)?;
    refused(history, &calls)
}

fn answered(history: &[Event]) -> Result<(), Violation> {
    for e in history {
        if let Event::Unanswered { client, id, why, .. } = e {
            return Err(broke("answered", "gave-up", format!("client {client}, call {id}: {why}")));
        }
    }
    match history.last() {
        Some(Event::End { .. }) => Ok(()),
        _ => Err(broke("answered", "no-end", "the story did not end".into())),
    }
}

/// Whether the write `w` (asked, done, tag, client) may be gone at `now`, for the volume went back to a copy taken before it was answered.
/// Its client can know: the next COMMIT has another verifier, and it writes again. So a write that its client had not committed, and commits
/// after the return without writing it again, must be there. One answered as stable was committed then.
fn gone(history: &[Event], calls: &BTreeMap<u64, Call>, object: Object, w: &(u64, u64, u64, u64), now: u64) -> bool {
    let mut copied = None;
    let mut back = None;
    for e in history {
        match e {
            Event::Copied { at_us } => copied = Some(*at_us),
            Event::Restored { at_us } if *at_us < now && *at_us > w.1 && copied.is_some_and(|c| c < w.1) => back = back.or(Some(*at_us)),
            _ => {}
        }
    }
    let Some(back) = back else { return false };
    let mine = |c: &&Call| u64::from(c.client) == w.3 && c.outcome == Some(Outcome::Ok);
    let commit = |from: u64, to: u64| calls.values().filter(mine).filter(|c| c.op == Op::Commit { object } && c.asked >= from && c.done < to).map(|c| c.done).min();
    let lost = history.iter().any(|e| matches!(e, Event::Lost { client, object: o, at_us, .. } if u64::from(*client) == w.3 && *o == object && *at_us > w.1));
    let again = calls.values().any(|c| c.asked > back && matches!(c.op, Op::Write { tag, .. } if tag == w.2));
    let stable = calls.values().any(|c| c.done == w.1 && matches!(c.op, Op::Write { tag, stable: true, .. } if tag == w.2));
    let promised = !stable && commit(w.1, back).is_none() && !lost && !again && commit(back, now).is_some();
    !promised
}

fn reads(history: &[Event], calls: &BTreeMap<u64, Call>) -> Result<(), Violation> {
    let mut writes: BTreeMap<(Object, u8), Vec<(u64, u64, u64, u64)>> = BTreeMap::new();
    let mut commits: BTreeMap<(u8, Object), Vec<u64>> = BTreeMap::new();
    for c in calls.values() {
        match (&c.op, &c.outcome) {
            (Op::Write { object, block, tag, .. }, outcome) => {
                // One not answered as done may still have run, a lost reply before a lost session: it may be read, and passes over nothing.
                let done = if *outcome == Some(Outcome::Ok) { c.done } else { u64::MAX };
                writes.entry((*object, *block)).or_default().push((c.asked, done, *tag, u64::from(c.client)));
            }
            (Op::Commit { object }, Some(Outcome::Ok)) => commits.entry((c.client, *object)).or_default().push(c.asked),
            _ => {}
        }
    }
    for (id, c) in calls {
        let (Op::Read { object, block }, Some(Outcome::Value(seen))) = (&c.op, &c.outcome) else { continue };
        let of = writes.get(&(*object, *block)).map_or(&[][..], Vec::as_slice);
        // A write is passed over once another began after it ended and ended before this read began.
        // One the volume went back behind passes over nothing.
        let stands = |n: &(u64, u64, u64, u64)| n.1 < c.asked && !gone(history, calls, *object, n, c.done);
        let passed = |w: &(u64, u64, u64, u64)| of.iter().find(|n| n.0 > w.1 && stands(n));
        let newer: Option<(u64, u64)> = if *seen == 0 {
            of.iter().find(|w| stands(w)).map(|w| (w.2, w.3))
        } else {
            let tagged: Vec<_> = of.iter().filter(|w| w.2 == *seen).collect();
            // A file whose name was gone comes back from a copy as another file, with what was in the first.
            let other = tagged.is_empty() && writes.values().flatten().any(|w| w.2 == *seen);
            if other && history.iter().any(|e| matches!(e, Event::Restored { at_us } if *at_us < c.done)) {
                continue;
            }
            if tagged.is_empty() || tagged.iter().all(|w| w.0 > c.done) {
                return Err(broke("read", "made-up", format!("call {id} read {seen:#x} of file {object} block {block}, which no write had sent")));
            }
            // Legal if any sending of the tag stands.
            if tagged.iter().any(|w| passed(w).is_none() && w.0 <= c.done) {
                None
            } else {
                tagged.iter().find_map(|w| passed(w)).map(|n| (n.2, n.3))
            }
        };
        if let Some((tag, client)) = newer {
            let done = of.iter().filter(|w| w.2 == tag).map(|w| w.1).min().unwrap_or(u64::MAX);
            let stable = calls.values().any(|c| c.done == done && matches!(c.op, Op::Write { tag: t, stable: true, .. } if t == tag));
            let committed = stable || commits.get(&(client as u8, *object)).is_some_and(|at| at.iter().any(|a| *a > done && *a < c.asked));
            let (rule, kind) = if committed { ("durable", "committed-write-gone") } else { ("read", "stale") };
            return Err(broke(rule, kind, format!("call {id} read {seen:#x} of file {object} block {block} after {tag:#x} was answered")));
        }
    }
    Ok(())
}

/// The ranges a lock step takes: 0 and 1 are apart, 2 covers both.
fn overlap(a: u8, b: u8) -> bool {
    a == b || a == 2 || b == 2
}

/// A client holds a lock from the answer that granted it until it asks to unlock or close, or is told it lost it. A server may take
/// the lock of a client it has not heard from, so two holds conflict only where the first client later shows it still holds its
/// lock: a TEST_STATEID that answers OK, asked after the second was granted.
fn locks(history: &[Event], calls: &BTreeMap<u64, Call>) -> Result<(), Violation> {
    struct Hold {
        client: u8,
        object: Object,
        range: u8,
        exclusive: bool,
        from: u64,
        /// The client's own end of it: an unlock or close asked, or the loss told.
        until: u64,
    }
    let mut holds: Vec<Hold> = Vec::new();
    for c in calls.values() {
        let (Op::Lock { object, range, exclusive }, Some(Outcome::Ok)) = (&c.op, &c.outcome) else { continue };
        let released = calls
            .values()
            .filter(|u| u.client == c.client && u.asked >= c.asked)
            .filter(|u| matches!(&u.op, Op::Unlock { object: o } | Op::Close { object: o } if o == object))
            .map(|u| u.asked);
        let lost = history.iter().filter_map(|e| match e {
            Event::Lost { client, object: o, at_us, .. } if *client == c.client && o == object && *at_us >= c.done => Some(*at_us),
            _ => None,
        });
        let until = released.chain(lost).min().unwrap_or(u64::MAX);
        holds.push(Hold { client: c.client, object: *object, range: *range, exclusive: *exclusive, from: c.done, until });
    }
    for a in &holds {
        for b in &holds {
            if a.client == b.client || a.object != b.object || !(a.exclusive || b.exclusive) || !overlap(a.range, b.range) || b.from <= a.from {
                continue;
            }
            let proof = calls.values().find(|t| {
                t.client == a.client
                    && t.op == Op::Test { object: a.object }
                    && t.outcome == Some(Outcome::Ok)
                    && t.asked > b.from
                    && t.done < a.until.min(b.until)
            });
            // Its program thinks it still has the lock, and a write it sends after the other was granted is taken.
            // It was sent as late as its last sending. Whether the other still has its lock does not matter: what it did under it may be written over.
            let sent = |id: u64, asked: u64| history.iter().filter_map(|e| match e {
                Event::Sent { id: of, at_us, .. } if *of == id => Some(*at_us),
                _ => None,
            }).max().unwrap_or(asked);
            let wrote = calls.iter().find(|(id, w)| {
                w.client == a.client
                    && matches!(&w.op, Op::Write { object, .. } if *object == a.object)
                    && w.outcome == Some(Outcome::Ok)
                    && w.asked >= a.from
                    && sent(**id, w.asked) > b.from
                    && w.done < a.until
            }).map(|(_, w)| w);
            if let Some(w) = wrote {
                return Err(broke("locks", "write-under-a-lost-lock", format!("client {} was granted file {} at {} us; client {} still wrote to it at {} under the lock it had", b.client, a.object, b.from, a.client, w.asked)));
            }
            if let Some(t) = proof {
                return Err(broke(
                    "locks",
                    "two-holders",
                    format!("clients {} and {} both held file {}: {} granted at {} us, {} still held it at {}", a.client, b.client, a.object, b.client, b.from, a.client, t.asked),
                ));
            }
        }
    }
    Ok(())
}

/// Whether a file was unreadable to the server at some time in `from..=to`: what it could not read then, it could not give. An answer may
/// be on its way for a little after.
fn unread(history: &[Event], from: u64, to: u64) -> bool {
    let mut since = None;
    history.iter().any(|e| match e {
        Event::Unreadable { at_us } => {
            since = Some(*at_us);
            false
        }
        Event::Readable { at_us } => since.take().is_some_and(|s| s <= to && from <= at_us + 200_000),
        _ => false,
    })
}

/// A client the server can hear keeps what it holds, over every restart: only a client cut off for a good part of a lease, or a volume that
/// went back to a copy, is a reason to lose it.
fn kept(history: &[Event], calls: &BTreeMap<u64, Call>) -> Result<(), Violation> {
    let lease = history.iter().find_map(|e| match e {
        Event::Began { lease_s } => Some(u64::from(*lease_s) * 1_000_000),
        _ => None,
    });
    let Some(lease) = lease else { return Ok(()) };
    for e in history {
        let Event::Lost { client, object, status, at_us } = e else { continue };
        // Of a file with no name only the open keeps it, and a restart ends that.
        if nameless(history, calls, *object, *at_us) && restarted(history, 0, *at_us) {
            continue;
        }
        let (mut cut, mut since, mut restored) = (0, None, false);
        for f in history {
            match f {
                Event::Link { client: c, state, at_us: at } if c == client && at <= at_us => {
                    cut += since.take().map_or(0, |s| at - s);
                    since = (state != "Healthy").then_some(*at);
                }
                Event::Restored { at_us: at } if at <= at_us => restored = true,
                _ => {}
            }
        }
        cut += since.map_or(0, |s| at_us - s);
        if !restored && !(*status == STALE && unread(history, *at_us, *at_us)) && cut < lease / 3 {
            return Err(broke("locks", "lost-for-nothing", format!("client {client} was told at {at_us} us that it no longer holds file {object} (status {status}), and was cut off for {cut} us of a lease of {lease}")));
        }
    }
    Ok(())
}

pub(crate) fn object(op: &Op) -> Option<Object> {
    match op {
        Op::Write { object, .. } | Op::Commit { object } | Op::Read { object, .. } | Op::Lock { object, .. } | Op::Unlock { object } | Op::Test { object }
        | Op::Close { object } | Op::Resize { object } | Op::Look { object } | Op::Reuse { object } => Some(*object),
        Op::Open { .. } | Op::Leave | Op::Make { .. } | Op::Rename { .. } | Op::Unlink { .. } | Op::Remove { .. } => None,
    }
}

/// Whether the name of `object` may have been taken away before `at`.
fn nameless(history: &[Event], calls: &BTreeMap<u64, Call>, object: Object, at: u64) -> bool {
    history.iter().any(|e| match e {
        Event::Named { id, object: o, .. } if *o == object => {
            let Some(Call { op: Op::Open { file, .. }, .. }) = calls.get(id) else { return false };
            calls.values().any(|r| r.op == Op::Remove { file: *file } && r.asked < at && r.outcome != Some(Outcome::Denied))
        }
        _ => false,
    })
}

/// Whether the server ended, or began, in `from..=to`.
fn restarted(history: &[Event], from: u64, to: u64) -> bool {
    history.iter().any(|e| matches!(e, Event::Killed { at_us } | Event::Stopped { at_us, .. } | Event::Started { at_us } if (from..=to).contains(at_us)))
}

/// Of the first change value a later one: no lower, and another if a write came between.
fn changes(history: &[Event], calls: &BTreeMap<u64, Call>) -> Result<(), Violation> {
    let looks: Vec<(Object, u64, u64, u64)> = calls.values().filter_map(|c| match (&c.op, &c.outcome) {
        (Op::Look { object }, Some(Outcome::Value(v))) => Some((*object, c.asked, c.done, *v)),
        _ => None,
    }).collect();
    for a in &looks {
        for b in looks.iter().filter(|b| b.0 == a.0 && b.1 > a.2) {
            let back = history.iter().any(|e| matches!(e, Event::Restored { at_us } if (a.1..b.2).contains(at_us)));
            if b.3 < a.3 && !back {
                return Err(broke("change", "went-back", format!("file {} had change value {:#x} at {} us and {:#x} at {}", a.0, a.3, a.2, b.3, b.1)));
            }
            let wrote = calls.values().any(|w| matches!(w.op, Op::Write { object, .. } if object == a.0) && w.outcome == Some(Outcome::Ok) && w.asked > a.2 && w.done < b.1);
            if b.3 == a.3 && wrote {
                return Err(broke("change", "unmoved", format!("file {} had change value {:#x} at {} us, was written, and had it still at {}", a.0, a.3, a.2, b.1)));
            }
        }
    }
    Ok(())
}

/// Every change of the shared directory moves its change value, and no two are told of the same step of it (RFC 8881 §3.3.3): a client takes
/// `after` for what its own call left, and would otherwise keep names that another changed.
fn directory(history: &[Event], calls: &BTreeMap<u64, Call>) -> Result<(), Violation> {
    let moves: Vec<(u64, &Call, u64, u64)> = history.iter().filter_map(|e| match e {
        Event::Moved { id, before, after, .. } => Some((*id, calls.get(id)?, *before, *after)),
        _ => None,
    }).collect();
    for (id, c, before, after) in &moves {
        // An OPEN of a file that was there changes no name.
        if before == after && !matches!(c.op, Op::Open { .. }) || after < before {
            return Err(broke("change", "directory-unmoved", format!("call {id} {:?} changed the directory from {before:#x} to {after:#x}", c.op)));
        }
    }
    let moved: Vec<_> = moves.iter().filter(|m| m.2 != m.3).collect();
    for (n, a) in moved.iter().enumerate() {
        for b in moved[n + 1..].iter().filter(|b| b.0 != a.0) {
            let (from, to) = (a.1.asked.min(b.1.asked), a.1.done.max(b.1.done));
            if history.iter().any(|e| matches!(e, Event::Restored { at_us } if (from..=to).contains(at_us))) {
                continue;
            }
            if a.2 < b.3 && b.2 < a.3 {
                return Err(broke("change", "directory-shared", format!("call {} moved the directory from {:#x} to {:#x}, and call {} from {:#x} to {:#x}", a.0, a.2, a.3, b.0, b.2, b.3)));
            }
            let (first, then) = if a.1.done < b.1.asked { (a, b) } else if b.1.done < a.1.asked { (b, a) } else { continue };
            if then.2 < first.3 {
                return Err(broke("change", "directory-went-back", format!("call {} left the directory at {:#x}, and call {} after it began at {:#x}", first.0, first.3, then.0, then.2)));
            }
        }
    }
    Ok(())
}

/// One client's open of a file: from when it was asked, and answered, until the client itself ended it or was told it is lost.
pub(crate) struct Opened {
    pub(crate) client: u8,
    pub(crate) object: Object,
    pub(crate) alone: bool,
    pub(crate) asked: u64,
    pub(crate) done: u64,
    /// Until its CLOSE was asked, or the loss told.
    pub(crate) until: u64,
    /// When its CLOSE was answered.
    pub(crate) closed: Option<u64>,
}

pub(crate) fn opens(history: &[Event], calls: &BTreeMap<u64, Call>) -> Vec<Opened> {
    history.iter().filter_map(|e| {
        let Event::Named { client, id, object } = e else { return None };
        let c = calls.get(id)?;
        let close = calls.values().filter(|u| u.client == *client && u.op == Op::Close { object: *object } && u.asked >= c.done).min_by_key(|u| u.asked);
        let lost = history.iter().filter_map(|e| match e {
            Event::Lost { client: l, object: o, at_us, .. } if l == client && o == object && *at_us >= c.done => Some(*at_us),
            _ => None,
        }).min().unwrap_or(u64::MAX);
        Some(Opened {
            client: *client,
            object: *object,
            alone: matches!(c.op, Op::Open { alone: true, .. }),
            asked: c.asked,
            done: c.done,
            until: close.map_or(u64::MAX, |u| u.asked).min(lost),
            closed: close.filter(|u| u.outcome == Some(Outcome::Ok) && u.asked < lost).map(|u| u.done),
        })
    }).collect()
}

fn shares(history: &[Event], calls: &BTreeMap<u64, Call>, opens: &[Opened]) -> Result<(), Violation> {
    // The size is set with the anonymous stateid, which is refused beside an open that denies writing, over a restart too.
    for (id, c) in calls {
        let (Op::Resize { object }, Some(Outcome::Ok)) = (&c.op, &c.outcome) else { continue };
        for o in opens.iter().filter(|o| o.alone && o.object == *object && o.client != c.client && c.asked > o.done && c.done < o.until) {
            let heard = !history.iter().any(|e| matches!(e, Event::Link { client, at_us, .. } if *client == o.client && *at_us < c.done));
            let back = history.iter().any(|e| matches!(e, Event::Restored { at_us } if *at_us < c.done));
            if heard && !back {
                return Err(broke("shares", "size-beside-alone", format!("call {id} of client {} set the size of file {object} at {} us beside client {}, which had it open alone since {}", c.client, c.done, o.client, o.done)));
            }
        }
    }
    for a in opens {
        for b in opens.iter().filter(|b| b.client != a.client && b.object == a.object && (a.alone || b.alone) && b.asked > a.done && b.done < a.until) {
            // What a client that was cut off had may be given away.
            let heard = !history.iter().any(|e| matches!(e, Event::Link { client, at_us, .. } if *client == a.client && *at_us < b.done));
            let back = history.iter().any(|e| matches!(e, Event::Restored { at_us } if *at_us < b.done));
            if heard && !back {
                return Err(broke("shares", "two-openers", format!("client {} opened file {} at {} us beside client {}, which had it open since {}{}", b.client, a.object, b.done, a.client, a.done, if a.alone { " alone" } else { "" })));
            }
        }
    }
    Ok(())
}

fn gone_files(history: &[Event], calls: &BTreeMap<u64, Call>, opens: &[Opened]) -> Result<(), Violation> {
    for (id, c) in calls {
        let Some(object) = object(&c.op) else { continue };
        let of = || opens.iter().filter(|o| o.object == object);
        if c.outcome == Some(Outcome::Status(STALE)) && nameless(history, calls, object, c.done) {
            if let Some(o) = of().find(|o| o.client == c.client && o.done <= c.asked && c.done <= o.until && !restarted(history, o.asked, c.done) && !cut(history, o.client, o.asked, c.done)) {
                return Err(broke("gone", "taken-from-its-holder", format!("call {id} of client {} {:?} was answered {STALE}, and it had the file open since {}", c.client, c.op, o.done)));
            }
        }
        // Answered as if it were there, after its name went and then the last who had it open.
        let there = matches!((&c.op, &c.outcome), (Op::Look { .. }, Some(Outcome::Value(_))) | (Op::Resize { .. }, Some(Outcome::Ok)));
        let removed = history.iter().filter_map(|e| match e {
            Event::Named { id, object: o, .. } if *o == object => calls.get(id),
            _ => None,
        }).all(|n| {
            let Op::Open { file, .. } = n.op else { return false };
            // Its name can only be this file's if it was opened by that name, and is gone if a REMOVE after that found one.
            calls.values().any(|r| r.op == Op::Remove { file } && r.outcome == Some(Outcome::Ok) && r.asked > n.done && r.done < c.asked)
        });
        let back = history.iter().any(|e| matches!(e, Event::Restored { at_us } if *at_us < c.done));
        if there && removed && !back && of().next().is_some() && of().all(|o| o.closed.is_some_and(|at| at < c.asked)) {
            return Err(broke("gone", "still-there", format!("call {id} of client {} {:?} was answered, after the file's name and every open of it were gone", c.client, c.op)));
        }
    }
    Ok(())
}

/// Whether the client's link was touched in `from..=to`.
fn cut(history: &[Event], client: u8, from: u64, to: u64) -> bool {
    history.iter().any(|e| matches!(e, Event::Link { client: c, at_us, .. } if *c == client && (from..=to).contains(at_us)))
}

fn refused(history: &[Event], calls: &BTreeMap<u64, Call>) -> Result<(), Violation> {
    for (id, c) in calls {
        let Some(Outcome::Status(status)) = c.outcome else { continue };
        if status == STALE && unread(history, c.asked, c.done) {
            continue;
        }
        // So it is with one whose name was taken away; `gone_files` judges those who had it open.
        let taken = match &c.op {
            Op::Open { file, by_handle: true, .. } => calls.values().any(|r| r.op == Op::Remove { file: *file } && r.asked < c.done),
            op => object(op).is_some_and(|o| nameless(history, calls, o, c.done)),
        };
        if status == STALE && taken {
            continue;
        }
        // A file made after the copy is not there once the volume went back.
        if status == STALE && history.iter().any(|e| matches!(e, Event::Restored { at_us } if *at_us < c.done)) {
            continue;
        }
        let rule = if matches!(c.op, Op::Make { .. } | Op::Rename { .. } | Op::Unlink { .. }) { "once" } else { "refused" };
        let what = format!("{:?}", c.op);
        let kind = format!("{}-{status}", what.split([' ', '{']).next().unwrap_or("op"));
        return Err(broke(rule, &kind, format!("call {id} of client {} {:?} was answered {status}{}", c.client, c.op, if c.resent { " after a resend" } else { "" })));
    }
    Ok(())
}

