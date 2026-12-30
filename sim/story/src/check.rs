//! The promises, each judged from the history alone.
//!
//! * `answered`: after everything heals, every call is answered.
//! * `read`: a read returns the newest write or one racing it.
//! * `durable`: as `read`, where the write that was passed over had its COMMIT answered.
//! * `locks`: two clients never hold conflicting locks.
//! * `once`: a call answered once is not done twice after a resend: a rename, unlink or create of a client's own name answers as
//!   the one execution does.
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

fn broke(rule: &str, kind: &str, text: String) -> Violation {
    Violation { rule: rule.into(), kind: kind.into(), text }
}

struct Call {
    client: u8,
    op: Op,
    asked: u64,
    /// `u64::MAX`: never answered, so it may take effect at any later time.
    done: u64,
    outcome: Option<Outcome>,
    resent: bool,
}

fn calls(history: &[Event]) -> BTreeMap<u64, Call> {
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
    kept(history)?;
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
/// after the return without writing it again, must be there.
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
    let promised = commit(w.1, back).is_none() && !lost && !again && commit(back, now).is_some();
    !promised
}

fn reads(history: &[Event], calls: &BTreeMap<u64, Call>) -> Result<(), Violation> {
    let mut writes: BTreeMap<(Object, u8), Vec<(u64, u64, u64, u64)>> = BTreeMap::new();
    let mut commits: BTreeMap<(u8, Object), Vec<u64>> = BTreeMap::new();
    for c in calls.values() {
        match (&c.op, &c.outcome) {
            (Op::Write { object, block, tag }, outcome) => {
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
            let committed = commits.get(&(client as u8, *object)).is_some_and(|at| at.iter().any(|a| *a > done && *a < c.asked));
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
            .filter(|u| u.client == c.client && u.asked >= c.done)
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
fn kept(history: &[Event]) -> Result<(), Violation> {
    let lease = history.iter().find_map(|e| match e {
        Event::Began { lease_s } => Some(u64::from(*lease_s) * 1_000_000),
        _ => None,
    });
    let Some(lease) = lease else { return Ok(()) };
    for e in history {
        let Event::Lost { client, object, status, at_us } = e else { continue };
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

fn refused(history: &[Event], calls: &BTreeMap<u64, Call>) -> Result<(), Violation> {
    for (id, c) in calls {
        let Some(Outcome::Status(status)) = c.outcome else { continue };
        if status == STALE && unread(history, c.asked, c.done) {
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

