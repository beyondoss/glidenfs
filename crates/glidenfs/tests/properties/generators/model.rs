//! Histories for the file model: two clients on one directory, three names.

use super::{Kind, Span, kind, span};
use hegel::TestCase;
use hegel::generators as gs;

/// The clients of a history.
pub(crate) const CLIENTS: usize = 2;
/// The names of a history, so that they collide often.
pub(crate) const NAMES: usize = 3;
/// File offsets and sizes stay below this, so files stay small.
pub(crate) const LIMIT: u32 = 200;

/// One step of a history. A step that picks an open names it by a number,
/// taken modulo the opens the model has that can take the step: a write picks
/// among the opens that allow writing. A step with no candidate is skipped,
/// never guessed at, so every step that runs has an outcome the RFC fixes.
#[derive(Clone, Debug)]
pub(crate) enum Step {
    /// OPEN with these share modes (RFC 8881 §18.16), creating the file or not.
    Open {
        client: usize,
        name: usize,
        create: bool,
        access: u32,
        deny: u32,
    },
    Close {
        pick: usize,
    },
    Write {
        pick: usize,
        offset: u32,
        len: u32,
        stable: u32,
    },
    Read {
        pick: usize,
        offset: u32,
        count: u32,
    },
    /// SETATTR of the size through the open's stateid (§18.30).
    Resize {
        pick: usize,
        size: u32,
    },
    Commit {
        pick: usize,
    },
    Rename {
        from: usize,
        to: usize,
    },
    Remove {
        name: usize,
    },
    Lock {
        pick: usize,
        kind: Kind,
        span: Span,
    },
    Unlock {
        pick: usize,
        span: Span,
    },
    /// DESTROY_SESSION then a new CREATE_SESSION for the same client.
    Resession {
        client: usize,
    },
}

#[hegel::composite]
pub(crate) fn step(tc: &TestCase) -> Step {
    let client = tc.draw(gs::integers::<usize>().max_value(CLIENTS - 1));
    let name = tc.draw(gs::integers::<usize>().max_value(NAMES - 1));
    let pick = tc.draw(gs::integers::<usize>().max_value(2 * NAMES));
    match tc.draw(gs::integers::<u8>().max_value(31)) {
        0..=5 => Step::Open {
            client,
            name,
            create: tc.draw(gs::weighted_booleans(0.7)),
            access: tc.draw(gs::integers::<u32>().min_value(1).max_value(3)),
            deny: if tc.draw(gs::weighted_booleans(0.65)) {
                0
            } else {
                tc.draw(gs::integers::<u32>().max_value(3))
            },
        },
        6 => Step::Close { pick },
        7..=10 => Step::Write {
            pick,
            offset: tc.draw(gs::integers::<u32>().max_value(LIMIT)),
            len: tc.draw(gs::integers::<u32>().max_value(40)),
            stable: tc.draw(gs::integers::<u32>().max_value(2)),
        },
        11 | 12 => Step::Read {
            pick,
            offset: tc.draw(gs::integers::<u32>().max_value(LIMIT)),
            count: tc.draw(gs::integers::<u32>().max_value(LIMIT)),
        },
        13 => Step::Resize {
            pick,
            size: tc.draw(gs::integers::<u32>().max_value(LIMIT)),
        },
        14 => Step::Commit { pick },
        15 | 16 => Step::Rename {
            from: name,
            to: tc.draw(gs::integers::<usize>().max_value(NAMES - 1)),
        },
        17 => Step::Remove { name },
        18..=26 => Step::Lock {
            pick,
            kind: tc.draw(kind()),
            span: tc.draw(span()),
        },
        27..=29 => Step::Unlock {
            pick,
            span: tc.draw(span()),
        },
        _ => Step::Resession { client },
    }
}

#[hegel::composite]
pub(crate) fn history(tc: &TestCase) -> Vec<Step> {
    tc.draw(gs::vecs(step()).min_size(6).max_size(60))
}

/// What tenant A can try on tenant B's listener with something A was given.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Probe {
    /// An operation on a file handle of A: its directory or a file it has open.
    Handle { file: bool, op: usize },
    /// A session id of A in an operation by B's client or in the
    /// session-management operations that name a session by its id.
    Session { op: usize },
}

/// One turn of a two-tenant history.
#[derive(Clone, Debug)]
pub(crate) enum Turn {
    /// A step of the tenant's own clients.
    Act { tenant: usize, step: Step },
    /// Tenant `from` tries its own ids on the other tenant's listener.
    Probe { from: usize, probe: Probe },
}

#[hegel::composite]
pub(crate) fn turn(tc: &TestCase) -> Turn {
    let tenant = tc.draw(gs::integers::<usize>().max_value(1));
    if tc.draw(gs::weighted_booleans(0.2)) {
        let probe = if tc.draw(gs::booleans()) {
            Probe::Handle {
                file: tc.draw(gs::booleans()),
                op: tc.draw(gs::integers::<usize>().max_value(3)),
            }
        } else {
            Probe::Session {
                op: tc.draw(gs::integers::<usize>().max_value(2)),
            }
        };
        Turn::Probe {
            from: tenant,
            probe,
        }
    } else {
        Turn::Act {
            tenant,
            step: tc.draw(step()),
        }
    }
}

#[hegel::composite]
pub(crate) fn tenant_history(tc: &TestCase) -> Vec<Turn> {
    tc.draw(gs::vecs(turn()).min_size(8).max_size(60))
}
