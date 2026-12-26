//! When a holder says `known`: up to where the server may forget the ids its
//! creates are told apart by (audit 13 L13-1, C13-1, N13-1).
//!
//! A create is forgettable once it is durable and every call composed before
//! the sender saw that is answered. Calls composed since name it by its handle
//! ([`named_by_handle`](super::named_by_handle)), so no entry that is still to
//! be sent, and no entry the server refuses, holds it back. A call dropped with
//! its connection counts as answered: once HELLO came on the next, the server
//! runs none of it that had not yet taken the log, asking about the connection
//! again under that lock.
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::due::{Due, SYNC_MS, later, sync_at};
#[cfg(verus_keep_ghost)]
use super::{Holder, inv};
use crate::ownership::Position;
#[cfg(verus_keep_ghost)]
use crate::ownership::told_no_more_of;

verus! {

/// What [`may_forget`] decides.
pub open spec fn forgettable(upto: Position, base: Position, mark: Option<u64>, oldest: Option<u64>) -> bool {
    upto.0 <= base.0 && mark is Some && (oldest matches Some(o) ==> o > mark->0)
}

/// Whether `known` may move up to `upto`. `mark`: how many calls had been
/// composed when the sender first saw `upto` durable. `oldest`: the number of
/// the oldest call still unanswered that names objects.
pub fn may_forget(upto: Position, base: Position, mark: Option<u64>, oldest: Option<u64>) -> (result: bool)
    ensures
        result == forgettable(upto, base, mark, oldest),
{
    let Some(mark) = mark else {
        return false;
    };
    let answered = match oldest {
        Some(oldest) => oldest > mark,
        None => true,
    };
    upto.0 <= base.0 && answered
}

/// What [`owes_known`] decides.
pub open spec fn owed_known(known: Position, said: Position, base: Position, applied: Position) -> bool {
    known.0 > said.0 && applied.0 <= base.0
}

/// Whether a SYNC is sent for `known` alone: the server has not answered one
/// that said it, and nothing that has run waits to be made durable, so no
/// other SYNC is coming.
pub fn owes_known(known: Position, said: Position, base: Position, applied: Position) -> (result: bool)
    ensures
        result == owed_known(known, said, base, applied),
{
    known.0 > said.0 && applied.0 <= base.0
}

/// Where one create the server has run stands on its way to being forgotten.
// Used only by spec and proof code, which a build without Verus erases.
#[allow(dead_code)]
pub ghost struct Freeing {
    /// Where the create is in the log.
    pub create: u64,
    /// The holder's durable position.
    pub base: u64,
    /// The sender has seen it durable and counted the calls before.
    pub marked: bool,
    /// Calls composed before the mark and not yet answered.
    pub before: nat,
    /// The holder's `known`.
    pub known: u64,
    /// The highest `known` the server has taken.
    pub said: u64,
}

/// The next of the log's own steps. None of them is about another log, or
/// about an entry after the create: a refused one changes nothing here.
pub open spec fn frees_step(f: Freeing) -> Freeing {
    if f.said >= f.create {
        f
    } else if f.known >= f.create {
        Freeing { said: f.known, ..f }
    } else if f.base < f.create {
        Freeing { base: (f.base + 1) as u64, ..f }
    } else if !f.marked {
        Freeing { marked: true, ..f }
    } else if f.before > 0 {
        Freeing { before: (f.before - 1) as nat, ..f }
    } else {
        Freeing { known: f.create, ..f }
    }
}

/// The most steps left.
pub open spec fn frees_rank(f: Freeing) -> nat {
    if f.said >= f.create {
        0
    } else if f.known >= f.create {
        1
    } else {
        (2 + f.before + (if f.marked {
            0int
        } else {
            1int
        }) + (if f.base < f.create {
            f.create - f.base
        } else {
            0int
        })) as nat
    }
}

/// Liveness. Every step of [`frees_step`] comes nearer, and at the end the
/// server has forgotten the create. So a log told DELAY gets under its budget
/// by itself: it has at least one create the server ran
/// ([`may_tell`](crate::ownership::may_tell) refuses no log below its sure
/// share), and this frees it in at most [`frees_rank`] steps.
///
/// Fairness axioms: the sender takes its turns, and the server answers every
/// call, a SYNC once all up to it has run. [`a_step_is_always_due`] says each
/// step is one the holder takes.
pub proof fn a_log_frees_what_it_made(f: Freeing)
    ensures
        frees_rank(f) > 0 ==> frees_rank(frees_step(f)) < frees_rank(f),
        frees_rank(f) == 0 <==> told_no_more_of(f.create, f.said),
{
}

/// The steps of [`frees_step`] the holder starts are due.
pub proof fn a_step_is_always_due(h: Holder, create: Position, now: int, known: Position, said: Position)
    requires
        inv(h),
        create.0 <= h.applied.0,
        now >= later(h.synced_at.0, SYNC_MS),
    ensures
        // Not durable yet: a SYNC is due, and it moves `base` up.
        h.base.0 < create.0 ==> (sync_at(h, now) matches Some(Due::Sync { upto, .. }) && upto.0
            > h.base.0),
        // Durable, and the older calls answered: `known` takes it.
        create.0 <= h.base.0 ==> forgettable(create, h.base, Some(0u64), None),
        // Taken, and not yet said: a SYNC is due for it, or one is due anyway.
        known.0 > said.0 ==> owed_known(known, said, h.base, h.applied) || sync_at(h, now) is Some,
{
}

}
