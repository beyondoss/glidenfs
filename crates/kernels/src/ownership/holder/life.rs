//! What outlives what: the worker, the guest, a sleep, a copy and a loss.
#![allow(clippy::len_zero, reason = "Verus reads `len` directly")]
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::Held;
use super::grants::refused;
#[cfg(verus_keep_ghost)]
use super::log;
use super::log::{synced, truncate};
use super::{Holder, Tell, remap};
#[cfg(verus_keep_ghost)]
use super::{end, inv};
#[cfg(verus_keep_ghost)]
use super::{moved, same_crossings};
use crate::ownership::{Boot, Millis, Position};

verus! {

/// Only what was answered must survive the worker, and all of it was written.
pub(super) fn worker_restarted(h: Holder, now: Millis) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        result.keeps == h.keeps,
        result.losses == h.losses,
        inv(result),
        result.base == h.base,
        result.lost == h.lost,
        result.locks == h.locks,
        moved(h.crossings@, result.crossings@, h.written.0, None, h.written.0),
        result.grants@.len() == h.grants@.len(),
        forall|i: int|
            0 <= i < h.grants@.len() ==> #[trigger] result.grants@[i] == (Held {
                lent_at: if h.grants@[i].lent_at.0 < now.0 {
                    now
                } else {
                    h.grants@[i].lent_at
                },
                ..h.grants@[i]
            }),
        end(result) == h.written.0,
        result.entries@ == h.entries@.subrange(0, h.written.0 - h.base.0),
{
    let keep = h.written.0 - h.base.0;
    let end = h.written.0;
    let mut h = truncate(h, keep);
    // What was cut was never answered: no request waits for it.
    h.crossings = remap(h.crossings, end, None, end);
    // What the dead worker lent last is not kept: take it that all was.
    let ghost before = h.grants@;
    let ghost start = h;
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            inv(h),
            h == (Holder { grants: h.grants, ..start }),
            h.grants@.len() == before.len(),
            forall|k: int|
                0 <= k < i ==> #[trigger] h.grants@[k] == (Held {
                    lent_at: if before[k].lent_at.0 < now.0 {
                        now
                    } else {
                        before[k].lent_at
                    },
                    ..before[k]
                }),
            forall|k: int| i <= k < before.len() ==> #[trigger] h.grants@[k] == before[k],
        decreases h.grants.len() - i,
    {
        let ghost was = h.grants@;
        let mut grant = h.grants.remove(i);
        if grant.lent_at.0 < now.0 {
            grant.lent_at = now;
        }
        h.grants.insert(i, grant);
        assert(h.grants@ =~= was.update(i as int, grant));
        i += 1;
    }
    h
}

/// The guest died and booted again: its grants, locks, programs and requests
/// went with it, and its disk kept the log up to `kept`. The server says where
/// it got to.
pub(super) fn guest_restarted(h: Holder, kept: Position, boot: Boot, generation: u64) -> (result:
    Holder)
    requires
        inv(h),
    ensures
        result.keeps <= h.keeps,
        result.losses == h.losses,
        inv(result),
        result.base == h.base,
        !result.lost,
        result.grants@.len() == 0,
        result.locks@.len() == 0,
        result.crossings@.len() == 0,
        result.entries@.len() <= h.entries@.len(),
        result.entries@ == h.entries@.subrange(0, result.entries@.len() as int),
        result.carried.0 == end(result),
{
    let have = h.entries.len() as u64;
    let past = kept.0.saturating_sub(h.base.0);
    let keep = if past < have { past } else { have };
    let mut h = truncate(h, keep);
    h.grants = Vec::new();
    h.locks = Vec::new();
    h.crossings = Vec::new();
    h.lost = false;
    h.boot = boot;
    h.generation = generation;
    h.until = Millis(0);
    h.since = Millis(0);
    h.wanted = Position(0);
    h.synced_at = Millis(0);
    h.applied = h.base;
    h.written = Position(h.base.0 + h.entries.len() as u64);
    h.carried = h.written;
    h.rejoining = true;
    h
}

/// The server takes this boot and holds `upto` durably. Positions up to there
/// are taken, whatever the guest's disk kept.
pub(super) fn rejoined(h: Holder, boot: Boot, upto: Position, now: Millis) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        result.keeps == h.keeps,
        result.losses == h.losses,
        inv(result),
        result.lost == h.lost,
        result.locks == h.locks,
        result.crossings == h.crossings,
        result.grants == h.grants,
        result.base != h.base ==> result.base == upto && upto.0 > h.base.0,
{
    if !h.rejoining || boot.0 != h.boot.0 {
        return h;
    }
    let mut h = if upto.0 >= h.base.0 && upto.0 - h.base.0 > h.entries.len() as u64 {
        let mut h = h;
        h.entries = VecDeque::new();
        h.bytes = 0;
        h.base = upto;
        h.applied = upto;
        h.written = upto;
        h
    } else {
        synced(h, upto, now)
    };
    h.rejoining = false;
    h
}

/// A log nobody else has a part of starts again from nothing; the next grant
/// says where.
fn fresh(h: Holder) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.keeps == h.keeps,
        result.losses == h.losses,
        inv(result),
        result.base.0 == 0,
        result.entries@.len() == 0,
        result.grants == h.grants,
        result.locks == h.locks,
        moved(
            h.crossings@,
            result.crossings@,
            if h.base.0 < u64::MAX { h.base.0 } else { (u64::MAX - 1) as u64 },
            Some(0),
            u64::MAX,
        ),
        result.lost == h.lost,
        result.carried.0 == 0,
{
    let mut h = h;
    let covered = if h.base.0 < u64::MAX { h.base.0 } else { u64::MAX - 1 };
    h.crossings = remap(h.crossings, covered, Some(0), u64::MAX);
    h.entries = VecDeque::new();
    h.bytes = 0;
    h.base = Position(0);
    h.applied = Position(0);
    h.written = Position(0);
    h.wanted = Position(0);
    h.carried = Position(0);
    h.rejoining = false;
    assert(log::total(h.entries@) == 0);
    h
}

/// The server holds nothing for this owner: what the guest kept cannot be
/// sent.
pub(super) fn unknown(h: Holder) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        result.0.carried == h.carried || result.0.carried.0 == 0,
        result.0.keeps <= h.keeps,
        !h.lost && result.0.lost ==> moved(h.crossings@, result.0.crossings@, h.base.0, None, u64::MAX),
        !h.lost && result.0.lost && h.losses < u64::MAX ==> result.0.losses > h.losses,
        result.0.losses >= h.losses,
        inv(result.0),
        h.lost ==> result.0.lost && result.0.base == h.base,
        result.0.base != h.base ==> h.entries@.len() == 0 && result.0.base.0 == 0,
        result.0.locks == h.locks,
        same_crossings(h.crossings@, result.0.crossings@),
{
    // It never had anything there to lose.
    if !h.rejoining && h.entries.len() == 0 && h.grants.len() == 0 && h.locks.len() == 0 {
        return (h, Tell::Done);
    }
    // Whatever it was granted is gone with the rest.
    let mut h = refused(h);
    h.rejoining = false;
    if h.entries.len() > 0 {
        return (h, Tell::NewOwner);
    }
    if h.lost {
        return (h, Tell::Done);
    }
    (fresh(h), Tell::NewOwner)
}

/// The platform says what this is. The one that slept keeps what it has and
/// renews before it answers alone: the server says if any of it has gone. A
/// copy owns nothing, and takes a new owner id.
pub(super) fn woke(h: Holder, copy: bool, generation: u64) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        result.0.carried == h.carried || result.0.carried.0 == 0,
        result.0.keeps <= h.keeps,
        !h.lost && result.0.lost ==> moved(h.crossings@, result.0.crossings@, h.base.0, None, u64::MAX),
        !h.lost && result.0.lost && h.losses < u64::MAX ==> result.0.losses > h.losses,
        result.0.losses >= h.losses,
        inv(result.0),
        h.lost ==> result.0.lost && result.0.base == h.base,
        result.0.base != h.base ==> h.entries@.len() == 0 && result.0.base.0 == 0,
        same_crossings(h.crossings@, result.0.crossings@),
        !copy ==> result.1 is Done && result.0 == (Holder {
            generation,
            until: Millis(0),
            ..h
        }),
        copy ==> result.1 is NewOwner && result.0.grants@.len() == 0 && result.0.locks@.len() == 0,
{
    let mut h = h;
    h.generation = generation;
    h.until = Millis(0);
    if !copy {
        return (h, Tell::Done);
    }
    let mut h = refused(h);
    h.locks = Vec::new();
    if !h.lost {
        h = fresh(h);
    }
    (h, Tell::NewOwner)
}

/// The platform's word after a resume. "The one that slept" is said about one
/// restore, by the counter's value `at` which the sayer read, and cannot be said
/// without it.
#[derive(Clone, Copy, Debug)]
pub enum Woken {
    Same { at: u64 },
    Copy,
}

/// Whether the word counts at the generation `now`. Of any restore but its own
/// "the one that slept" says nothing: a machine copied before it took the word
/// inherits it. "A copy" claims nothing and always counts.
pub fn word_stands(word: Woken, now: u64) -> (result: bool)
    ensures
        result <==> (word matches Woken::Same { at } ==> at == now),
{
    match word {
        Woken::Same { at } => at == now,
        Woken::Copy => true,
    }
}

/// Start again after a loss, once no program can be using what was lost.
pub(super) fn cleared(h: Holder) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        result.0.carried == h.carried || result.0.carried.0 == 0,
        result.0.keeps <= h.keeps,
        result.0.losses == h.losses,
        inv(result.0),
        same_crossings(h.crossings@, result.0.crossings@),
        !h.lost ==> result.0 == h && result.1 is Done,
        h.lost ==> moved(
            h.crossings@,
            result.0.crossings@,
            if h.base.0 < u64::MAX { h.base.0 } else { (u64::MAX - 1) as u64 },
            Some(0),
            u64::MAX,
        ),
        h.lost ==> !result.0.lost && result.0.base.0 == 0 && result.1 is NewOwner,
{
    if !h.lost {
        return (h, Tell::Done);
    }
    let mut h = fresh(h);
    h.locks = Vec::new();
    h.lost = false;
    (h, Tell::NewOwner)
}

}
