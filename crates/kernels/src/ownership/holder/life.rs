//! What outlives what: the worker, the guest, a sleep, a copy and a loss.
#![allow(clippy::len_zero, reason = "Verus reads `len` directly")]
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use vstd::prelude::*;

use super::grants::refused;
#[cfg(verus_keep_ghost)]
use super::log;
use super::log::{synced, truncate};
use super::{Holder, Tell};
#[cfg(verus_keep_ghost)]
use super::{end, inv};

verus! {

/// Only what was answered must survive the worker, and all of it was written.
pub(super) fn worker_restarted(h: Holder) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        result.lost == h.lost,
        result.locks == h.locks,
        result.grants == h.grants,
        end(result) == h.written,
        result.entries@ == h.entries@.subrange(0, h.written - h.base),
{
    let keep = h.written - h.base;
    truncate(h, keep)
}

/// The guest died and booted again: its grants, locks and programs went with
/// it, and its disk kept the log up to `kept`. The server says where it got to.
pub(super) fn guest_restarted(h: Holder, kept: u64, boot: u64, generation: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        !result.lost,
        result.grants@.len() == 0,
        result.locks@.len() == 0,
        result.entries@.len() <= h.entries@.len(),
        result.entries@ == h.entries@.subrange(0, result.entries@.len() as int),
{
    let have = h.entries.len() as u64;
    let past = kept.saturating_sub(h.base);
    let keep = if past < have { past } else { have };
    let mut h = truncate(h, keep);
    h.grants = Vec::new();
    h.locks = Vec::new();
    h.lost = false;
    h.boot = boot;
    h.generation = generation;
    h.until = 0;
    h.since = 0;
    h.wanted = 0;
    h.synced_at = 0;
    h.applied = h.base;
    h.written = h.base + h.entries.len() as u64;
    h.rejoining = true;
    h
}

/// The server takes this boot and holds `upto` durably. Positions up to there
/// are taken, whatever the guest's disk kept.
pub(super) fn rejoined(h: Holder, boot: u64, upto: u64, now: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.lost == h.lost,
        result.locks == h.locks,
        result.grants == h.grants,
        result.base != h.base ==> result.base == upto && upto > h.base,
{
    if !h.rejoining || boot != h.boot {
        return h;
    }
    let mut h = if upto >= h.base && upto - h.base > h.entries.len() as u64 {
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
        inv(result),
        result.base == 0,
        result.entries@.len() == 0,
        result.grants == h.grants,
        result.locks == h.locks,
        result.lost == h.lost,
{
    let mut h = h;
    h.entries = VecDeque::new();
    h.bytes = 0;
    h.base = 0;
    h.applied = 0;
    h.written = 0;
    h.wanted = 0;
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
        inv(result.0),
        h.lost ==> result.0.lost && result.0.base == h.base,
        result.0.base != h.base ==> h.entries@.len() == 0 && result.0.base == 0,
        result.0.locks == h.locks,
{
    if !h.rejoining {
        return (h, Tell::Done);
    }
    if h.entries.len() > 0 {
        let mut h = refused(h);
        h.rejoining = false;
        return (h, Tell::NewOwner);
    }
    if h.lost {
        return (h, Tell::Done);
    }
    (fresh(h), Tell::NewOwner)
}

/// The platform says what this is. The one that slept keeps what it has only
/// if it slept clean; anything else owns nothing, and takes a new owner id.
pub(super) fn woke(h: Holder, copy: bool, generation: u64) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        inv(result.0),
        h.lost ==> result.0.lost && result.0.base == h.base,
        result.0.base != h.base ==> h.entries@.len() == 0 && result.0.base == 0,
        !copy && h.grants@.len() == 0 && h.locks@.len() == 0 && h.entries@.len() == 0 ==> result.1 is Done
            && result.0.base == h.base,
        result.1 is Done || result.0.grants@.len() == 0 && result.0.locks@.len() == 0,
        // A copy, or one that did not sleep clean, is not who it was.
        copy || h.grants@.len() > 0 || h.locks@.len() > 0 || h.entries@.len() > 0
            ==> result.1 is NewOwner,
{
    let mut h = h;
    h.generation = generation;
    h.until = 0;
    if !copy && h.grants.len() == 0 && h.locks.len() == 0 && h.entries.len() == 0 {
        return (h, Tell::Done);
    }
    let mut h = refused(h);
    h.locks = Vec::new();
    if !h.lost {
        h = fresh(h);
    }
    (h, Tell::NewOwner)
}

/// The lease ran out: the server may have given everything to others.
pub(super) fn expired(h: Holder, at: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        inv(result),
        result.base == h.base,
        result.grants@.len() == 0,
        result.locks == h.locks,
        h.lost ==> result.lost,
{
    let mut h = refused(h);
    h.since = at.saturating_add(1);
    h
}

/// Start again after a loss, once no program can be using what was lost.
pub(super) fn cleared(h: Holder) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        inv(result.0),
        !h.lost ==> result.0 == h && result.1 is Done,
        h.lost ==> !result.0.lost && result.0.base == 0 && result.1 is NewOwner,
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
