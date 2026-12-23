//! The holder's log: how many bytes it holds, and dropping what the server has
//! made durable.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use vstd::prelude::*;

use super::Holder;

verus! {

/// The bytes of `entries`.
pub open spec fn total(entries: Seq<super::Entry>) -> int
    decreases entries.len(),
{
    if entries.len() == 0 {
        0
    } else {
        entries[0].bytes + total(entries.subrange(1, entries.len() as int))
    }
}

pub(super) proof fn split(entries: Seq<super::Entry>, k: int)
    requires
        0 <= k <= entries.len(),
    ensures
        total(entries) == total(entries.subrange(0, k)) + total(entries.subrange(k, entries.len() as int)),
        total(entries) >= 0,
    decreases entries.len(),
{
    let len = entries.len() as int;
    if len == 0 {
        assert(entries.subrange(0, k) =~= entries);
        assert(entries.subrange(k, len) =~= entries);
    } else {
        let rest = entries.subrange(1, len);
        if k == 0 {
            split(rest, 0);
            assert(entries.subrange(0, k).len() == 0);
            assert(entries.subrange(k, len) =~= entries);
        } else {
            split(rest, k - 1);
            let head = entries.subrange(0, k);
            assert(head.subrange(1, k) =~= rest.subrange(0, k - 1));
            assert(entries.subrange(k, len) =~= rest.subrange(k - 1, len - 1));
        }
    }
}

#[allow(clippy::cast_possible_truncation)] // At most the log's length.
/// The server holds `upto` changes durably, and has applied no more.
pub(super) fn synced(h: Holder, upto: u64) -> (result: Holder)
    requires
        super::inv(h),
    ensures
        super::inv(result),
        result.lost == h.lost,
        result.grants == h.grants,
        result.locks == h.locks,
        result.base == if h.base <= upto <= super::end(h) { upto as int } else { h.base as int },
        h.base <= upto <= super::end(h) ==> result.entries@ == h.entries@.subrange(
            upto - h.base,
            h.entries@.len() as int,
        ),
{
    let mut h = h;
    let end = super::log_end(&h);
    if upto < h.base {
        // Older than what is known: send again from `base`, which is safe.
        h.applied = h.base;
        return h;
    }
    if upto > end {
        return h;
    }
    let durable = (upto - h.base) as usize;
    let ghost all = h.entries@;
    let mut bytes = h.bytes;
    let mut i: usize = 0;
    assert(all.subrange(0, all.len() as int) =~= all);
    while i < durable
        invariant
            i <= durable <= h.entries.len(),
            h.entries@ == all,
            bytes == total(all.subrange(i as int, all.len() as int)),
        decreases durable - i,
    {
        let ghost rest = all.subrange(i as int, all.len() as int);
        proof {
            assert(rest.subrange(1, rest.len() as int) =~= all.subrange(i + 1, all.len() as int));
            split(rest.subrange(1, rest.len() as int), 0);
        }
        bytes -= h.entries[i].bytes;
        i += 1;
    }
    // One move of what is left, however many are dropped.
    h.entries = h.entries.split_off(durable);
    h.bytes = bytes;
    h.base = upto;
    h.applied = upto;
    if h.journaled < upto {
        h.journaled = upto;
    }
    h
}

}
