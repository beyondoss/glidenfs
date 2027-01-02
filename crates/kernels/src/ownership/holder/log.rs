//! The holder's log: how many bytes it holds, and dropping what the server has
//! made durable.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::collections::VecDeque;
use vstd::prelude::*;

use super::{Entry, Holder};
use crate::ownership::room::Disk;
#[cfg(verus_keep_ghost)]
use crate::ownership::room::capped;
use crate::ownership::{GrantId, Millis, Position};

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

/// Adding an entry adds its bytes.
pub(super) proof fn pushed(entries: Seq<super::Entry>, entry: super::Entry)
    ensures
        total(entries.push(entry)) == total(entries) + entry.bytes,
{
    let after = entries.push(entry);
    let len = entries.len() as int;
    split(after, len);
    assert(after.subrange(0, len) =~= entries);
    let tail = after.subrange(len, len + 1);
    assert(tail =~= seq![entry]);
    assert(tail.subrange(1, 1).len() == 0);
    assert(total(tail.subrange(1, 1)) == 0);
}

/// How many of `entries` keep a deleted file.
pub open spec fn keeping(entries: Seq<Entry>) -> int
    decreases entries.len(),
{
    if entries.len() == 0 {
        0
    } else {
        keeping(entries.drop_last()) + if entries.last().keeps {
            1int
        } else {
            0int
        }
    }
}

/// [`keeping`] the entries from `from` on.
pub(super) fn kept_from(entries: &VecDeque<Entry>, from: usize) -> (result: u64)
    requires
        from <= entries@.len(),
    ensures
        result == keeping(entries@.subrange(from as int, entries@.len() as int)),
{
    let mut i = from;
    let mut n: u64 = 0;
    assert(entries@.subrange(from as int, from as int).len() == 0);
    while i < entries.len()
        invariant
            from <= i <= entries@.len(),
            n == keeping(entries@.subrange(from as int, i as int)),
            n <= i - from,
        decreases entries@.len() - i,
    {
        assert(entries@.subrange(from as int, i + 1).drop_last() =~= entries@.subrange(
            from as int,
            i as int,
        ));
        if entries[i].keeps {
            n += 1;
        }
        i += 1;
    }
    n
}

/// The blocks and inodes the `entries` made under `number` take.
pub open spec fn owed(entries: Seq<Entry>, number: GrantId) -> (int, int)
    decreases entries.len(),
{
    if entries.len() == 0 {
        (0, 0)
    } else {
        let before = owed(entries.drop_last(), number);
        if entries.last().number == number {
            (before.0 + entries.last().takes.blocks, before.1 + entries.last().takes.inodes)
        } else {
            before
        }
    }
}

/// [`owed`] by the entries from `from` on.
pub(super) fn owed_from(entries: &VecDeque<Entry>, from: usize, number: GrantId) -> (result: Disk)
    requires
        from <= entries@.len(),
    ensures
        result.blocks == capped(owed(entries@.subrange(from as int, entries@.len() as int), number).0),
        result.inodes == capped(owed(entries@.subrange(from as int, entries@.len() as int), number).1),
{
    let mut sum = Disk { blocks: 0, inodes: 0 };
    let mut i = from;
    assert(entries@.subrange(from as int, from as int).len() == 0);
    while i < entries.len()
        invariant
            from <= i <= entries@.len(),
            sum.blocks == capped(owed(entries@.subrange(from as int, i as int), number).0),
            sum.inodes == capped(owed(entries@.subrange(from as int, i as int), number).1),
            owed(entries@.subrange(from as int, i as int), number).0 >= 0,
            owed(entries@.subrange(from as int, i as int), number).1 >= 0,
        decreases entries@.len() - i,
    {
        assert(entries@.subrange(from as int, i + 1).drop_last() =~= entries@.subrange(
            from as int,
            i as int,
        ));
        let entry = entries[i];
        if entry.number.0 == number.0 {
            sum = Disk {
                blocks: sum.blocks.saturating_add(entry.takes.blocks),
                inodes: sum.inodes.saturating_add(entry.takes.inodes),
            };
        }
        i += 1;
    }
    sum
}

/// Some change in the log was made under `number`, or to a file that may also
/// be named under it.
pub open spec fn has_unsent(entries: Seq<Entry>, number: GrantId) -> bool {
    exists|i: int|
        0 <= i < entries.len() && ((#[trigger] entries[i]).number == number || entries[i].linked)
}

/// Whether [`has_unsent`].
pub(super) fn unsent(entries: &VecDeque<Entry>, number: GrantId) -> (result: bool)
    ensures
        result == has_unsent(entries@, number),
{
    let mut i: usize = 0;
    while i < entries.len()
        invariant
            i <= entries.len(),
            forall|j: int|
                0 <= j < i ==> (#[trigger] entries@[j]).number != number && !entries@[j].linked,
        decreases entries.len() - i,
    {
        if entries[i].number.0 == number.0 || entries[i].linked {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether any change in the log was made under `number`.
pub(super) fn numbered_in(entries: &VecDeque<Entry>, number: GrantId) -> bool {
    let mut i: usize = 0;
    while i < entries.len()
        decreases entries.len() - i,
    {
        if entries[i].number.0 == number.0 {
            return true;
        }
        i += 1;
    }
    false
}

/// Keep the first `keep` entries.
pub(super) fn truncate(h: Holder, keep: u64) -> (result: Holder)
    requires
        super::inv(h),
        keep <= h.entries@.len(),
    ensures
        result.entries@ == h.entries@.subrange(0, keep as int),
        result.bytes == total(result.entries@),
        result == (Holder {
            entries: result.entries,
            bytes: result.bytes,
            applied: result.applied,
            written: result.written,
            ..h
        }),
        result.applied.0 == if h.applied.0 - h.base.0 < keep { h.applied.0 as int } else { h.base.0 + keep },
        result.written.0 == if h.written.0 - h.base.0 < keep { h.written.0 as int } else { h.base.0 + keep },
        super::inv(result),
{
    let ghost all = h.entries@;
    let ghost old_h = h;
    let mut h = h;
    assert(all.subrange(0, all.len() as int) =~= all);
    #[allow(clippy::cast_possible_truncation)] // At most the log's length.
    while h.entries.len() > keep as usize
        invariant
            keep <= h.entries@.len() <= all.len(),
            h.entries@ == all.subrange(0, h.entries@.len() as int),
            h.bytes == total(h.entries@),
            h == (Holder { entries: h.entries, bytes: h.bytes, ..old_h }),
        decreases h.entries@.len(),
    {
        let ghost before = h.entries@;
        let Some(gone) = h.entries.pop_back() else {
            assert(false);
            return h;
        };
        proof {
            assert(before =~= h.entries@.push(gone));
            pushed(h.entries@, gone);
            split(h.entries@, 0);
        }
        h.bytes -= gone.bytes;
        assert(h.entries@ =~= all.subrange(0, h.entries@.len() as int));
    }
    let end = h.base.0 + keep;
    if h.applied.0 > end {
        h.applied = Position(end);
    }
    if h.written.0 > end {
        h.written = Position(end);
    }
    h
}

/// The server holds `upto` changes durably, and has applied no more.
pub(super) fn synced(h: Holder, upto: Position, now: Millis) -> (result: Holder)
    requires
        super::inv(h),
    ensures
        result.carried == h.carried,
        result.keeps == h.keeps,
        super::inv(result),
        result.lost == h.lost,
        result.losses == h.losses,
        result.grants == h.grants,
        result.locks == h.locks,
        result.crossings == h.crossings,
        result.base == if h.base.0 <= upto.0 <= h.written.0 { upto } else { h.base },
        h.base.0 <= upto.0 <= h.written.0 ==> result.entries@ == h.entries@.subrange(
            upto.0 - h.base.0,
            h.entries@.len() as int,
        ),
{
    let mut h = h;
    if upto.0 < h.base.0 {
        // Older than what is known: send again from `base`, which is safe.
        h.applied = h.base;
        return h;
    }
    if upto.0 > h.written.0 {
        return h;
    }
    let ghost all = h.entries@;
    let ghost start = h;
    let durable = upto.0 - h.base.0;
    let mut dropped: u64 = 0;
    assert(all.subrange(0, all.len() as int) =~= all);
    while dropped < durable
        invariant
            dropped <= durable <= all.len(),
            h.entries@ == all.subrange(dropped as int, all.len() as int),
            h.bytes == total(h.entries@),
            h == (Holder { entries: h.entries, bytes: h.bytes, ..start }),
        decreases durable - dropped,
    {
        let ghost before = h.entries@;
        let Some(gone) = h.entries.pop_front() else {
            assert(false);
            return h;
        };
        proof {
            assert(gone == before[0]);
            assert(before.subrange(1, before.len() as int) =~= h.entries@);
            assert(total(before) == before[0].bytes + total(before.subrange(1, before.len() as int)));
            split(h.entries@, 0);
        }
        h.bytes -= gone.bytes;
        dropped += 1;
        assert(h.entries@ =~= all.subrange(dropped as int, all.len() as int));
    }
    h.base = upto;
    h.applied = upto;
    h.synced_at = now;
    h
}

}
