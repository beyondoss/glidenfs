//! Holding, refreshing and giving up grants.
#![allow(
    clippy::indexing_slicing,
    clippy::len_zero,
    clippy::ptr_arg,
    reason = "Verus proves every index in bounds and reads `len` and `Vec` directly"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::Room;
use super::call::held;
#[cfg(verus_keep_ghost)]
use super::call::runs_under;
use super::call::under;
#[cfg(verus_keep_ghost)]
use super::covers;
#[cfg(verus_keep_ghost)]
use super::due::{Due, grant_due};
#[cfg(verus_keep_ghost)]
use super::inv;
#[cfg(verus_keep_ghost)]
use super::locks::binds;
use super::locks::locked;
#[cfg(verus_keep_ghost)]
use super::log::keeping;
#[cfg(verus_keep_ghost)]
use super::log::owed;
use super::log::owed_from;
use super::log::{kept_from, numbered_in, unsent};
use super::lose;
#[cfg(verus_keep_ghost)]
use super::past;
use super::{Cause, Clock, Held, Holder, Node, Tell, is_covered};
#[cfg(verus_keep_ghost)]
use super::{moved, same_crossings, unwaited};
use crate::ownership::room::Disk;
#[cfg(verus_keep_ghost)]
use crate::ownership::room::{capped, less};
use crate::ownership::{GrantId, Millis, Position};

verus! {

/// Two thirds of the lease after `sent`: the server takes it as ended no
/// sooner than a whole lease after that.
pub open spec fn trusted(sent: Millis, lease: Millis) -> int {
    sent.0 + lease.0 / 3 * 2
}

/// Answer alone until two thirds of a lease after a request sent at `sent`.
fn extend(h: Holder, sent: Millis) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        result.losses == h.losses,
        inv(result),
        result == (Holder { until: result.until, ..h }),
        result.until == h.until || result.until.0 <= trusted(sent, h.lease),
{
    let mut h = h;
    let third = h.lease.0 / 3;
    let until = sent.0.saturating_add(third).saturating_add(third);
    if h.until.0 < until {
        h.until = Millis(until);
    }
    h
}

/// The room to keep deleted files that the server's `keeps` leaves, counted
/// after it applied `upto`: less those the log keeps past that.
pub open spec fn less_kept(keeps: u64, h: Holder, upto: Position) -> int {
    let past = if upto.0 - h.base.0 < h.entries@.len() {
        upto.0 - h.base.0
    } else {
        h.entries@.len() as int
    };
    let left = keeps - keeping(h.entries@.subrange(past, h.entries@.len() as int));
    if left > 0 {
        left
    } else {
        0
    }
}

/// Take the server's count of the deleted files it can still keep, with a grant
/// that is taken. One counted before the log moved past `upto` may miss some of
/// those kept since, which the log no longer has: the count stays as it was.
#[allow(clippy::cast_possible_truncation)] // Under the log's length.
pub(super) fn counted(h: Holder, number: GrantId, upto: Position, keeps: u64) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        inv(result),
        result == (Holder { keeps: result.keeps, ..h }),
        result.keeps == h.keeps || (h.base.0 <= upto.0 && result.keeps as int == less_kept(
            keeps,
            h,
            upto,
        )),
        number.0 > h.seen.0 && !h.lost && !h.rejoining && h.base.0 <= upto.0 ==> result.keeps as int
            == less_kept(keeps, h, upto),
{
    if number.0 <= h.seen.0 || h.lost || h.rejoining || h.base.0 > upto.0 {
        return h;
    }
    let past = upto.0 - h.base.0;
    let from = if past < h.entries.len() as u64 {
        past as usize
    } else {
        h.entries.len()
    };
    let logged = kept_from(&h.entries, from);
    let mut h = h;
    h.keeps = keeps.saturating_sub(logged);
    h
}

/// The server keeps `left` for grant `number`, counted after it applied
/// `upto`: the holder may spend that, less what it logged past it. An answer
/// older than the log's start says nothing: what it lacks is not here.
pub(super) fn roomed(h: Holder, number: GrantId, upto: Position, left: Disk) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        inv(result),
        result == (Holder { grants: result.grants, ..h }),
        super::same_held(result.grants@, h.grants@),
        result.grants@.len() == h.grants@.len(),
        forall|i: int|
            0 <= i < h.grants@.len() ==> {
                let new = #[trigger] result.grants@[i];
                new.opens == h.grants@[i].opens && new.room.opens == h.grants@[i].room.opens
                    && new.room.locks == h.grants@[i].room.locks && (new.room == h.grants@[i].room
                    || (h.grants@[i].number == number && h.base.0 <= upto.0 && new.room.blocks == less(
                    left.blocks as int,
                    capped(owed(past(h, upto), number).0) as int,
                ) && new.room.inodes == less(
                    left.inodes as int,
                    capped(owed(past(h, upto), number).1) as int,
                )))
            },
{
    if upto.0 < h.base.0 {
        return h;
    }
    let Some(i) = held(&h.grants, number) else {
        return h;
    };
    let past_base = upto.0 - h.base.0;
    #[allow(clippy::cast_possible_truncation)] // Below the log's length.
    let from = if past_base < h.entries.len() as u64 {
        past_base as usize
    } else {
        h.entries.len()
    };
    let owes = owed_from(&h.entries, from, number);
    let ghost before = h.grants@;
    let mut h = h;
    let mut grant = h.grants.remove(i);
    grant.room = Room {
        opens: grant.room.opens,
        locks: grant.room.locks,
        blocks: left.blocks.saturating_sub(owes.blocks),
        inodes: left.inodes.saturating_sub(owes.inodes),
    };
    h.grants.insert(i, grant);
    assert(h.grants@ =~= before.update(i as int, grant));
    h
}

/// The server says where it expects this holder's log: one with an empty log
/// takes up there, because the server forgets an owner that holds nothing.
pub(super) fn granted(
    h: Holder,
    number: GrantId,
    node: Node,
    upto: Position,
    sent: Millis,
    room: Room,
    now: Millis,
) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        result.keeps == h.keeps,
        result.losses == h.losses,
        inv(result),
        result.base == if number.0 > h.seen.0 && !h.lost && !h.rejoining && h.entries@.len() == 0
            && upto.0 > h.base.0 {
            upto
        } else {
            h.base
        },
        result.entries == h.entries,
        result.locks == h.locks,
        result.crossings == h.crossings,
        result.lost == h.lost,
        // A new grant answers for what was lent before it was taken.
        number.0 > h.seen.0 && !h.lost && !h.rejoining ==> result.grants@.len() == h.grants@.len()
            + 1 && result.grants@.last().lent_at == now,
{
    if number.0 <= h.seen.0 {
        return h;
    }
    let mut h = h;
    h.seen = number;
    if h.lost || h.rejoining {
        return h;
    }
    if h.entries.len() == 0 && upto.0 > h.base.0 {
        h.base = upto;
        h.applied = upto;
        h.written = upto;
    }
    h.grants.push(
        Held {
            number,
            node,
            recalled: None,
            adopted: false,
            drained: false,
            room,
            opens: 0,
            lent_at: now,
        },
    );
    extend(h, sent)
}

pub(super) fn renewed(h: Holder, sent: Millis) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        result.keeps == h.keeps,
        result.losses == h.losses,
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.locks == h.locks,
        result.crossings == h.crossings,
        result.lost == h.lost,
{
    extend(h, sent)
}

/// Keep nothing that lets this holder answer alone. Unsent changes and local
/// locks are lost, and the holder says so from then on: a program must not
/// keep writing under a lock someone else may now be given.
pub(super) fn refused(h: Holder) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        result.keeps == h.keeps,
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.grants@.len() == 0,
        result.locks == h.locks,
        same_crossings(h.crossings@, result.crossings@),
        !h.lost && result.lost ==> moved(h.crossings@, result.crossings@, h.base.0, None, u64::MAX),
        !result.lost ==> result.crossings == h.crossings,
        result.lost == (h.lost || h.entries@.len() > 0 || h.locks@.len() > 0),
        result.losses >= h.losses,
        !h.lost && result.lost && h.losses < u64::MAX ==> result.losses > h.losses,
{
    let mut h = h;
    h.grants = Vec::new();
    h.until = Millis(0);
    if h.entries.len() > 0 || h.locks.len() > 0 {
        h = lose(h);
    }
    h
}

/// Whether the holder still has something under `number`.
pub(super) fn knows(h: &Holder, number: GrantId) -> bool {
    held(&h.grants, number).is_some() || numbered_in(&h.entries, number)
}

/// A number the holder does not have is given back at once, and remembered so
/// that its late grant is ignored; unless the log still has changes under it,
/// kept from before the guest booted again.
pub(super) fn recall(h: Holder, number: GrantId, cause: Cause, now: Millis) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        result.0.keeps == h.keeps,
        result.0.losses == h.losses,
        result.0.carried == h.carried,
        inv(result.0),
        result.0.base == h.base,
        result.0.entries == h.entries,
        result.0.locks == h.locks,
        result.0.crossings == h.crossings,
        result.0.lost == h.lost,
        result.1 is Release ==> h.lost || forall|i: int|
            0 <= i < h.entries@.len() ==> (#[trigger] h.entries@[i]).number != number
                && !h.entries@[i].linked,
{
    let mut h = h;
    match held(&h.grants, number) {
        Some(i) => {
            // Asked again, the time it was first asked holds.
            if h.grants[i].recalled.is_none() {
                let mut grant = h.grants.remove(i);
                grant.recalled = Some(now);
                h.grants.insert(i, grant);
                h.given = h.given.count(cause);
            }
            (h, Tell::Done)
        },
        None => {
            if !h.lost && unsent(&h.entries, number) {
                return (h, Tell::Done);
            }
            if h.seen.0 < number.0 {
                h.seen = number;
            }
            (h, Tell::Release { number })
        },
    }
}

/// The guest kernel has no write back of a recalled grant's files that is
/// still to be answered here.
pub(super) fn drained(h: Holder, number: GrantId) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        result.keeps == h.keeps,
        result.losses == h.losses,
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.locks == h.locks,
        result.crossings == h.crossings,
        result.lost == h.lost,
        forall|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number && (forall|k: int|
                0 <= k < i ==> (#[trigger] h.grants@[k]).number != number) && h.grants@[i].recalled
                is Some ==> result.grants@[i].drained,
{
    let Some(i) = held(&h.grants, number) else {
        return h;
    };
    if h.grants[i].recalled.is_none() {
        return h;
    }
    let mut h = h;
    let mut grant = h.grants.remove(i);
    grant.drained = true;
    h.grants.insert(i, grant);
    h
}

/// The server has the opens and locks: the listed ones are its own now.
pub(super) fn adopted(h: Holder, number: GrantId) -> (result: Holder)
    requires
        inv(h),
    ensures
        result.carried == h.carried,
        result.keeps == h.keeps,
        result.losses == h.losses,
        inv(result),
        result.base == h.base,
        result.entries == h.entries,
        result.crossings == h.crossings,
        result.lost == h.lost,
{
    let Some(i) = held(&h.grants, number) else {
        return h;
    };
    if h.lost || h.grants[i].recalled.is_none() || unsent(&h.entries, number) {
        return h;
    }
    let mut h = h;
    let mut grant = h.grants.remove(i);
    grant.adopted = true;
    h.grants.insert(i, grant);
    let ghost start = h;
    let mut k: usize = 0;
    while k < h.locks.len()
        invariant
            inv(h),
            h == (Holder { locks: h.locks, ..start }),
            k <= h.locks.len(),
        decreases h.locks.len() - k,
    {
        if h.locks[k].number.0 == number.0 || h.locks[k].linked {
            let _theirs = h.locks.remove(k);
        } else {
            k += 1;
        }
    }
    h
}

pub(super) fn give_back(h: Holder, number: GrantId, now: Millis) -> (result: (Holder, Tell))
    requires
        inv(h),
    ensures
        result.0.carried == h.carried,
        result.0.keeps == h.keeps,
        result.0.losses == h.losses,
        inv(result.0),
        result.0.base == h.base,
        result.0.entries == h.entries,
        result.0.locks == h.locks,
        result.0.crossings == h.crossings,
        result.0.lost == h.lost,
        // Nothing the server is running is under it.
        result.1 is Release ==> exists|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number && !runs_under(
                h.crossings@,
                h.grants@[i].node@,
            ),
        // No write back is left behind it.
        result.1 is Release ==> forall|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number && (forall|k: int|
                0 <= k < i ==> (#[trigger] h.grants@[k]).number != number) ==> unwaited(h.grants@[i]),
        result.1 is Release ==> !binds(h.locks@, number) && (forall|i: int|
            0 <= i < h.entries@.len() ==> (#[trigger] h.entries@[i]).number != number
                && !h.entries@[i].linked) && exists|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number
                && h.grants@[i].adopted && unwaited(h.grants@[i]) && h.grants@[i].recalled is Some
                && h.grants@[i].lent_at.0 + h.lend.0 <= now.0,
        // What `due` lists is taken: the link never asks in vain, again and again.
        forall|i: int|
            0 <= i < h.grants@.len() && (#[trigger] h.grants@[i]).number == number && (forall|k: int|
                0 <= k < i ==> (#[trigger] h.grants@[k]).number != number) && grant_due(
                h,
                h.grants@[i],
                now.0 as int,
            ).len() == 1 && grant_due(h, h.grants@[i], now.0 as int)[0] == (Due::GiveBack { number })
                ==> result.1 is Release,
{
    let Some(i) = held(&h.grants, number) else {
        return (h, Tell::Done);
    };
    if h.grants[i].recalled.is_none() {
        return (h, Tell::Done);
    }
    // A request the server is running under it: one told to wait is said
    // `Crossed` at once, so only a running one is here.
    if under(&h.crossings, &h.grants[i].node) {
        return (h, Tell::Done);
    }
    if (!h.grants[i].drained && h.grants[i].opens > 0) || !h.grants[i].adopted || unsent(&h.entries, number) || locked(&h.locks, number) || h.lend.0
        > now.0 || h.grants[i].lent_at.0 > now.0 - h.lend.0 {
        return (h, Tell::Done);
    }
    assert(h.grants@[i as int].number == number);
    let mut h = h;
    let _given = h.grants.remove(i);
    (h, Tell::Release { number })
}

/// A name or attribute of an object with these names, or with none left and
/// opened under `opened`, is one `g` answers for.
pub open spec fn lends_under(g: Held, names: Seq<Node>, opened: Option<GrantId>) -> bool {
    opened == Some(g.number) || exists|j: int|
        0 <= j < names.len() && covers(g.node@, (#[trigger] names[j])@)
}

/// The object may be lent: something answers for it, and none of that is
/// being taken back.
pub open spec fn may_lend(h: Holder, names: Seq<Node>, opened: Option<GrantId>, clock: Clock) -> bool {
    &&& clock.generation == h.generation
    &&& exists|i: int| 0 <= i < h.grants@.len() && lends_under(#[trigger] h.grants@[i], names, opened)
    &&& forall|i: int|
        0 <= i < h.grants@.len() && lends_under(#[trigger] h.grants@[i], names, opened)
            ==> h.grants@[i].recalled is None
}

/// What a grant is after a lend at `now`: the time only ever rises.
pub open spec fn lent_one(g: Held, names: Seq<Node>, opened: Option<GrantId>, now: Millis) -> Held {
    if lends_under(g, names, opened) && g.lent_at.0 < now.0 {
        Held { lent_at: now, ..g }
    } else {
        g
    }
}

/// Every grant of `new` is that of `old` after the lend.
pub open spec fn lent_now(
    old: Seq<Held>,
    new: Seq<Held>,
    names: Seq<Node>,
    opened: Option<GrantId>,
    now: Millis,
) -> bool {
    new.len() == old.len() && forall|i: int|
        0 <= i < old.len() ==> #[trigger] new[i] == lent_one(old[i], names, opened, now)
}

fn answers_for(g: &Held, names: &Vec<Node>, opened: Option<GrantId>) -> (result: bool)
    ensures
        result == lends_under(*g, names@, opened),
{
    match opened {
        Some(number) if number.0 == g.number.0 => return true,
        _ => {}
    }
    let mut j: usize = 0;
    while j < names.len()
        invariant
            j <= names.len(),
            opened != Some(g.number),
            forall|k: int| 0 <= k < j ==> !covers(g.node@, (#[trigger] names@[k])@),
        decreases names.len() - j,
    {
        if is_covered(&g.node, &names[j]) {
            return true;
        }
        j += 1;
    }
    false
}

/// Whether a name or attribute of the object may be lent to the guest kernel
/// now, and if so that it was: every grant that answers for it goes back no
/// sooner than `lend` from now. Every name of the object that is known is
/// given, so that a linked file holds back each folder it is in.
pub fn lend(h: Holder, names: &Vec<Node>, opened: Option<GrantId>, clock: Clock) -> (result: (
    Holder,
    bool,
))
    requires
        inv(h),
    ensures
        inv(result.0),
        result.1 == may_lend(h, names@, opened, clock),
        !result.1 ==> result.0 == h,
        result.1 ==> result.0 == (Holder { grants: result.0.grants, ..h }) && lent_now(
            h.grants@,
            result.0.grants@,
            names@,
            opened,
            clock.now,
        ),
{
    if clock.generation != h.generation {
        return (h, false);
    }
    let mut any = false;
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            inv(h),
            any ==> exists|k: int|
                0 <= k < i && lends_under(#[trigger] h.grants@[k], names@, opened),
            !any ==> forall|k: int|
                0 <= k < i ==> !lends_under(#[trigger] h.grants@[k], names@, opened),
            forall|k: int|
                0 <= k < i && lends_under(#[trigger] h.grants@[k], names@, opened)
                    ==> h.grants@[k].recalled is None,
        decreases h.grants.len() - i,
    {
        if answers_for(&h.grants[i], names, opened) {
            if h.grants[i].recalled.is_some() {
                assert(lends_under(h.grants@[i as int], names@, opened));
                return (h, false);
            }
            any = true;
        }
        i += 1;
    }
    if !any {
        return (h, false);
    }
    let ghost before = h.grants@;
    let mut h = h;
    let ghost start = h;
    let now = clock.now;
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            inv(h),
            h == (Holder { grants: h.grants, ..start }),
            h.grants@.len() == before.len(),
            forall|k: int|
                0 <= k < i ==> #[trigger] h.grants@[k] == lent_one(before[k], names@, opened, now),
            forall|k: int| i <= k < before.len() ==> #[trigger] h.grants@[k] == before[k],
        decreases h.grants.len() - i,
    {
        if answers_for(&h.grants[i], names, opened) && h.grants[i].lent_at.0 < now.0 {
            let ghost was = h.grants@;
            let mut grant = h.grants.remove(i);
            grant.lent_at = now;
            h.grants.insert(i, grant);
            assert(h.grants@ =~= was.update(i as int, grant));
        }
        i += 1;
    }
    (h, true)
}

}
