//! Which silent owners are over: one nobody has heard of for a day, and the
//! ones silent longest past the most that are kept.
use alloc::vec::Vec;
use vstd::prelude::*;

use super::{LEASE, Millis, OwnerId};

verus! {

/// How long an owner nobody hears of is kept.
pub const SILENT_MS: u64 = 86_400_000;
/// The most silent owners kept.
pub const MAX_SILENT: usize = 128;

/// An owner that answers nothing, and when it was last heard of.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Silent {
    /// The owner that holds a grant and has not been heard from.
    pub owner: OwnerId,
    /// When it was last heard.
    pub since: Millis,
}

/// Whether a holder whose NFS client lapsed is over. One whose lease ran out
/// is. One whose record is `gone` may only have booted again, and the log its
/// disk kept is still to come: it has a lease of its own from when it was last
/// `heard` of.
pub fn holder_over(gone: bool, heard: Millis, now: Millis) -> (over: bool)
    ensures
        over == (!gone || now.0 >= heard.0 && now.0 - heard.0 >= LEASE.0),
{
    !gone || now.0 >= heard.0 && now.0 - heard.0 >= LEASE.0
}

/// `a` was heard of after `b`; the id decides between two heard together.
pub open spec fn newer(a: Silent, b: Silent) -> bool {
    a.since.0 > b.since.0 || a.since.0 == b.since.0 && a.owner.0 > b.owner.0
}

/// How many of the first `n` were heard of after `one`.
pub open spec fn newer_among(all: Seq<Silent>, one: Silent, n: int) -> nat
    decreases n,
{
    if n <= 0 {
        0
    } else {
        newer_among(all, one, n - 1) + if newer(all[n - 1], one) {
            1nat
        } else {
            0nat
        }
    }
}

/// Silent for a day, or with the most that are kept all heard of after it.
pub open spec fn over(all: Seq<Silent>, one: Silent, now: Millis) -> bool {
    now.0 >= one.since.0 && now.0 - one.since.0 >= SILENT_MS || newer_among(
        all,
        one,
        all.len() as int,
    ) >= MAX_SILENT
}

/// `owner` is that of one in `all` that is over.
pub open spec fn one_over(all: Seq<Silent>, owner: OwnerId, now: Millis) -> bool {
    exists|i: int| 0 <= i < all.len() && (#[trigger] all[i]).owner == owner && over(all, all[i], now)
}

fn is_over(all: &Vec<Silent>, one: Silent, now: Millis) -> (result: bool)
    ensures
        result == over(all@, one, now),
{
    if now.0 >= one.since.0 && now.0 - one.since.0 >= SILENT_MS {
        return true;
    }
    let mut count: usize = 0;
    let mut i: usize = 0;
    while i < all.len()
        invariant
            i <= all.len(),
            count <= i,
            count == newer_among(all@, one, i as int),
        decreases all.len() - i,
    {
        let other = all[i];
        if other.since.0 > one.since.0 || other.since.0 == one.since.0 && other.owner.0
            > one.owner.0 {
            count += 1;
        }
        i += 1;
    }
    count >= MAX_SILENT
}

/// The owners of `silent` that are over at `now`, and no other.
pub fn expired(silent: &Vec<Silent>, now: Millis) -> (result: Vec<OwnerId>)
    ensures
        forall|i: int|
            0 <= i < silent@.len() && over(silent@, #[trigger] silent@[i], now) ==> result@.contains(
                silent@[i].owner,
            ),
        forall|k: int| 0 <= k < result@.len() ==> one_over(silent@, #[trigger] result@[k], now),
{
    let mut result: Vec<OwnerId> = Vec::new();
    let mut i: usize = 0;
    while i < silent.len()
        invariant
            i <= silent.len(),
            forall|j: int|
                0 <= j < i && over(silent@, #[trigger] silent@[j], now) ==> result@.contains(
                    silent@[j].owner,
                ),
            forall|k: int| 0 <= k < result@.len() ==> one_over(silent@, #[trigger] result@[k], now),
        decreases silent.len() - i,
    {
        let one = silent[i];
        if is_over(silent, one, now) {
            let ghost before = result@;
            result.push(one.owner);
            assert(result@ == before.push(one.owner));
            assert forall|j: int|
                0 <= j <= i && over(silent@, #[trigger] silent@[j], now) implies result@.contains(
                silent@[j].owner,
            ) by {
                if j < i {
                    let at = choose|at: int| 0 <= at < before.len() && before[at] == silent@[j].owner;
                    assert(result@[at] == silent@[j].owner);
                } else {
                    assert(result@[before.len() as int] == silent@[j].owner);
                }
            }
            assert(silent@[i as int] == one);
            assert(one_over(silent@, one.owner, now));
            assert forall|k: int| 0 <= k < result@.len() implies one_over(
                silent@,
                #[trigger] result@[k],
                now,
            ) by {
                if k < before.len() {
                    assert(result@[k] == before[k]);
                }
            }
        }
        i += 1;
    }
    result
}

}
