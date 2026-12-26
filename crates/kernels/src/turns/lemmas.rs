//! What taking entries out of a list of turns keeps: the proofs behind
//! [`super::Turns::release`] and [`super::Turns::retain`].
use vstd::prelude::*;

use super::{Turn, apart, one_owner, one_principal, owns_one, picked};
use crate::ownership::OwnerId;

verus! {

/// `t` is an entry of `s` that `mask` marks, at `k` or later.
pub(crate) open spec fn from_source(s: Seq<Turn>, mask: Seq<bool>, k: int, t: Turn) -> bool {
    exists|i: int| k <= i < s.len() && mask[i] && #[trigger] s[i] == t
}

/// `t` is in `r`, at `i` or earlier.
pub(crate) open spec fn lands(r: Seq<Turn>, i: int, t: Turn) -> bool {
    exists|k: int| 0 <= k <= i && k < r.len() && #[trigger] r[k] == t
}

pub(crate) open spec fn member(s: Seq<Turn>, t: Turn) -> bool {
    exists|i: int| 0 <= i < s.len() && #[trigger] s[i] == t
}

/// Every entry of `r` is one of `s`.
pub(crate) open spec fn within(r: Seq<Turn>, s: Seq<Turn>) -> bool {
    forall|k: int| 0 <= k < r.len() ==> member(s, #[trigger] r[k])
}

pub(crate) proof fn within_self(s: Seq<Turn>)
    ensures within(s, s),
{
    assert forall|k: int| 0 <= k < s.len() implies member(s, #[trigger] s[k]) by {}
}

/// Taking entries out keeps their order, moves none back and doubles none.
pub(crate) proof fn picked_facts(s: Seq<Turn>, mask: Seq<bool>)
    requires mask.len() >= s.len(),
    ensures
        picked(s, mask).len() <= s.len(),
        forall|k: int|
            0 <= k < picked(s, mask).len() ==> from_source(s, mask, k, #[trigger] picked(s, mask)[k]),
        forall|i: int|
            0 <= i < s.len() && mask[i] ==> lands(picked(s, mask), i, #[trigger] s[i]),
        within(picked(s, mask), s),
        one_owner(s) ==> one_owner(picked(s, mask)),
        one_principal(s) ==> one_principal(picked(s, mask)),
    decreases s.len(),
{
    if s.len() > 0 {
        let n = s.len() - 1;
        let head = s.drop_last();
        picked_facts(head, mask);
        let kept = picked(head, mask);
        let r = picked(s, mask);
        assert(r == (if mask[n] { kept.push(s.last()) } else { kept }));
        assert forall|k: int| 0 <= k < r.len() implies from_source(s, mask, k, #[trigger] r[k]) by {
            if k < kept.len() {
                assert(from_source(head, mask, k, kept[k]));
                let i = choose|i: int| k <= i < head.len() && mask[i] && #[trigger] head[i] == kept[k];
                assert(s[i] == r[k]);
            } else {
                assert(s[n] == r[k]);
            }
        }
        assert forall|i: int| 0 <= i < s.len() && mask[i] implies lands(r, i, #[trigger] s[i]) by {
            if i < n {
                assert(head[i] == s[i]);
                assert(lands(kept, i, head[i]));
                let k = choose|k: int| 0 <= k <= i && k < kept.len() && #[trigger] kept[k] == head[i];
                assert(r[k] == s[i]);
            } else {
                assert(r[kept.len() as int] == s[i]);
            }
        }
        assert forall|k: int| 0 <= k < r.len() implies member(s, #[trigger] r[k]) by {
            assert(from_source(s, mask, k, r[k]));
        }
        if one_owner(s) {
            assert forall|i: int, j: int|
                0 <= i < head.len() && 0 <= j < head.len() && i != j implies (
            #[trigger] head[i]).owner != (#[trigger] head[j]).owner by {
                assert(head[i] == s[i] && head[j] == s[j]);
            }
            assert forall|a: int, b: int|
                0 <= a < r.len() && 0 <= b < r.len() && a != b implies (#[trigger] r[a]).owner
                != (#[trigger] r[b]).owner by {
                if a < kept.len() && b < kept.len() {
                    assert(r[a] == kept[a] && r[b] == kept[b]);
                } else {
                    let k = if a < kept.len() { a } else { b };
                    assert(from_source(head, mask, k, kept[k]));
                    let i = choose|i: int|
                        k <= i < head.len() && mask[i] && #[trigger] head[i] == kept[k];
                    assert(s[i].owner != s[n].owner);
                }
            }
        }
        if one_principal(s) {
            assert forall|i: int, j: int|
                0 <= i < head.len() && 0 <= j < head.len() && i != j implies (
            #[trigger] head[i]).principal != (#[trigger] head[j]).principal by {
                assert(head[i] == s[i] && head[j] == s[j]);
            }
            assert forall|a: int, b: int|
                0 <= a < r.len() && 0 <= b < r.len() && a != b implies (#[trigger] r[a]).principal
                != (#[trigger] r[b]).principal by {
                if a < kept.len() && b < kept.len() {
                    assert(r[a] == kept[a] && r[b] == kept[b]);
                } else {
                    let k = if a < kept.len() { a } else { b };
                    assert(from_source(head, mask, k, kept[k]));
                    let i = choose|i: int|
                        k <= i < head.len() && mask[i] && #[trigger] head[i] == kept[k];
                    assert(s[i].principal != s[n].principal);
                }
            }
        }
    }
}

/// Where the `k`th entry, kept, now is.
pub(crate) proof fn survivor(s: Seq<Turn>, mask: Seq<bool>, k: int) -> (j: int)
    requires mask.len() >= s.len(), 0 <= k < s.len(), mask[k],
    ensures 0 <= j <= k, j < picked(s, mask).len(), picked(s, mask)[j] == s[k],
{
    picked_facts(s, mask);
    assert(lands(picked(s, mask), k, s[k]));
    choose|j: int| 0 <= j <= k && j < picked(s, mask).len() && #[trigger] picked(s, mask)[j] == s[k]
}

pub(crate) proof fn still_apart(a: Seq<Turn>, b: Seq<Turn>, fewer_a: Seq<Turn>, fewer_b: Seq<Turn>)
    requires apart(a, b), within(fewer_a, a), within(fewer_b, b),
    ensures apart(fewer_a, fewer_b),
{
    assert forall|i: int, j: int|
        0 <= i < fewer_a.len() && 0 <= j < fewer_b.len() implies (#[trigger] fewer_a[i]).principal
        != (#[trigger] fewer_b[j]).principal by {
        assert(member(a, fewer_a[i]));
        assert(member(b, fewer_b[j]));
        let x = choose|x: int| 0 <= x < a.len() && #[trigger] a[x] == fewer_a[i];
        let y = choose|y: int| 0 <= y < b.len() && #[trigger] b[y] == fewer_b[j];
        assert(a[x].principal != b[y].principal);
    }
}

/// An owner is there once at most, so taking it out takes at most one.
pub(crate) proof fn one_less(s: Seq<Turn>, mask: Seq<bool>, owner: OwnerId)
    requires
        mask.len() >= s.len(),
        one_owner(s),
        forall|i: int| 0 <= i < s.len() ==> mask[i] == ((#[trigger] s[i]).owner != owner),
    ensures
        picked(s, mask).len() == s.len() - (if owns_one(s, owner) { 1int } else { 0int }),
    decreases s.len(),
{
    if s.len() > 0 {
        let n = s.len() - 1;
        let head = s.drop_last();
        assert forall|i: int, j: int|
            0 <= i < head.len() && 0 <= j < head.len() && i != j implies (#[trigger] head[i]).owner
            != (#[trigger] head[j]).owner by {
            assert(head[i] == s[i] && head[j] == s[j]);
        }
        assert forall|i: int| 0 <= i < head.len() implies mask[i] == ((#[trigger] head[i]).owner
            != owner) by {
            assert(head[i] == s[i]);
        }
        one_less(head, mask, owner);
        assert(mask[n] == (s[n].owner != owner));
        if s[n].owner == owner {
            assert forall|i: int| 0 <= i < head.len() implies (#[trigger] head[i]).owner != owner by {
                assert(head[i] == s[i]);
                assert(s[i].owner != s[n].owner);
            }
            assert(s[n].owner == owner);
        } else {
            if owns_one(s, owner) {
                let i = choose|i: int| 0 <= i < s.len() && (#[trigger] s[i]).owner == owner;
                assert(head[i].owner == owner);
            }
            if owns_one(head, owner) {
                let i = choose|i: int| 0 <= i < head.len() && (#[trigger] head[i]).owner == owner;
                assert(s[i].owner == owner);
            }
        }
    }
}

} // verus!
