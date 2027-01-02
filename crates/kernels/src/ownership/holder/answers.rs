//! What the holder is told of the server's answers to SYNC, RENEW and HELLO.
#![allow(
    clippy::indexing_slicing,
    clippy::len_zero,
    clippy::ptr_arg,
    reason = "Verus proves every index in bounds and reads `len` and `Vec` directly"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::Held;
use super::{Event, Holder, call, outrun, rolled_back};
#[cfg(verus_keep_ghost)]
use super::{end, holds_listed};
use crate::ownership::{GrantId, Millis, Position, room::Disk};
use crate::status::{BADSESSION, DEADSESSION, STALE_CLIENTID};

verus! {

/// What the holder is told of SYNC's answer, in this order: the programs are
/// answered between them. `kept` is what the server keeps for each grant,
/// counted after it applied `applied`, and `upto` what it holds durably. Room
/// comes first: a call that waited for it is not to find the log durable and
/// its grant still short, and give the folder back.
pub fn synced_events(kept: &Vec<(GrantId, Disk)>, applied: Position, upto: Position) -> (result: Vec<
    Event,
>)
    ensures
        result@.len() == kept@.len() + 1,
        forall|k: int| 0 <= k < kept@.len() ==> #[trigger] result@[k] == (Event::Roomed {
            number: kept@[k].0,
            upto: applied,
            left: kept@[k].1,
        }),
        result@[kept@.len() as int] == (Event::Synced { upto }),
{
    let mut out: Vec<Event> = Vec::new();
    let mut i: usize = 0;
    while i < kept.len()
        invariant
            i <= kept.len(),
            out@.len() == i,
            forall|k: int| 0 <= k < i ==> #[trigger] out@[k] == (Event::Roomed {
                number: kept@[k].0,
                upto: applied,
                left: kept@[k].1,
            }),
        decreases kept.len() - i,
    {
        let (number, left) = kept[i];
        out.push(Event::Roomed { number, upto: applied, left });
        i += 1;
    }
    out.push(Event::Synced { upto });
    out
}

/// What the holder is told of a RENEW's answer, in this order: each step is
/// seen by the programs, which are answered between them. What is gone goes
/// first, and the lease runs longer only if nothing was.
pub fn renewal(recalled: &Vec<GrantId>, stale: &Vec<GrantId>, sent: Millis, generation: u64) -> (result:
    Vec<Event>)
    ensures
        forall|k: int| 0 <= k < stale@.len() ==> #[trigger] result@[k] == (Event::Stale {
            number: stale@[k],
        }),
        forall|k: int|
            0 <= k < recalled@.len() ==> result@[stale@.len() + k] == (Event::Recalled {
                number: #[trigger] recalled@[k],
            }),
        forall|k: int|
            0 <= k < result@.len() && (#[trigger] result@[k]) is Renewed ==> stale@.len() == 0 && k
                == result@.len() - 1,
        stale@.len() == 0 ==> result@.len() == recalled@.len() + 1 && result@[result@.len() - 1]
            == (Event::Renewed { sent, generation }),
        stale@.len() > 0 ==> result@.len() == stale@.len() + recalled@.len(),
{
    let mut out: Vec<Event> = Vec::new();
    let mut i: usize = 0;
    while i < stale.len()
        invariant
            i <= stale.len(),
            out@.len() == i,
            forall|k: int| 0 <= k < i ==> #[trigger] out@[k] == (Event::Stale { number: stale@[k] }),
        decreases stale.len() - i,
    {
        out.push(Event::Stale { number: stale[i] });
        i += 1;
    }
    let mut j: usize = 0;
    while j < recalled.len()
        invariant
            j <= recalled.len(),
            out@.len() == stale@.len() + j,
            forall|k: int|
                0 <= k < stale@.len() ==> #[trigger] out@[k] == (Event::Stale { number: stale@[k] }),
            forall|k: int|
                0 <= k < j ==> out@[stale@.len() + k] == (Event::Recalled {
                    number: #[trigger] recalled@[k],
                }),
            forall|k: int| 0 <= k < out@.len() ==> !((#[trigger] out@[k]) is Renewed),
        decreases recalled.len() - j,
    {
        out.push(Event::Recalled { number: recalled[j] });
        j += 1;
    }
    if stale.len() == 0 {
        out.push(Event::Renewed { sent, generation });
    }
    out
}

/// Some grant of `grants` has this number.
pub open spec fn has_grant(grants: Seq<Held>, number: GrantId) -> bool {
    exists|i: int| 0 <= i < grants.len() && (#[trigger] grants[i]).number == number
}

/// The server lists it and the holder does not have it.
pub open spec fn unheard_of(h: Holder, listed: Seq<GrantId>, number: GrantId) -> bool {
    listed.contains(number) && !has_grant(h.grants@, number)
}

/// The holder has it and the server does not list it.
pub open spec fn gone_there(h: Holder, listed: Seq<GrantId>, number: GrantId) -> bool {
    has_grant(h.grants@, number) && !listed.contains(number)
}

proof fn push_keeps<T>(s: Seq<T>, x: T)
    ensures
        forall|y: T| s.contains(y) ==> #[trigger] s.push(x).contains(y),
        s.push(x).contains(x),
{
    assert forall|y: T| s.contains(y) implies #[trigger] s.push(x).contains(y) by {
        let k = choose|k: int| 0 <= k < s.len() && s[k] == y;
        assert(s.push(x)[k] == y);
    }
    assert(s.push(x)[s.len() as int] == x);
}

pub(super) fn among(numbers: &Vec<GrantId>, number: GrantId) -> (result: bool)
    ensures
        result == numbers@.contains(number),
{
    let mut i: usize = 0;
    while i < numbers.len()
        invariant
            i <= numbers.len(),
            forall|k: int| 0 <= k < i ==> #[trigger] numbers@[k] != number,
        decreases numbers.len() - i,
    {
        if numbers[i].0 == number.0 {
            assert(numbers@[i as int] == number);
            return true;
        }
        i += 1;
    }
    false
}

/// What the holder is told of the answer to its HELLO, in this order. `listed`
/// is every grant the server has of this owner and `upto` what it has applied.
/// A server short of what it had made durable has lost it. One past the log's
/// end makes this a copy ([`outrun`]), and nothing else is said. Otherwise the
/// position comes first; then each grant the holder does not have, whose reply
/// was lost, is recalled; then each the server does not have is gone.
pub fn welcome(h: &Holder, listed: &Vec<GrantId>, upto: Position) -> (result: Vec<Event>)
    ensures
        upto.0 < h.base.0 ==> result@ == seq![Event::Failed],
        upto.0 >= h.base.0 && !h.rejoining && upto.0 > end(*h) && holds_listed(*h, listed@)
            ==> result@ == seq![Event::Woke { copy: true }],
        upto.0 >= h.base.0 && !(!h.rejoining && upto.0 > end(*h) && holds_listed(*h, listed@))
            ==> {
            &&& result@.len() >= 1
            &&& result@[0] == if h.rejoining {
                Event::Greeted { boot: h.boot, upto }
            } else {
                Event::Position { upto }
            }
            &&& forall|k: int|
                1 <= k < result@.len() ==> match #[trigger] result@[k] {
                    Event::Recalled { number } => unheard_of(*h, listed@, number),
                    Event::Stale { number } => gone_there(*h, listed@, number),
                    _ => false,
                }
            &&& forall|j: int, k: int|
                0 <= j < k < result@.len() && (#[trigger] result@[j]) is Stale ==> (
                #[trigger] result@[k]) is Stale
            &&& forall|i: int|
                0 <= i < listed@.len() && !has_grant(h.grants@, #[trigger] listed@[i])
                    ==> result@.contains(Event::Recalled { number: listed@[i] })
            &&& forall|i: int|
                0 <= i < h.grants@.len() && !listed@.contains((#[trigger] h.grants@[i]).number)
                    ==> result@.contains(Event::Stale { number: h.grants@[i].number })
        },
{
    let mut out: Vec<Event> = Vec::new();
    if rolled_back(upto, h.base) {
        out.push(Event::Failed);
        assert(out@ =~= seq![Event::Failed]);
        return out;
    }
    if outrun(h, listed, upto) {
        out.push(Event::Woke { copy: true });
        assert(out@ =~= seq![Event::Woke { copy: true }]);
        return out;
    }
    if h.rejoining {
        out.push(Event::Greeted { boot: h.boot, upto });
    } else {
        out.push(Event::Position { upto });
    }
    let ghost first = out@[0];
    let mut i: usize = 0;
    while i < listed.len()
        invariant
            i <= listed.len(),
            out@.len() >= 1,
            out@[0] == first,
            !(first is Stale),
            forall|k: int|
                1 <= k < out@.len() ==> match #[trigger] out@[k] {
                    Event::Recalled { number } => unheard_of(*h, listed@, number),
                    _ => false,
                },
            forall|k: int|
                0 <= k < i && !has_grant(h.grants@, #[trigger] listed@[k]) ==> out@.contains(
                    Event::Recalled { number: listed@[k] },
                ),
        decreases listed.len() - i,
    {
        let number = listed[i];
        if call::held(&h.grants, number).is_none() {
            assert(listed@.contains(listed@[i as int]));
            proof {
                push_keeps(out@, Event::Recalled { number });
            }
            out.push(Event::Recalled { number });
        }
        i += 1;
    }
    let ghost recalls = out@;
    let mut j: usize = 0;
    while j < h.grants.len()
        invariant
            j <= h.grants.len(),
            out@.len() >= recalls.len() >= 1,
            out@[0] == first,
            !(first is Stale),
            forall|k: int| 0 <= k < recalls.len() ==> #[trigger] out@[k] == recalls[k],
            forall|k: int|
                1 <= k < recalls.len() ==> match #[trigger] recalls[k] {
                    Event::Recalled { number } => unheard_of(*h, listed@, number),
                    _ => false,
                },
            forall|k: int|
                recalls.len() <= k < out@.len() ==> match #[trigger] out@[k] {
                    Event::Stale { number } => gone_there(*h, listed@, number),
                    _ => false,
                },
            forall|k: int|
                0 <= k < listed@.len() && !has_grant(h.grants@, #[trigger] listed@[k])
                    ==> out@.contains(Event::Recalled { number: listed@[k] }),
            forall|k: int|
                0 <= k < j && !listed@.contains((#[trigger] h.grants@[k]).number) ==> out@.contains(
                    Event::Stale { number: h.grants@[k].number },
                ),
        decreases h.grants.len() - j,
    {
        let number = h.grants[j].number;
        if !among(listed, number) {
            assert(h.grants@[j as int].number == number);
            proof {
                push_keeps(out@, Event::Stale { number });
            }
            out.push(Event::Stale { number });
        }
        j += 1;
    }
    assert forall|a: int, b: int|
        0 <= a < b < out@.len() && (#[trigger] out@[a]) is Stale implies (
    #[trigger] out@[b]) is Stale by {
        if a < recalls.len() {
            assert(out@[a] == recalls[a]);
        }
    }
    out
}

/// Whether the link must say HELLO again, on a new connection: the mount's NFS
/// session is not the one it said it with, or a call was refused because the
/// server does not know who sent it. A grant that is gone is refused STALE,
/// which is another thing.
pub fn hello_again(said: u128, now: u128, refused: Option<u32>) -> (result: bool)
    ensures
        result <==> said != now || (refused matches Some(status) && (status == STALE_CLIENTID
            || status == BADSESSION || status == DEADSESSION)),
{
    if said != now {
        return true;
    }
    match refused {
        Some(status) => status == STALE_CLIENTID || status == BADSESSION || status == DEADSESSION,
        None => false,
    }
}

} // verus!
