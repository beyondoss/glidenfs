//! Which folder is lent: the highest one on the chain a holder works in that
//! nobody else uses, waits for or contended lately.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::Cooled;
use super::Server;
#[cfg(verus_keep_ghost)]
use super::cooling::{claimed, contended, taken};
use super::cooling::{claims, is_contended};
use super::grant::{Ask, Reason};
#[cfg(verus_keep_ghost)]
use super::grant::{refused_for, unplaced, used_below};
#[cfg(verus_keep_ghost)]
use super::{Grant, Waiter};
#[cfg(verus_keep_ghost)]
use crate::ownership::NodeId;
use crate::ownership::{Millis, Node, OwnerId, is_covered, overlaps};

#[cfg(verus_keep_ghost)]
use crate::ownership::{covers, overlapping};

verus! {

/// A plain request at the server that moves nothing, and the client that sent
/// it.
#[derive(Debug)]
pub struct Look {
    pub client: u64,
    pub node: Node,
}

/// Whether `node` is where a request of another client than `asker` is.
pub open spec fn anothers(looks: Seq<Look>, asker: u64, node: Node) -> bool {
    exists|i: int|
        0 <= i < looks.len() && (#[trigger] looks[i]).client != asker && looks[i].node == node
}

/// The requests that bar lending to `asker`: every one of another client. Its
/// own do not: whichever of the two is taken first, such a request runs, as
/// the holder's plain requests under its grant do, and a client that keeps
/// working in a folder would otherwise always refuse itself.
pub fn bars(looks: Vec<Look>, asker: u64) -> (nodes: Vec<Node>)
    ensures
        forall|k: int| 0 <= k < nodes@.len() ==> anothers(looks@, asker, #[trigger] nodes@[k]),
        forall|i: int|
            0 <= i < looks@.len() && (#[trigger] looks@[i]).client != asker ==> nodes@.contains(
                looks@[i].node,
            ),
{
    let ghost all = looks@;
    let mut looks = looks;
    let mut nodes: Vec<Node> = Vec::new();
    while looks.len() > 0
        invariant
            looks.len() <= all.len(),
            looks@ == all.take(looks@.len() as int),
            forall|k: int| 0 <= k < nodes@.len() ==> anothers(all, asker, #[trigger] nodes@[k]),
            forall|i: int|
                looks@.len() <= i < all.len() && (#[trigger] all[i]).client != asker
                    ==> nodes@.contains(all[i].node),
        decreases looks.len(),
    {
        let ghost at = looks@.len() - 1;
        let ghost before = nodes@;
        let look = looks.remove(looks.len() - 1);
        assert(look == all[at]);
        if look.client != asker {
            nodes.push(look.node);
            assert(nodes@[before.len() as int] == all[at].node);
        }
        assert forall|i: int|
            looks@.len() <= i < all.len() && (#[trigger] all[i]).client != asker implies nodes@.contains(
            all[i].node,
        ) by {
            if i == at {
                assert(nodes@[before.len() as int] == all[i].node);
            } else {
                let k = choose|k: int| 0 <= k < before.len() && before[k] == all[i].node;
                assert(nodes@[k] == all[i].node);
            }
        }
    }
    nodes
}

/// Whether `node` may be lent to `who`: no grant and no running move at, above
/// or below it, nobody else using anything at or below it or anything whose
/// folder is not known, and nobody else waiting for, or recently contending, a
/// place that claims it (see [`claimed`](super::cooling::claimed)).
pub open spec fn free(
    grants: Seq<Grant>,
    busy: Seq<Node>,
    held: Seq<Node>,
    moving: Seq<Node>,
    waiters: Seq<Waiter>,
    cooled: Seq<Cooled>,
    who: OwnerId,
    node: Seq<NodeId>,
    now: Millis,
) -> bool {
    &&& forall|i: int| 0 <= i < grants.len() ==> !overlapping((#[trigger] grants[i]).node@, node)
    &&& forall|i: int|
        0 <= i < busy.len() ==> (#[trigger] busy[i])@.len() > 0 && !covers(node, busy[i]@)
    &&& forall|i: int|
        0 <= i < held.len() ==> (#[trigger] held[i])@.len() > 0 && !covers(node, held[i]@)
    &&& forall|i: int| 0 <= i < moving.len() ==> !overlapping((#[trigger] moving[i])@, node)
    &&& forall|i: int|
        0 <= i < waiters.len() && (#[trigger] waiters[i]).who != who ==> !claimed(
            waiters[i].node@,
            waiters[i].moves,
            node,
        )
    &&& !contended(cooled, node, now)
}

/// Somebody else waits for a place that claims `node`.
pub open spec fn waited_on(waiters: Seq<Waiter>, who: OwnerId, node: Seq<NodeId>) -> bool {
    exists|i: int|
        0 <= i < waiters.len() && (#[trigger] waiters[i]).who != who && claimed(
            waiters[i].node@,
            waiters[i].moves,
            node,
        )
}

/// The liveness partner of the refusals: after a take back for `touched`, as
/// [`access`](super::step) leaves the table, a folder the access does not
/// claim and nobody else had any hand on is free once the grant is back.
pub proof fn rest_is_free(
    before: Server,
    after: Server,
    touched: Seq<Node>,
    moves: bool,
    grants: Seq<Grant>,
    busy: Seq<Node>,
    held: Seq<Node>,
    moving: Seq<Node>,
    who: OwnerId,
    node: Seq<NodeId>,
    now: Millis,
)
    requires
        contended(after.cooled@, node, now) ==> contended(before.cooled@, node, now) || taken(
            touched,
            moves,
            node,
        ),
        waited_on(after.waiters@, who, node) ==> waited_on(before.waiters@, who, node) || taken(
            touched,
            moves,
            node,
        ),
        !contended(before.cooled@, node, now),
        !waited_on(before.waiters@, who, node),
        !taken(touched, moves, node),
        forall|i: int| 0 <= i < grants.len() ==> !overlapping((#[trigger] grants[i]).node@, node),
        forall|i: int|
            0 <= i < busy.len() ==> (#[trigger] busy[i])@.len() > 0 && !covers(node, busy[i]@),
        forall|i: int|
            0 <= i < held.len() ==> (#[trigger] held[i])@.len() > 0 && !covers(node, held[i]@),
        forall|i: int| 0 <= i < moving.len() ==> !overlapping((#[trigger] moving[i])@, node),
    ensures
        free(grants, busy, held, moving, after.waiters@, after.cooled@, who, node, now),
{
    assert forall|i: int|
        0 <= i < after.waiters@.len() && (#[trigger] after.waiters@[i]).who != who implies !claimed(
        after.waiters@[i].node@,
        after.waiters@[i].moves,
        node,
    ) by {
        if claimed(after.waiters@[i].node@, after.waiters@[i].moves, node) {
            assert(waited_on(after.waiters@, who, node));
        }
    }
}

/// How far down `chain` something in `nodes` is in use: every start of it up to
/// that length has one at or below it, and none longer has. One look at each, so
/// that the work does not grow with the depth. None where something has no known
/// folder. `compared` counts the ids compared, for the test that bounds it.
pub fn used_to(nodes: &Vec<Node>, chain: &Node) -> (result: (Option<usize>, u64))
    ensures
        result.0 is None <==> unplaced(nodes@),
        result.0 matches Some(far) ==> far <= chain@.len() && forall|d: int|
            1 <= d <= chain@.len() ==> (d <= far <==> used_below(
                nodes@,
                #[trigger] chain@.subrange(0, d),
            )),
{
    let mut far: usize = 0;
    let mut compared: u64 = 0;
    let mut i: usize = 0;
    while i < nodes.len()
        invariant
            i <= nodes.len(),
            far <= chain@.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] nodes@[k])@.len() > 0,
            forall|d: int, k: int|
                1 <= d <= chain@.len() && 0 <= k < i && covers(
                    #[trigger] chain@.subrange(0, d),
                    (#[trigger] nodes@[k])@,
                ) ==> d <= far,
            far > 0 ==> exists|k: int|
                0 <= k < i && covers(chain@.subrange(0, far as int), (#[trigger] nodes@[k])@),
        decreases nodes.len() - i,
    {
        let node = &nodes[i];
        if node.len() == 0 {
            return (None, compared);
        }
        let mut same: usize = 0;
        while same < chain.len() && same < node.len() && chain[same].0 == node[same].0
            invariant
                same <= chain@.len(),
                same <= node@.len(),
                forall|j: int| 0 <= j < same ==> #[trigger] chain@[j] == node@[j],
            decreases chain@.len() - same,
        {
            same += 1;
            compared = compared.saturating_add(1);
        }
        // The one that told them apart.
        if same < chain.len() && same < node.len() {
            compared = compared.saturating_add(1);
        }
        assert forall|d: int| 1 <= d <= chain@.len() && covers(
            #[trigger] chain@.subrange(0, d),
            node@,
        ) implies d <= same by {
            if d > same {
                assert(chain@.subrange(0, d)[same as int] == node@[same as int]);
            }
        }
        if same > far {
            far = same;
            assert(covers(chain@.subrange(0, far as int), nodes@[i as int]@));
        }
        i += 1;
    }
    assert forall|d: int| 1 <= d <= chain@.len() && d <= far implies used_below(
        nodes@,
        #[trigger] chain@.subrange(0, d),
    ) by {
        let k = choose|k: int|
            0 <= k < nodes@.len() && covers(chain@.subrange(0, far as int), (#[trigger] nodes@[k])@);
        assert(covers(chain@.subrange(0, d), nodes@[k]@));
    }
    assert forall|d: int| 1 <= d <= chain@.len() && used_below(
        nodes@,
        #[trigger] chain@.subrange(0, d),
    ) implies d <= far by {
        let k = choose|k: int|
            0 <= k < nodes@.len() && covers(chain@.subrange(0, d), (#[trigger] nodes@[k])@);
    }
    (Some(far), compared)
}

/// Whether something in `nodes` has no known folder, and whether something
/// lies at or below `node`.
fn use_of(nodes: &Vec<Node>, node: &Node) -> (result: (bool, bool))
    ensures
        result.0 == unplaced(nodes@),
        result.1 == used_below(nodes@, node@),
{
    let (mut lost, mut below) = (false, false);
    let mut i: usize = 0;
    while i < nodes.len()
        invariant
            i <= nodes.len(),
            lost == exists|k: int| 0 <= k < i && (#[trigger] nodes@[k])@.len() == 0,
            below == exists|k: int| 0 <= k < i && covers(node@, (#[trigger] nodes@[k])@),
        decreases nodes.len() - i,
    {
        if nodes[i].len() == 0 {
            lost = true;
        }
        if is_covered(node, &nodes[i]) {
            below = true;
        }
        i += 1;
    }
    (lost, below)
}

/// Why the folder `ask` names is not free: the reason a refusal gives. Where
/// not even the folder itself is free, nothing above it is.
pub(super) fn why(s: &Server, ask: &Ask, _now: Millis) -> (reason: Reason)
    requires
        !free(
            s.grants@,
            ask.busy@,
            ask.held@,
            ask.moving@,
            s.waiters@,
            s.cooled@,
            ask.owner,
            ask.chain@,
            _now,
        ),
    ensures
        refused_for(*s, *ask, reason, _now),
{
    let chain = &ask.chain;
    let mut i: usize = 0;
    while i < s.grants.len()
        invariant
            i <= s.grants.len(),
            chain == &ask.chain,
            forall|k: int| 0 <= k < i ==> !overlapping((#[trigger] s.grants@[k]).node@, chain@),
        decreases s.grants.len() - i,
    {
        if overlaps(&s.grants[i].node, chain) {
            let own = s.grants[i].owner.0 == ask.owner.0;
            return if own { Reason::OverlapOwn } else { Reason::OverlapOther };
        }
        i += 1;
    }
    let (running_lost, running_below) = use_of(&ask.busy, chain);
    let (held_lost, held_below) = use_of(&ask.held, chain);
    if running_lost || held_lost {
        return Reason::BusyUnplaced;
    }
    if running_below {
        return Reason::BusyRunning;
    }
    if held_below {
        return Reason::BusyHeld;
    }
    let mut i: usize = 0;
    while i < ask.moving.len()
        invariant
            i <= ask.moving.len(),
            chain == &ask.chain,
            forall|k: int| 0 <= k < i ==> !overlapping((#[trigger] ask.moving@[k])@, chain@),
        decreases ask.moving.len() - i,
    {
        if overlaps(&ask.moving[i], chain) {
            return Reason::Moving;
        }
        i += 1;
    }
    let mut i: usize = 0;
    while i < s.waiters.len()
        invariant
            i <= s.waiters.len(),
            chain == &ask.chain,
            forall|k: int|
                0 <= k < i && (#[trigger] s.waiters@[k]).who != ask.owner ==> !claimed(
                    s.waiters@[k].node@,
                    s.waiters@[k].moves,
                    chain@,
                ),
        decreases s.waiters.len() - i,
    {
        if s.waiters[i].who.0 != ask.owner.0 && claims(&s.waiters[i].node, s.waiters[i].moves, chain) {
            assert(waited_on(s.waiters@, ask.owner, chain@));
            return Reason::Waiter;
        }
        i += 1;
    }
    assert(forall|k: int| 0 <= k < ask.busy@.len() ==> (#[trigger] ask.busy@[k])@.len() > 0 && !covers(chain@, ask.busy@[k]@));
    assert(forall|k: int| 0 <= k < ask.held@.len() ==> (#[trigger] ask.held@[k])@.len() > 0 && !covers(chain@, ask.held@[k]@));
    Reason::Cooled
}

/// Whether `node` is free where nothing in use is at or below it, which
/// [`used_to`] answers.
fn is_free(
    s: &Server,
    moving: &Vec<Node>,
    who: OwnerId,
    node: &Node,
    now: Millis,
) -> (result: bool)
    ensures
        result == free(
            s.grants@,
            Seq::empty(),
            Seq::empty(),
            moving@,
            s.waiters@,
            s.cooled@,
            who,
            node@,
            now,
        ),
{
    let mut i: usize = 0;
    while i < s.grants.len()
        invariant
            i <= s.grants.len(),
            forall|k: int| 0 <= k < i ==> !overlapping((#[trigger] s.grants@[k]).node@, node@),
        decreases s.grants.len() - i,
    {
        if overlaps(&s.grants[i].node, node) {
            return false;
        }
        i += 1;
    }
    let mut i: usize = 0;
    while i < moving.len()
        invariant
            i <= moving.len(),
            forall|k: int| 0 <= k < i ==> !overlapping((#[trigger] moving@[k])@, node@),
        decreases moving.len() - i,
    {
        if overlaps(&moving[i], node) {
            return false;
        }
        i += 1;
    }
    let mut i: usize = 0;
    while i < s.waiters.len()
        invariant
            i <= s.waiters.len(),
            forall|k: int|
                0 <= k < i && (#[trigger] s.waiters@[k]).who != who ==> !claimed(
                    s.waiters@[k].node@,
                    s.waiters@[k].moves,
                    node@,
                ),
        decreases s.waiters.len() - i,
    {
        if s.waiters[i].who.0 != who.0 && claims(&s.waiters[i].node, s.waiters[i].moves, node) {
            return false;
        }
        i += 1;
    }
    !is_contended(&s.cooled, node, now)
}

/// The first `depth` nodes of `chain`.
pub fn prefix(chain: &Node, depth: usize) -> (result: Node)
    requires
        depth <= chain@.len(),
    ensures
        result@ == chain@.subrange(0, depth as int),
{
    let mut node = Vec::new();
    let mut i: usize = 0;
    while i < depth
        invariant
            i <= depth <= chain@.len(),
            node@ == chain@.subrange(0, i as int),
        decreases depth - i,
    {
        node.push(chain[i]);
        i += 1;
        assert(node@ =~= chain@.subrange(0, i as int));
    }
    node
}

/// How far down `chain` something that runs or is open lies: [`used_to`] of
/// both. None where one of them has no known folder.
fn in_use_to(busy: &Vec<Node>, held: &Vec<Node>, chain: &Node) -> (result: Option<usize>)
    ensures
        result is None ==> unplaced(busy@) || unplaced(held@),
        result matches Some(far) ==> far <= chain@.len() && !unplaced(busy@) && !unplaced(held@)
            && forall|d: int|
                1 <= d <= chain@.len() ==> (d <= far <==> used_below(
                    busy@,
                    #[trigger] chain@.subrange(0, d),
                ) || used_below(held@, chain@.subrange(0, d))),
{
    match (used_to(busy, chain).0, used_to(held, chain).0) {
        (Some(running), Some(opened)) => {
            let far = if running > opened { running } else { opened };
            assert forall|d: int| 1 <= d <= chain@.len() implies (d <= far <==> used_below(
                busy@,
                #[trigger] chain@.subrange(0, d),
            ) || used_below(held@, chain@.subrange(0, d))) by {
                assert(d <= running <==> used_below(busy@, chain@.subrange(0, d)));
                assert(d <= opened <==> used_below(held@, chain@.subrange(0, d)));
            }
            Some(far)
        },
        _ => None,
    }
}

/// Whether `node`, at and below which nothing runs or is open, is free.
#[allow(unused_variables, reason = "busy and held are read only by the proof")]
fn free_below(
    s: &Server,
    busy: &Vec<Node>,
    held: &Vec<Node>,
    moving: &Vec<Node>,
    who: OwnerId,
    node: &Node,
    now: Millis,
) -> (result: bool)
    requires
        !unplaced(busy@),
        !unplaced(held@),
        !used_below(busy@, node@),
        !used_below(held@, node@),
    ensures
        result == free(
            s.grants@,
            busy@,
            held@,
            moving@,
            s.waiters@,
            s.cooled@,
            who,
            node@,
            now,
        ),
{
    assert forall|i: int| 0 <= i < busy@.len() implies (#[trigger] busy@[i])@.len() > 0 && !covers(
        node@,
        busy@[i]@,
    ) by {}
    assert forall|i: int| 0 <= i < held@.len() implies (#[trigger] held@[i])@.len() > 0 && !covers(
        node@,
        held@[i]@,
    ) by {}
    is_free(s, moving, who, node, now)
}

/// No start of `chain` of at most `upto` nodes is free.
pub open spec fn none_free(
    s: Server,
    busy: Seq<Node>,
    held: Seq<Node>,
    moving: Seq<Node>,
    who: OwnerId,
    chain: Seq<NodeId>,
    upto: int,
    now: Millis,
) -> bool {
    forall|d: int|
        1 <= d <= upto ==> !free(
            s.grants@,
            busy,
            held,
            moving,
            s.waiters@,
            s.cooled@,
            who,
            #[trigger] chain.subrange(0, d),
            now,
        )
}

/// How much of `chain` to lend `who`: the shortest free start of it, that is
/// the highest free folder. None if even the folder itself is not free.
pub fn lend(
    s: &Server,
    busy: &Vec<Node>,
    held: &Vec<Node>,
    moving: &Vec<Node>,
    who: OwnerId,
    chain: &Node,
    now: Millis,
) -> (result: Option<usize>)
    ensures
        result matches Some(d) ==> 1 <= d <= chain@.len() && free(
            s.grants@,
            busy@,
            held@,
            moving@,
            s.waiters@,
            s.cooled@,
            who,
            chain@.subrange(0, d as int),
            now,
        ),
        none_free(*s, busy@, held@, moving@, who, chain@, match result {
            Some(found) => found - 1,
            None => chain@.len() as int,
        }, now),
{
    // What is in use bars every start of the chain down to where it lies, so
    // the depths below that are the ones to look at.
    let first = match in_use_to(busy, held, chain) {
        Some(first) => first,
        None => {
            assert(unplaced(busy@) || unplaced(held@));
            return None;
        },
    };
    assert forall|d: int| 1 <= d <= first implies !free(
        s.grants@,
        busy@,
        held@,
        moving@,
        s.waiters@,
        s.cooled@,
        who,
        #[trigger] chain@.subrange(0, d),
        now,
    ) by {
        assert(used_below(busy@, chain@.subrange(0, d)) || used_below(
            held@,
            chain@.subrange(0, d),
        ));
    }
    let mut depth = first;
    while depth < chain.len()
        invariant
            first <= depth <= chain@.len(),
            !unplaced(busy@),
            !unplaced(held@),
            forall|d: int|
                1 <= d <= chain@.len() ==> (d <= first <==> used_below(
                    busy@,
                    #[trigger] chain@.subrange(0, d),
                ) || used_below(held@, chain@.subrange(0, d))),
            none_free(*s, busy@, held@, moving@, who, chain@, depth as int, now),
        decreases chain@.len() - depth,
    {
        depth += 1;
        let node = prefix(chain, depth);
        assert(!used_below(busy@, chain@.subrange(0, depth as int)));
        assert(!used_below(held@, chain@.subrange(0, depth as int)));
        if free_below(s, busy, held, moving, who, &node, now) {
            return Some(depth);
        }
    }
    None
}

}
