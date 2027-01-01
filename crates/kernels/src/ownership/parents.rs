//! Which folder a file is in, as far as the server remembers.
//!
//! Only a file with one name is remembered; a link, or a remove or rename of a
//! file with more names, makes it not known. Not known is the empty chain,
//! which may be in any folder: all that others were lent is taken back, but
//! for the grants whose index ([`places`]) says the file is not under them.
//!
//! Whether an owner's own change of a file's data may run under a grant is
//! another question ([`reach`]): a file with two names is in no one folder for
//! others, and still the holder's to write where it reached it.
#![allow(
    clippy::indexing_slicing,
    clippy::ptr_arg,
    reason = "Verus proves every index in bounds and reads `Vec` directly"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

use super::GrantId;
use super::Node;
#[cfg(verus_keep_ghost)]
use super::NodeId;
#[cfg(verus_keep_ghost)]
use super::OwnerId;
#[cfg(verus_keep_ghost)]
use super::covers;
#[cfg(verus_keep_ghost)]
use super::overlapping;
use super::server::{Grant, prefix};
#[cfg(verus_keep_ghost)]
use super::server::{disjoint, in_the_way};

verus! {

/// What the index of one grant says of a file. A complete index names every
/// object under the grant's folder; that is the shell's to keep.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Indexed {
    /// The index names every object under the grant's folder.
    pub complete: bool,
    /// The file is one of them.
    pub holds: bool,
}

/// What one grant's index answers of a file: `whole`, its walk has ended;
/// `listed`, the file is in it. A walk not ended rules nothing out.
pub fn answer(whole: bool, listed: bool) -> (result: Indexed)
    ensures
        result.complete == whole,
        result.holds == (whole && listed),
{
    Indexed { complete: whole, holds: whole && listed }
}

/// What [`passes`] answers: only past one that waits, and was lent later.
pub open spec fn goes_past(mine: GrantId, other: GrantId, waits: bool) -> bool {
    waits && mine.0 < other.0
}

/// Whether the give-back of grant `mine`, of a file with no known folder,
/// goes past the grant `other`. Only where that one `waits` too: its holder
/// told the server that it is ready to give it back, so nothing more is
/// answered under it. Of two that wait, the one lent first goes.
pub fn passes(mine: GrantId, other: GrantId, waits: bool) -> (result: bool)
    ensures
        result == goes_past(mine, other, waits),
{
    waits && mine.0 < other.0
}

/// Give-backs never all wait for one another: of any that wait, one goes past
/// every other.
pub proof fn one_goes(waiting: Seq<GrantId>) -> (first: int)
    requires
        waiting.len() > 0,
        forall|i: int, j: int|
            0 <= i < j < waiting.len() ==> (#[trigger] waiting[i]).0 != (#[trigger] waiting[j]).0,
    ensures
        0 <= first < waiting.len(),
        forall|other: int|
            0 <= other < waiting.len() && other != first ==> goes_past(
                waiting[first],
                #[trigger] waiting[other],
                true,
            ),
    decreases waiting.len(),
{
    if waiting.len() == 1 {
        0
    } else {
        let last = waiting.len() - 1;
        let before = waiting.drop_last();
        assert forall|i: int, j: int| 0 <= i < j < before.len() implies (#[trigger] before[i]).0 != (
        #[trigger] before[j]).0 by {
            assert(waiting[i].0 != waiting[j].0);
        }
        let first = one_goes(before);
        assert(waiting[first].0 != waiting[last].0);
        assert forall|other: int| 0 <= other < last && other != first implies waiting[first].0 < (
        #[trigger] waiting[other]).0 by {
            assert(before[other] == waiting[other]);
        }
        if waiting[last].0 < waiting[first].0 {
            last
        } else {
            first
        }
    }
}

/// Whether the file must be taken to lie under the grant.
pub open spec fn needs(index: Indexed) -> bool {
    !index.complete || index.holds
}

/// Whether `node` is one of `places`.
pub open spec fn placed(places: Seq<Node>, node: Seq<NodeId>) -> bool {
    exists|k: int| 0 <= k < places.len() && (#[trigger] places[k])@ == node
}

/// Whether some grant at `node` needs its file taken to lie under it.
pub open spec fn needed_at(grants: Seq<Grant>, index: Seq<Indexed>, node: Seq<NodeId>) -> bool {
    exists|i: int|
        0 <= i < grants.len() && needs(#[trigger] index[i]) && grants[i].node@ == node
}

/// Whether every grant needs its file taken to lie under it.
pub open spec fn all_need(index: Seq<Indexed>) -> bool {
    forall|i: int| 0 <= i < index.len() ==> needs(#[trigger] index[i])
}

/// The places an access to `chain` is asked at, `index` saying for each grant
/// whether the file is under it. A known chain is itself. A file with no known
/// folder is at the folders of the grants that may hold it, and nowhere else;
/// with no grant ruled out it stays the empty chain.
pub fn places(chain: Node, grants: &Vec<Grant>, index: &Vec<Indexed>) -> (result: Vec<Node>)
    requires
        index@.len() == grants@.len(),
    ensures
        chain@.len() > 0 || all_need(index@) ==> result@.len() == 1 && result@[0]@ == chain@,
        chain@.len() == 0 && !all_need(index@) ==> (forall|i: int|
            0 <= i < grants@.len() && needs(#[trigger] index@[i]) ==> placed(
                result@,
                grants@[i].node@,
            )) && forall|k: int|
            0 <= k < result@.len() ==> needed_at(grants@, index@, (#[trigger] result@[k])@),
{
    let mut all = true;
    let mut i: usize = 0;
    while i < index.len()
        invariant
            i <= index.len(),
            all == forall|k: int| 0 <= k < i ==> needs(#[trigger] index@[k]),
        decreases index.len() - i,
    {
        if index[i].complete && !index[i].holds {
            all = false;
        }
        i += 1;
    }
    let mut result: Vec<Node> = Vec::new();
    if chain.len() > 0 || all {
        result.push(chain);
        return result;
    }
    let mut i: usize = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            index@.len() == grants@.len(),
            forall|k: int|
                0 <= k < i && needs(#[trigger] index@[k]) ==> placed(result@, grants@[k].node@),
            forall|k: int|
                0 <= k < result@.len() ==> needed_at(grants@, index@, (#[trigger] result@[k])@),
        decreases grants.len() - i,
    {
        if !index[i].complete || index[i].holds {
            let node = prefix(&grants[i].node, grants[i].node.len());
            assert(node@ =~= grants@[i as int].node@);
            let ghost before = result@;
            result.push(node);
            assert(result@[before.len() as int]@ == grants@[i as int].node@);
            assert forall|k: int| 0 <= k <= i && needs(#[trigger] index@[k]) implies placed(
                result@,
                grants@[k].node@,
            ) by {
                if k < i {
                    let at = choose|at: int|
                        0 <= at < before.len() && (#[trigger] before[at])@ == grants@[k].node@;
                    assert(result@[at] == before[at]);
                }
            }
            assert forall|k: int| 0 <= k < result@.len() implies needed_at(
                grants@,
                index@,
                (#[trigger] result@[k])@,
            ) by {
                if k < before.len() {
                    assert(result@[k] == before[k]);
                } else {
                    assert(needs(index@[i as int]));
                }
            }
        }
        i += 1;
    }
    result
}

/// A file with no known folder waits for no grant ruled out: whatever stands
/// in the way of an access asked at its [`places`] is a grant whose index is
/// not complete or holds the file. So a plain request, a reclaim and an ADOPT
/// never wait for a holder whose complete index lacks it.
pub proof fn waits_for_what_may_hold_it(
    grants: Seq<Grant>,
    index: Seq<Indexed>,
    asked: Seq<Node>,
    who: OwnerId,
    g: int,
    t: int,
)
    requires
        index.len() == grants.len(),
        disjoint(grants),
        0 <= g < grants.len(),
        0 <= t < asked.len(),
        !all_need(index) ==> needed_at(grants, index, asked[t]@),
        in_the_way(grants[g], who, asked[t]@, false, false),
    ensures
        needs(index[g]),
{
    if !all_need(index) {
        let i = choose|i: int|
            0 <= i < grants.len() && needs(#[trigger] index[i]) && grants[i].node@ == asked[t]@;
        assert(covers(grants[i].node@, grants[i].node@));
        // Grants do not overlap, so the one in the way is that one.
        if g < i {
            assert(!overlapping(grants[g].node@, grants[i].node@));
        } else if i < g {
            assert(!overlapping(grants[i].node@, grants[g].node@));
        }
        assert(g == i);
    }
}

/// One owner of a file at a time, a file with no known folder included: once
/// the access is admitted at its [`places`] (no grant of `after` in the way of
/// any, as `server::step` ensures of `Admit`), every grant still there whose
/// folder may hold the file is the asker's own.
pub proof fn no_owner_left(
    grants: Seq<Grant>,
    index: Seq<Indexed>,
    asked: Seq<Node>,
    after: Seq<Grant>,
    who: OwnerId,
    i: int,
)
    requires
        index.len() == grants.len(),
        0 <= i < grants.len(),
        needs(index[i]),
        after.contains(grants[i]),
        all_need(index) ==> asked.len() == 1 && asked[0]@.len() == 0,
        !all_need(index) ==> placed(asked, grants[i].node@),
        forall|g: int, t: int|
            0 <= g < after.len() && 0 <= t < asked.len() ==> !in_the_way(
                #[trigger] after[g],
                who,
                (#[trigger] asked[t])@,
                false,
                false,
            ),
    ensures
        grants[i].owner == who,
{
    let g = choose|g: int| 0 <= g < after.len() && after[g] == grants[i];
    if all_need(index) {
        assert(!in_the_way(after[g], who, asked[0]@, false, false));
    } else {
        let t = choose|t: int| 0 <= t < asked.len() && (#[trigger] asked[t])@ == grants[i].node@;
        assert(!in_the_way(after[g], who, asked[t]@, false, false));
        assert(covers(grants[i].node@, grants[i].node@));
    }
}

/// How many more inodes may go into one principal's indexes: `total` are held
/// by all indexes, `own` by this principal's, and `budget` is the most of all.
/// One principal has at most half, so it cannot switch the narrowing off for
/// the others. An index refused room is not complete: its grant is needed for
/// every file ([`places`]).
pub fn index_room(total: usize, own: usize, budget: usize) -> (result: usize)
    ensures
        total <= budget && own <= budget / 2 ==> total + result <= budget && own + result <= budget
            / 2,
        result > 0 <==> total < budget && own < budget / 2,
{
    let all = budget.saturating_sub(total);
    let mine = (budget / 2).saturating_sub(own);
    if all < mine {
        all
    } else {
        mine
    }
}

/// What an access to a file touches, from its count of names and the folder
/// chain remembered for it.
pub fn touched(links: u64, remembered: Option<Node>) -> (result: Node)
    ensures
        links == 1 && remembered is Some ==> result == remembered->0,
        !(links == 1 && remembered is Some) ==> result@.len() == 0,
{
    match remembered {
        Some(chain) => if links == 1 {
            chain
        } else {
            Vec::new()
        },
        None => Vec::new(),
    }
}

/// Where the folder a handle names lies, from its count of names, read after
/// the chain was climbed, and that chain. A folder removed while somebody
/// still has it open climbs `..` to where it was, and lies nowhere: a grant
/// over it would cover nothing, and its holder could not give it back.
pub fn folder(links: u64, climbed: Node) -> (result: Node)
    ensures
        links > 0 ==> result == climbed,
        links == 0 ==> result@.len() == 0,
{
    if links == 0 {
        Vec::new()
    } else {
        climbed
    }
}

/// The stamps of the latest changes of names that may have made a chain wrong.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Since {
    /// The latest change after which a folder may sit elsewhere.
    pub folders: u64,
    /// The latest change of a name of the object the chain ends in.
    pub object: u64,
}

/// Whether a chain read at `read_at` still says where its object is, at `now`.
/// A request's own change of a name (`own`) leaves its object within what the
/// request claims: its chain and the folders it takes a name in.
pub open spec fn still_placed(read_at: u64, now: u64, since: Since, own: bool) -> bool {
    read_at <= now && since.folders <= read_at && (own || since.object <= read_at)
}

/// Where a request that is still running counts as being, for a grant: where
/// its chain said, unless a folder may have moved since `read_at`, when the
/// chain was about to be read, or another request changed a name of the object
/// itself. Then what it has its hands on may be anywhere: the empty chain, over
/// which nothing is lent. A change of a file's name moves no folder.
pub fn running_at(chain: Node, read_at: u64, now: u64, since: Since, own: bool) -> (result: Node)
    ensures
        still_placed(read_at, now, since, own) ==> result@ == chain@,
        !still_placed(read_at, now, since, own) ==> result@.len() == 0,
        // No folder that may have moved is vouched for, whoever moved it.
        since.folders > read_at ==> result@.len() == 0,
{
    if read_at <= now && since.folders <= read_at && (own || since.object <= read_at) {
        chain
    } else {
        Vec::new()
    }
}

/// Whether what a plain request was placed by is read again before anything
/// is decided. `takes`: it takes a name away; `ended`: a request that took one
/// has ended since it was read. `folders`: the latest change after which a
/// folder may sit elsewhere; `read_at`: when its chains were about to be read.
/// A folder moved since may have carried what the request reaches under a
/// folder lent since: admitted on the chain read before, it would run there
/// behind the holder's back, whether it takes a name or not.
pub fn read_again(takes: bool, ended: bool, folders: u64, read_at: u64) -> (result: bool)
    ensures
        result == ((takes && ended) || folders > read_at),
{
    (takes && ended) || folders > read_at
}

/// Whether what a request claimed for a name it takes is still right, asked
/// once the claim is made. `claimed`: the inode of the folder the name showed
/// when the request was placed; `shows`: of the folder it shows now; `None`
/// where it shows no folder. From the claim on nothing below the folder of the
/// name is lent anew, but a folder put under the name before that (a mkdir, an
/// owner's log) may have been lent already, and was not asked about: the
/// request is then placed again.
pub fn claim_stands(claimed: Option<u64>, shows: Option<u64>) -> (stands: bool)
    ensures
        stands <==> shows is None || shows == claimed,
{
    match shows {
        None => true,
        Some(folder) => match claimed {
            Some(asked) => asked == folder,
            None => false,
        },
    }
}

/// The folder a node's record gives, once that folder has been listed under the
/// grant the node is claimed under; 0 is no folder. `parent`: one the record
/// gives. `listed`: the listing of `folder` named the node. A record outlives
/// the worker that learnt the names, and a listing drops only names the worker
/// had: a record alone claims nothing, and a change claimed by it ends the log
/// ([`reach`]) once another client has moved the file.
pub fn vouched(parent: u64, folder: u64, listed: bool) -> (result: u64)
    ensures
        result == if parent == folder && !listed { 0 } else { parent },
{
    if parent == folder && !listed {
        0
    } else {
        parent
    }
}

/// Whether a holder may claim a change by the names it has of a node under
/// `grant`: only if it has looked at them under that very grant. While a
/// folder is not lent, others may move what is below it, and the server refuses
/// a change claimed by a name the file no longer has ([`reach`]), which ends
/// the log.
pub fn may_claim(seen: Option<GrantId>, grant: GrantId) -> (result: bool)
    ensures
        result == (seen == Some(grant)),
{
    match seen {
        Some(seen) => seen.0 == grant.0,
        None => false,
    }
}

/// What becomes of an owner's change of a file.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Reach {
    /// The change may run.
    Run,
    /// The holder looks the file up by name under its grant and sends again.
    Look,
    /// Refused: it is in a folder that was not lent.
    Refuse,
}

/// `links`: the file's names. `known`: whether the one folder remembered for
/// it lies under what was lent. `seen`: whether the owner itself reached it in
/// a folder under this grant. Only a file with one name is in one folder, so
/// only for such a file does `known` say anything.
pub fn reach(links: u64, known: Option<bool>, seen: bool) -> (result: Reach)
    ensures
        result is Run <==> (links == 1 && known == Some(true)) || (!(links == 1 && known is Some)
            && seen),
        result is Refuse <==> links == 1 && known == Some(false),
{
    match known {
        Some(covered) if links == 1 => if covered {
            Reach::Run
        } else {
            Reach::Refuse
        },
        _ => if seen {
            Reach::Run
        } else {
            Reach::Look
        },
    }
}

}
