//! What may leave the log. An entry is what a successor answers its request
//! from, so it stays until the request has its answer, however durable the
//! change is: without it the request runs again.
use alloc::vec::Vec;
use vstd::prelude::*;

use super::answers::among;
#[cfg(verus_keep_ghost)]
use super::end;
use super::{Holder, Position};
use crate::ownership::GrantId;

verus! {

/// Whether the entry at `position` may leave the log: the server holds it
/// durably (`durable`), the request that logged it is not waiting for its
/// answer (`awaited`), and no create at or before it still waits for the
/// server's handle (`unhandled`, the first such).
pub fn leaves(position: Position, durable: Position, unhandled: Option<Position>, awaited: bool) -> (result:
    bool)
    ensures
        result <==> position.0 <= durable.0 && !awaited && (unhandled matches Some(first)
            ==> position.0 < first.0),
{
    let handled = match unhandled {
        Some(first) => position.0 < first.0,
        None => true,
    };
    position.0 <= durable.0 && !awaited && handled
}

/// How much of what the server says it has (`said`) the holder takes: never
/// past a create it has no handle for (`unhandled`, the first such). The
/// answer that gave the handle may be lost, with the worker or the connection,
/// and only an entry the holder still counts as unsent is sent and answered
/// again. So a create is applied, or durable, only together with its handle.
/// One already durable (at or before `durable`) is left out: nothing sends it
/// again, and holding back for it would stop the log for good.
pub fn heard(said: Position, durable: Position, unhandled: Option<Position>) -> (result: Position)
    ensures
        result.0 <= said.0,
        unhandled matches Some(first) ==> durable.0 < first.0 && first.0 <= said.0 ==> result.0
            == first.0 - 1,
        unhandled matches Some(first) ==> !(durable.0 < first.0 && first.0 <= said.0) ==> result
            == said,
        unhandled is None ==> result == said,
{
    match unhandled {
        Some(first) if durable.0 < first.0 && first.0 <= said.0 => Position(first.0 - 1),
        _ => said,
    }
}

/// Whether a create with no handle is still waited for: only while it is past
/// what the server holds durably (`durable`), for nothing at or before that is
/// sent again. A new boot is greeted past creates it has no handle for.
pub fn waits(create: Position, durable: Position) -> (result: bool)
    ensures
        result <==> create.0 > durable.0,
{
    create.0 > durable.0
}

/// Whether no handle will ever come for the create at `create`: the server
/// said it is taken (`taken`, how far it has applied) and gave none (`named`).
/// Sent again it would be told the same, the object being gone or forgotten.
pub fn never_named(create: Position, taken: Position, named: bool) -> (result: bool)
    ensures
        result <==> !named && create.0 <= taken.0,
{
    !named && create.0 <= taken.0
}

/// Whether the server is behind what it said before: it says `said` to a
/// request sent when the holder already knew `known` to be durable. Its disk or
/// its table of owners went back, and nothing sent would be taken.
pub fn rolled_back(said: Position, known: Position) -> (result: bool)
    ensures
        result <==> said.0 < known.0,
{
    said.0 < known.0
}

/// Some grant the holder has is one the server lists (`listed`).
pub open spec fn holds_listed(h: Holder, listed: Seq<GrantId>) -> bool {
    exists|i: int| 0 <= i < h.grants@.len() && listed.contains((#[trigger] h.grants@[i]).number)
}

/// Whether the server has applied more (`said`, its answer to HELLO) than the
/// log holds, while it still lists a grant the holder has (`listed`) and the
/// guest has not booted again. Another machine has used the id since: this is
/// a copy of it, told so or not.
///
/// A grant still listed was the holder's all along, so the server's log of this
/// id is the one it has known since. The content of a position is fixed once
/// logged and logged before it is sent, so a server no further than the log's
/// end has run only this holder's own past. With no grant of its own listed
/// the holder is not asked: what it had is gone, which it hears as that, and
/// the server's log may be a new one that starts further on.
///
/// Asked before anything more is logged: what this one would log at those
/// positions the server would take for run already.
pub fn outrun(h: &Holder, listed: &Vec<GrantId>, said: Position) -> (result: bool)
    ensures
        result <==> !h.rejoining && said.0 > end(*h) && holds_listed(*h, listed@),
{
    if h.rejoining || said.0 <= h.base.0 || said.0 - h.base.0 <= h.entries.len() as u64 {
        return false;
    }
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            !h.rejoining,
            said.0 > end(*h),
            forall|k: int| 0 <= k < i ==> !listed@.contains((#[trigger] h.grants@[k]).number),
        decreases h.grants.len() - i,
    {
        if among(listed, h.grants[i].number) {
            assert(listed@.contains(h.grants@[i as int].number));
            return true;
        }
        i += 1;
    }
    false
}

/// Whether a lost log may be set aside, which takes every entry with it:
/// not while a request still waits to be answered from one (`awaited`).
pub fn sets_aside(h: &Holder, awaited: bool) -> (result: bool)
    ensures
        result <==> h.lost && !awaited,
{
    h.lost && !awaited
}

}
