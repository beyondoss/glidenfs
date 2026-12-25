//! What may leave the log, and how what it made may be named. An entry is what a successor answers its request
//! from, so it stays until the request has its answer, however durable the
//! change is: without it the request runs again.
use vstd::prelude::*;

use super::{Holder, Position};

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

/// Whether an object's handle may name it in anything sent. `create` is where
/// the entry that made it is, if this log made it. Until the server holds that
/// durably (`durable`), a crash of the server can undo the object and the repeat
/// of the entry makes another, so only its id names it.
pub fn named_by_handle(create: Option<Position>, durable: Position) -> (result: bool)
    ensures
        result <==> (create matches Some(at) ==> at.0 <= durable.0),
{
    match create {
        Some(at) => at.0 <= durable.0,
        None => true,
    }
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
