//! What may leave the log. An entry is what a successor answers its request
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

/// Whether a lost log may be set aside, which takes every entry with it:
/// not while a request still waits to be answered from one (`awaited`).
pub fn sets_aside(h: &Holder, awaited: bool) -> (result: bool)
    ensures
        result <==> h.lost && !awaited,
{
    h.lost && !awaited
}

}
