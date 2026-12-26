//! How long a create is named by the holder's own id, and how long the server
//! keeps what that id is.
//!
//! The server keeps `id -> object` for a create only while what it has applied
//! is within [`WINDOW`] log positions past it, and drops it by position as
//! entries run: no message says so. A holder names the object by its handle
//! once it has read the create's reply or the create is durable, by its id only
//! at a position inside the window, and otherwise waits for the reply. So a
//! call that can still run never finds its id gone, in any order of arrival.
use vstd::prelude::*;

use super::Position;

verus! {

/// The log positions past a create at which it may still be named by id.
pub const WINDOW: u64 = 256;

/// The create at `create` may be named by id in the entry at `at`.
pub open spec fn names_by_id(create: Position, at: Position) -> bool {
    at.0 <= create.0 + WINDOW
}

/// The server, having applied `applied`, still has the id of the create at
/// `create`.
pub open spec fn held(create: Position, applied: Position) -> bool {
    applied.0 < create.0 + WINDOW
}

/// Whether the entry at `at` may name the create at `create` by its id.
pub fn may_name_by_id(create: Position, at: Position) -> (result: bool)
    ensures
        result == names_by_id(create, at),
{
    at.0.saturating_sub(create.0) <= WINDOW
}

/// Whether the server keeps the id of the create at `create` once it has
/// applied `applied`.
pub fn keeps(create: Position, applied: Position) -> (result: bool)
    ensures
        result == held(create, applied),
{
    applied.0.saturating_sub(create.0) < WINDOW
}

/// Safety: an entry named by id that has not run finds the id.
pub proof fn a_named_create_is_kept(create: Position, at: Position, applied: Position)
    requires
        names_by_id(create, at),
        applied.0 < at.0,
    ensures
        held(create, applied),
{
}

/// How an entry names an object.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Naming {
    /// By the server's handle.
    Handle,
    /// By the id the holder made it under.
    Id,
    /// Not yet: the entry is sent once the create's reply has been read.
    Wait,
}

/// What [`naming`] decides.
pub open spec fn named_as(create: Option<Position>, durable: Position, read: bool, at: Position) -> Naming {
    match create {
        None => Naming::Handle,
        Some(create) => if read || create.0 <= durable.0 {
            Naming::Handle
        } else if names_by_id(create, at) {
            Naming::Id
        } else {
            Naming::Wait
        },
    }
}

/// How the entry at `at` names an object. `create` is where the entry that made
/// it is, if this log made it; `durable` how far the server holds the log for
/// good; `read` whether the handle it answered was read from the server
/// instance that answers now.
pub fn naming(create: Option<Position>, durable: Position, read: bool, at: Position) -> (result: Naming)
    ensures
        result == named_as(create, durable, read, at),
{
    let Some(create) = create else {
        return Naming::Handle;
    };
    if read || create.0 <= durable.0 {
        Naming::Handle
    } else if may_name_by_id(create, at) {
        Naming::Id
    } else {
        Naming::Wait
    }
}

/// Liveness: an entry held at the window waits for one reply, the create's,
/// and for nothing of another log. It is held only past the window.
pub proof fn a_held_entry_waits_for_one_reply(
    create: Position,
    durable: Position,
    read: bool,
    at: Position,
)
    ensures
        named_as(Some(create), durable, true, at) == Naming::Handle,
        named_as(Some(create), durable, read, at) == Naming::Wait ==> !read && at.0 > create.0
            + WINDOW,
{
}

/// Whether a holder forgets the handle of the create at `create`, to ask for it
/// again: the server instance changed, and the create may not have survived.
pub fn forgets_handle(create: Position, durable: Position, instance_changed: bool) -> (result: bool)
    ensures
        result == (instance_changed && create.0 > durable.0),
{
    instance_changed && create.0 > durable.0
}

} // verus!
