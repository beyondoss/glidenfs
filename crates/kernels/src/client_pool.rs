//! The client's one set of threads over all its mounts: who waits for the
//! next request, and how many of one mount's run at once.
//!
//! A mount is read by one thread at a time (its device is armed in the event
//! set, or a thread has the event), and at most `ceiling` of its requests run.
//! A request that blocks keeps its thread, so the set grows: whoever takes the
//! last waiting thread makes another first. So a mount whose server is gone
//! holds at most `ceiling` threads, and every other mount still finds one.
use vstd::prelude::*;

verus! {

/// Threads that wait for work however long nothing comes.
pub const SPARE: usize = 2;

/// A thread took work and leaves `idle` waiting: make one more.
pub fn grows(idle: usize) -> (grow: bool)
    ensures grow == (idle == 0),
{
    idle == 0
}

/// A thread found nothing to do for a while, with `idle` waiting, itself
/// among them: end it.
pub fn retires(idle: usize) -> (retire: bool)
    ensures
        retire == (idle > SPARE),
        retire ==> idle - 1 >= SPARE,
{
    idle > SPARE
}

/// A request of a mount with `busy` running was read, and is about to run.
/// `arm`: have the next one read meanwhile.
pub fn taken(busy: usize, ceiling: usize) -> (r: (usize, bool))
    requires busy < ceiling,
    ensures
        r.0 == busy + 1,
        r.1 == (r.0 < ceiling),
{
    let busy = busy + 1;
    (busy, busy < ceiling)
}

/// A request left its thread. `arm`: nobody reads the mount, which is now to
/// be read again.
pub fn done(busy: usize, ceiling: usize) -> (r: (usize, bool))
    requires 0 < busy <= ceiling,
    ensures
        r.0 == busy - 1,
        r.1 == (busy == ceiling),
{
    (busy - 1, busy == ceiling)
}

/// The mount is read (armed, or a thread has its event) exactly while it has
/// room: never twice over, and never left unread with room.
pub open spec fn read_while_room(busy: nat, read: bool, ceiling: nat) -> bool {
    busy <= ceiling && read == (busy < ceiling)
}

/// Liveness: both steps keep [`read_while_room`], so a mount under its ceiling
/// is always read. `taken` uses up the read it came by and `done` comes while
/// the mount may be read.
pub proof fn a_mount_with_room_is_read(busy: nat, read: bool, ceiling: nat)
    requires read_while_room(busy, read, ceiling),
    ensures
        busy < ceiling ==> read_while_room(busy + 1, busy + 1 < ceiling, ceiling),
        busy > 0 ==> read_while_room(
            (busy - 1) as nat,
            read || busy == ceiling,
            ceiling,
        ),
{
}

} // verus!
