//! Which inodes the helper that opens a volume's objects by handle may open
//! (`glidenfs-prepare --open`). The export that asks is not trusted with it.
//!
//! ext4 numbers: 2 is the volume root, which holds `v000` and `private`; those
//! below 11 are its own (the journal among them). ext4 accepts generation 0 as
//! any generation, so the number alone decides.
use vstd::prelude::*;

verus! {

/// The first inode number that is a file's: what is below is the volume root
/// or the file system's own.
pub const FIRST_OPENABLE: u32 = 11;

/// Whether the helper may open `inode`. The volume root (inode 2) is never
/// opened: a holder of it could widen its mode and expose every file below.
pub fn openable(inode: u32) -> (may: bool)
    ensures may == (inode >= 11), inode == 2 ==> !may,
{
    inode >= FIRST_OPENABLE
}

/// Whether an inode and generation that carry no check (an 8-byte handle) may
/// be asked of the helper: a file's inode, and a generation that names one use
/// of it. ext4 takes generation 0 as any generation, so a guess of the inode
/// alone would open it.
pub fn bare_openable(inode: u32, generation: u32) -> (may: bool)
    ensures may == (inode >= 11 && generation != 0),
{
    openable(inode) && generation != 0
}

/// Most lanes one volume's helper answers: one socket each and one request at
/// a time on it, so no reply is ever matched across two.
pub const MAX_LANES: usize = 16;

/// The threads of one volume's helper: those waiting for a request on any
/// lane and those answering one. A lane is answered by at most one thread, so
/// `lanes` threads are the most that are ever of use. While a lane has no
/// request, a thread waits for one, unless it could not be made.
pub struct Crew {
    /// Threads with no request, waiting for one.
    pub waiting: usize,
    /// Threads answering one.
    pub busy: usize,
}

/// No more threads than lanes.
pub open spec fn within(waiting: usize, busy: usize, lanes: usize) -> bool {
    waiting + busy <= lanes
}

impl Crew {
    /// The thread that starts the helper, which never leaves.
    pub fn starting() -> (crew: Crew)
        ensures crew.waiting == 1, crew.busy == 0,
    {
        Crew { waiting: 1, busy: 0 }
    }

    /// A waiting thread took a request. Whether to make another, counted here
    /// as waiting: only if none else waits, so that a request on another lane
    /// is not left behind this one.
    pub fn take(&mut self, lanes: usize) -> (make: bool)
        requires
            old(self).waiting >= 1,
            within(old(self).waiting, old(self).busy, lanes),
        ensures
            final(self).busy == old(self).busy + 1,
            make == (old(self).waiting == 1 && old(self).waiting + old(self).busy < lanes),
            final(self).waiting == old(self).waiting - 1 + if make { 1int } else { 0int },
            within(final(self).waiting, final(self).busy, lanes),
            final(self).busy < lanes ==> final(self).waiting >= 1,
    {
        self.waiting -= 1;
        self.busy += 1;
        let make = self.waiting == 0 && self.busy < lanes;
        if make {
            self.waiting += 1;
        }
        make
    }

    /// The thread [`Crew::take`] asked for could not be made.
    pub fn unmade(&mut self)
        requires old(self).waiting >= 1,
        ensures final(self).waiting == old(self).waiting - 1, final(self).busy == old(self).busy,
    {
        self.waiting -= 1;
    }

    /// A thread answered its request and waits again.
    pub fn done(&mut self)
        requires
            old(self).busy >= 1,
            old(self).waiting + old(self).busy <= usize::MAX,
        ensures
            final(self).busy == old(self).busy - 1,
            final(self).waiting == old(self).waiting + 1,
    {
        self.busy -= 1;
        self.waiting += 1;
    }

    /// A waiting thread got no request for the idle time. Whether it ends:
    /// only if another still waits.
    pub fn idle(&mut self) -> (end: bool)
        requires old(self).waiting >= 1,
        ensures
            end == (old(self).waiting > 1),
            final(self).waiting == old(self).waiting - if end { 1int } else { 0int },
            final(self).waiting >= 1,
            final(self).busy == old(self).busy,
    {
        let end = self.waiting > 1;
        if end {
            self.waiting -= 1;
        }
        end
    }
}

/// The lanes of an export with `workers` request workers: more could not be
/// used.
pub fn lanes(workers: usize) -> (k: usize)
    ensures
        workers >= 1 ==> k as int == if workers > 16 { 16 } else { workers as int },
        1 <= k <= MAX_LANES,
        1 <= workers ==> k <= workers,
        workers <= MAX_LANES ==> k >= workers,
{
    if workers == 0 {
        1
    } else if workers > MAX_LANES {
        MAX_LANES
    } else {
        workers
    }
}

/// Worker threads of one server process, shared equally by its exports.
pub const PROCESS_WORKERS: usize = 1024;

/// The lanes of each export of a process set up for `exports`: its share of
/// the workers, capped.
pub open spec fn lanes_of_exports(exports: int) -> int {
    if 1024int / exports > 16 { 16 } else { 1024int / exports }
}

/// The lanes of each export when `exports` share one process's workers.
pub fn lanes_of(exports: usize) -> (k: usize)
    requires 1 <= exports <= 256,
    ensures
        k == lanes_of_exports(exports as int),
        1 <= k <= MAX_LANES,
{
    assert(1024int / exports as int >= 4) by (nonlinear_arith)
        requires 1 <= exports <= 256;
    lanes(PROCESS_WORKERS / exports)
}

} // verus!
