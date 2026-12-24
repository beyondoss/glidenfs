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

/// Most lanes one volume's helper answers: one thread and one socket each, so
/// no reply is ever matched across two.
pub const MAX_LANES: usize = 16;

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
    requires 1 <= exports <= 4096,
    ensures
        k == lanes_of_exports(exports as int),
        1 <= k <= MAX_LANES,
{
    assert(1024int / exports as int >= 4) by (nonlinear_arith)
        requires 1 <= exports <= 4096;
    lanes(PROCESS_WORKERS / exports)
}

} // verus!
