//! When a WRITE waits for its volume's pages to reach the disk. One server has
//! one page cache for every volume, so the bytes written and not yet written
//! out are counted per volume and in all. A volume past its share writes out
//! its own files before it is answered, and never waits for another's.
use vstd::prelude::*;

verus! {

/// The most unwritten bytes of one volume while the pool has room.
pub const CEILING: u64 = 0x1000_0000;

/// A volume holding no more than this never waits, however full the pool:
/// small writers get through.
pub const FLOOR: u64 = 0x40_0000;

/// The most files one volume is counted as having written: a file that was
/// removed is forgotten only when its volume writes out.
pub const MOST_FILES: usize = 1024;

/// A volume's share: its ceiling, and only the floor once all volumes together
/// hold more than the pool.
pub open spec fn share(total: u64, pool: u64) -> u64 {
    if total <= pool { CEILING } else { FLOOR }
}

/// Whether that volume waits.
pub open spec fn waits(held: u64, files: usize, total: u64, pool: u64) -> bool {
    held > share(total, pool) || files > MOST_FILES
}

/// Whether a volume holding `held` unwritten bytes in `files` files writes
/// them out before its WRITE is answered; all volumes hold `total`.
pub fn writes_out(held: u64, files: usize, total: u64, pool: u64) -> (wait: bool)
    ensures
        wait == waits(held, files, total, pool),
        // What one volume leaves unwritten is bounded.
        held > CEILING ==> wait,
        total > pool && held > FLOOR ==> wait,
        // Liveness: a small writer is answered, whatever every other holds.
        held <= FLOOR && files <= MOST_FILES ==> !wait,
{
    let share = if total <= pool { CEILING } else { FLOOR };
    held > share || files > MOST_FILES
}

/// Liveness of the wait: it is for the volume's own files alone. Once those
/// are written out the volume is under its share, whatever the others hold.
pub proof fn a_volume_written_out_waits_no_more(total: u64, pool: u64)
    ensures !waits(0, 0, total, pool),
{
}

} // verus!
