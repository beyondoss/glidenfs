//! Which inodes a volume opens by handle: a handle's words come from a client.
//!
//! ext4 numbers: 2 is the volume root, which holds `v000` and `private`; those
//! below 11 are its own (the journal among them). ext4 accepts generation 0 as
//! any generation, so the number alone decides.
use vstd::prelude::*;

verus! {

/// The first inode number that is a file's: what is below is the volume root
/// or the file system's own.
pub const FIRST_OPENABLE: u32 = 11;

/// Whether `inode` may be opened. The volume root (inode 2) is never
/// opened: a holder of it could widen its mode and expose every file below.
pub fn openable(inode: u32) -> (may: bool)
    ensures may == (inode >= 11), inode == 2 ==> !may,
{
    inode >= FIRST_OPENABLE
}

/// Whether an inode and generation that carry no check (an 8-byte handle) may
/// be opened: a file's inode, and a generation that names one use
/// of it. ext4 takes generation 0 as any generation, so a guess of the inode
/// alone would open it.
pub fn bare_openable(inode: u32, generation: u32) -> (may: bool)
    ensures may == (inode >= 11 && generation != 0),
{
    openable(inode) && generation != 0
}

} // verus!
