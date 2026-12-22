//! RFC 8881 §8.2.2: which instance of a set of locks a stateid names.
use vstd::prelude::*;

verus! {

/// What a stateid's `seqid` says against the current one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Seqid {
    /// Zero, or the current value.
    Current,
    /// An earlier value: NFS4ERR_OLD_STATEID.
    Old,
    /// A value not yet given out: NFS4ERR_BAD_STATEID.
    Bad,
}

/// The `seqid` after `seq`. §8.2.2: "once the seqid is incremented past
/// NFS4_UINT32_MAX, one (not zero) is the next seqid value".
pub fn next(seq: u32) -> (after: u32)
    ensures
        after != 0,
        seq < 0xFFFF_FFFFu32 ==> after == seq + 1,
        seq == 0xFFFF_FFFFu32 ==> after == 1,
{
    if seq == u32::MAX { 1 } else { seq + 1 }
}

/// How far `sent` is behind `current`, modulo 2^32.
pub open spec fn behind(sent: u32, current: u32) -> int {
    if current >= sent {
        current - sent
    } else {
        current - sent + 0x1_0000_0000
    }
}

/// §8.2.2: "return NFS4ERR_OLD_STATEID if the seqid is lower than the most
/// current value and NFS4ERR_BAD_STATEID if the seqid is greater". Lower and
/// greater are taken modulo 2^32, over half the range.
pub fn check(sent: u32, current: u32) -> (verdict: Seqid)
    ensures
        verdict is Current <==> (sent == 0 || sent == current),
        verdict is Old <==> (sent != 0 && 0 < behind(sent, current) < 0x8000_0000),
        verdict is Bad <==> (sent != 0 && behind(sent, current) >= 0x8000_0000),
{
    #[cfg(feature = "mut_stateid_accepts_old")]
    {
        return Seqid::Current;
    }
    if sent == 0 || sent == current {
        Seqid::Current
    } else if current.wrapping_sub(sent) < 0x8000_0000 {
        Seqid::Old
    } else {
        Seqid::Bad
    }
}

/// A stateid from before a change is refused as old after it.
pub proof fn a_change_makes_the_last_one_old(seq: u32, after: u32)
    requires
        seq != 0,
        seq < 0xFFFF_FFFFu32 ==> after == seq + 1,
        seq == 0xFFFF_FFFFu32 ==> after == 1,
    ensures
        after != seq,
        0 < behind(seq, after) < 0x8000_0000,
{
}

} // verus!
