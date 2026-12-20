//! The change attribute never repeats for different contents of an object,
//! across restarts, crashes and eviction (RFC 8881 §5.8.1.4, §10.2).
//!
//! A value is `epoch << 40 | sequence`. The epoch is the export's counter
//! (`epoch.rs` in the server), incremented and fsynced before the export
//! serves, so a later server instance always has a larger epoch than every
//! earlier one, whatever the earlier one did before it died. Within one
//! instance an object starts at sequence 0 and each mutation adds one, so its
//! values strictly increase and never leave the instance's epoch. Two values
//! of different epochs differ, and two of one epoch differ by sequence.
//! Nothing here reads a clock.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// Bits of a value that count one object's mutations in one instance.
pub const SEQUENCE_BITS: u32 = 40;

/// The largest epoch a value can carry: 2^24 - 1 (about 16.7 million starts).
pub const MAX_EPOCH: u64 = 0xFF_FFFF;

/// The first value of every object in `epoch`, or `None` when the export has
/// no epoch yet (0) or has run out of them; the caller then refuses to serve.
pub fn seed(epoch: u64) -> (v: Option<u64>)
    ensures
        v is Some <==> (1 <= epoch && epoch <= 0xFF_FFFF),
        v matches Some(x) ==> (x >> 40u64) == epoch && (x & 0xFF_FFFF_FFFFu64) == 0,
{
    if epoch == 0 || epoch > MAX_EPOCH {
        return None;
    }
    #[cfg(feature = "mut_change_seed_ignores_epoch")]
    return Some(0);
    assert(((epoch << 40u64) >> 40u64) == epoch && ((epoch << 40u64) & 0xFF_FFFF_FFFFu64) == 0)
        by (bit_vector)
        requires epoch <= 0xFF_FFFFu64;
    Some(epoch << 40u64)
}

/// The value after one more mutation, or `None` when this instance has made
/// 2^40 - 1 of them to the object: the caller fails the operation before it
/// takes effect rather than step into the next epoch's values.
pub fn advance(v: u64) -> (n: Option<u64>)
    ensures
        n is Some <==> (v & 0xFF_FFFF_FFFFu64) != 0xFF_FFFF_FFFFu64,
        n matches Some(x) ==> x > v && (x >> 40u64) == (v >> 40u64)
            && (x & 0xFF_FFFF_FFFFu64) as int == (v & 0xFF_FFFF_FFFFu64) as int + 1,
{
    let sequence = v & 0xFF_FFFF_FFFFu64;
    if sequence == 0xFF_FFFF_FFFFu64 {
        return None;
    }
    assert(sequence <= 0xFF_FFFF_FFFFu64) by (bit_vector)
        requires sequence == v & 0xFF_FFFF_FFFFu64;
    let epoch_bits = v & !0xFF_FFFF_FFFFu64;
    let next = sequence + 1;
    #[cfg(feature = "mut_change_advance_leaks_epoch")]
    return Some(epoch_bits.wrapping_add(1u64 << 40) | next);
    assert(
        ((epoch_bits | next) > v) && (((epoch_bits | next) >> 40u64) == (v >> 40u64))
            && ((epoch_bits | next) & 0xFF_FFFF_FFFFu64) == next
    ) by (bit_vector)
        requires
            sequence == v & 0xFF_FFFF_FFFFu64,
            epoch_bits == v & !0xFF_FFFF_FFFFu64,
            next > sequence,
            next <= 0xFF_FFFF_FFFFu64;
    Some(epoch_bits | next)
}

/// Values of different epochs are different: no instance repeats a value of
/// an earlier one. Every value an object takes is `seed(e)` advanced, and
/// both keep `v >> 40 == e`, so this covers every value ever issued.
pub proof fn different_epochs_never_share_a_value(x: u64, y: u64)
    requires
        (x >> 40u64) != (y >> 40u64),
    ensures
        x != y,
{
    assert(((x >> 40u64) != (y >> 40u64)) ==> x != y) by (bit_vector);
}

/// A later epoch's values are all larger, so the attribute also increases
/// across restarts. We do not advertise change_attr_type (an NFSv4.2
/// attribute), so no ordering is promised; the order is a property of the construction.
pub proof fn later_epochs_are_larger(x: u64, y: u64)
    requires
        (x >> 40u64) < (y >> 40u64),
    ensures
        x < y,
{
    assert(((x >> 40u64) < (y >> 40u64)) ==> x < y) by (bit_vector);
}

/// Liveness for the refusal in `advance`: an object that used up its
/// sequence has a successor epoch to start in, until the epochs run out.
pub proof fn exhaustion_recovers_in_the_next_epoch(epoch: u64)
    requires
        1 <= epoch < 0xFF_FFFFu64,
    ensures
        1 <= epoch + 1 <= 0xFF_FFFFu64,
{
}

} // verus!
