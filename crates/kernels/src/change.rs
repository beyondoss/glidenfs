//! The change attribute never repeats for different contents of an object,
//! across restarts, crashes and eviction (RFC 8881 §5.8.1.4, §10.2).
//!
//! A value is `epoch << 40 | sequence`. The epoch is the export's counter
//! (`epoch.rs` in the server), incremented and fsynced before the export
//! serves, so a later server instance always has a larger epoch than every
//! earlier one, whatever the earlier one did before it died. Within one
//! instance every object starts at the same sequence and each mutation adds
//! one, so its values strictly increase and never leave the instance's epoch.
//! Two values of different epochs differ, and two of one epoch differ by
//! sequence.
//!
//! A volume started from an older copy of itself counts the same epochs
//! again. So the sequence starts at 39 random bits drawn for each start: two
//! instances of one epoch share a given pair of values with probability
//! 2^-39. That part is chance, not proof. Nothing here reads a clock.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// Bits of a value that count one object's mutations in one instance.
pub const SEQUENCE_BITS: u32 = 40;

/// The random bits of a start. One bit of the sequence stays clear, so every
/// object has at least 2^39 mutations before `advance` refuses.
pub const START_MASK: u64 = 0x7F_FFFF_FFFF;

/// The largest epoch a value can carry: 2^24 - 1 (about 16.7 million starts).
pub const MAX_EPOCH: u64 = 0xFF_FFFF;

/// The first value of every object in the instance of `epoch` that drew
/// `nonce`, or `None` when the export has no epoch yet (0) or has run out of
/// them; the caller then refuses to serve.
pub fn seed(epoch: u64, nonce: u64) -> (v: Option<u64>)
    ensures
        v is Some <==> (1 <= epoch && epoch <= 0xFF_FFFF),
        v matches Some(x) ==> (x >> 40u64) == epoch
            && (x & 0xFF_FFFF_FFFFu64) == (nonce & 0x7F_FFFF_FFFFu64),
{
    if epoch == 0 || epoch > MAX_EPOCH {
        return None;
    }
    let start = nonce & START_MASK;
    assert(
        (((epoch << 40u64) | start) >> 40u64) == epoch
            && (((epoch << 40u64) | start) & 0xFF_FFFF_FFFFu64) == start
    ) by (bit_vector)
        requires
            epoch <= 0xFF_FFFFu64,
            start == nonce & 0x7F_FFFF_FFFFu64;
    Some((epoch << 40u64) | start)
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

/// The later of two values. An object given up is remembered as the later of
/// what its bucket held and its own value, and comes back with the later of
/// that and the instance's first: so it never reports less than it did.
pub fn later(a: u64, b: u64) -> (v: u64)
    ensures
        v >= a,
        v >= b,
        v == a || v == b,
{
    if a > b { a } else { b }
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
