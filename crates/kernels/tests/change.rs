//! NA-14b: the change attribute's values come from `seed` and `advance`, and
//! a later server instance never takes a value of an earlier one (RFC 8881
//! §5.8.1.4: the value tells the client whether the object changed).
//! `mut_change_seed_ignores_epoch`, `mut_change_seed_ignores_nonce` and
//! `mut_change_advance_leaks_epoch` turn this red.
use glidenfs_kernels::change::{MAX_EPOCH, advance, seed};

/// The seed of `epoch`, or `u64::MAX` (never a seed) when there is none.
fn seeded(epoch: u64) -> u64 {
    // The latest start an instance can draw.
    seed(epoch, u64::MAX).unwrap_or(u64::MAX)
}

/// One mutation later; unchanged when `advance` refuses.
fn step(value: u64) -> u64 {
    advance(value).unwrap_or(value)
}

#[test]
fn an_instance_never_takes_a_value_of_an_earlier_instance() {
    for (earlier, later) in [(1, 2), (2, 3), (1, MAX_EPOCH), (MAX_EPOCH - 1, MAX_EPOCH)] {
        let (mut a, mut b) = (seeded(earlier), seeded(later));
        assert!(a < b, "{earlier} seeds {a}, {later} seeds {b}");
        for _ in 0..1000 {
            let next = step(a);
            assert!(next > a);
            a = next;
        }
        assert!(a < b);
        b = step(b);
        assert!(a < b);
    }
}

#[test]
fn an_exhausted_sequence_fails_instead_of_entering_the_next_epoch() {
    let last = seeded(1) | 0xFF_FFFF_FFFF;
    assert!(last - seeded(1) >= 1 << 39, "too few mutations left");
    assert_eq!(advance(last), None);
    assert_eq!(advance(last - 1), Some(last));
    assert!(last < seeded(2));
}

#[test]
fn an_export_without_a_usable_epoch_has_no_seed() {
    assert_eq!(seed(0, 7), None);
    assert_eq!(seed(MAX_EPOCH + 1, 7), None);
    assert_eq!(seed(u64::MAX, 7), None);
}

// A volume restored from an older copy counts the same epoch again: only the
// drawn start tells the two instances apart.
#[test]
fn two_instances_of_one_epoch_start_apart() {
    assert_ne!(seed(2, 1), seed(2, 2));
}
