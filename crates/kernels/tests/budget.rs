//! The machine pools' rule against a volume that takes all it can
//! (verify/isolation-design.md 3.3, M4). `mut_budget_*` turn these red.
use glidenfs_kernels::budget::acquire;

/// A volume that took all it could leaves the reserve: every volume holding
/// nothing still gets its first unit, and only that one.
#[test]
fn a_volume_holding_nothing_is_served_when_the_others_filled_the_pool() {
    let (ceiling, reserve) = (100, 4);
    let (mut free, mut hog) = (50, 0);
    while acquire(hog, ceiling, free, reserve) {
        hog += 1;
        free -= 1;
    }
    assert_eq!((hog, free), (46, reserve));
    for _ in 0..reserve {
        assert!(acquire(0, ceiling, free, reserve));
        free -= 1;
        assert!(!acquire(1, ceiling, free, reserve));
    }
    assert!(!acquire(0, ceiling, free, reserve), "an empty pool");
}

#[test]
fn no_volume_passes_its_ceiling() {
    assert!(acquire(7, 8, 100, 4));
    assert!(!acquire(8, 8, 100, 4));
    assert!(!acquire(0, 0, 100, 4));
}

/// §18.36.3 lets the server grant fewer slots than asked. All that is asked
/// is granted while every other session still fits at the assured size.
/// `mut_slots_crowd_out` turns this red.
#[test]
fn a_session_is_not_given_slots_another_is_owed() {
    use glidenfs_kernels::budget::{ASSURED_SLOTS, grant_slots};
    // A session costs 100 bytes and 10 per slot: 260 at the assured size.
    let grant = |asked, free| grant_slots(asked, free, 3, 100, 10);
    assert_eq!(grant(64, 1520), 64);
    assert_eq!(grant(64, 1519), ASSURED_SLOTS);
    // Fewer than the assured number are granted as asked, however full.
    assert_eq!(grant(8, 0), 8);
}
