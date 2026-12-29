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

/// `lease`: whatever the other volumes hold, one within its floor is given
/// what it asks, and one past it takes only what is free, or nothing.
/// `mut_lease_starves_the_floor` and `mut_lease_overdraws` turn these red.
#[test]
fn a_volume_within_its_floor_is_never_refused_and_none_overdraws() {
    use glidenfs_kernels::budget::lease;
    let (floor, ceiling) = (10, 100);
    // Admission takes the floor, or nothing.
    assert_eq!(lease(0, floor, floor, ceiling, 10), floor);
    assert_eq!(lease(0, floor, floor, ceiling, 9), 0);
    // An empty pool: the floor still serves.
    assert_eq!(lease(floor, 3, floor, ceiling, 0), floor);
    assert_eq!(lease(floor, floor, floor, ceiling, 0), floor);
    // Past it, only what is free, all or nothing.
    assert_eq!(lease(floor, 30, floor, ceiling, 19), floor);
    assert_eq!(lease(floor, 30, floor, ceiling, 20), 30);
    assert_eq!(lease(floor, 500, floor, ceiling, 500), ceiling);
    // What is given back is taken back, down to the floor.
    assert_eq!(lease(30, 12, floor, ceiling, 0), 12);
    assert_eq!(lease(30, 0, floor, ceiling, 0), floor);
}
