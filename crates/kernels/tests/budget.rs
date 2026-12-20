//! The shared-pool rule against attacks from M4: a neighbour that fills the
//! pool cannot take a tenant's floor. `mut_budget_ignores_floor` must turn
//! these red.
use glidenfs_kernels::budget::{acquire, floors_fit};

/// A saturated pool: nothing is shared. A tenant below its floor still gets a unit.
#[test]
fn a_tenant_below_its_floor_is_served_when_the_neighbours_filled_the_pool() {
    for used in 0..4 {
        assert!(acquire(used, 4, 8, 0), "used {used}");
    }
    assert!(!acquire(4, 4, 8, 0));
}

#[test]
fn above_the_floor_only_the_shared_remainder_and_never_past_the_ceiling() {
    assert!(acquire(4, 4, 8, 1));
    assert!(acquire(7, 4, 8, 3));
    assert!(!acquire(8, 4, 8, 3));
    assert!(!acquire(20, 4, 8, 3));
}

#[test]
fn floors_must_fit_the_pool() {
    assert!(floors_fit(256, 2, 512));
    assert!(!floors_fit(257, 2, 512));
    assert!(floors_fit(3, 170, 512));
    assert!(!floors_fit(3, 171, 512));
}

/// The caller's bookkeeping is the kernel's: a unit above the floor leaves
/// the shared remainder when taken and returns when released. A unit below
/// the floor never touches it. `mut_budget_leaks_shared` turns this red.
#[test]
fn the_shared_remainder_follows_units_above_the_floor() {
    use glidenfs_kernels::budget::{shared_after_acquire, shared_after_release};
    for floor in 0..4 {
        for used in 0..6 {
            let up = shared_after_acquire(used, floor, 3);
            assert_eq!(up, if used >= floor { 2 } else { 3 }, "{used}/{floor}");
            if used >= 1 {
                let down = shared_after_release(used, floor, 3);
                assert_eq!(down, if used > floor { 4 } else { 3 }, "{used}/{floor}");
                // Taking and giving back is the identity.
                assert_eq!(
                    shared_after_release(used + 1, floor, shared_after_acquire(used, floor, 3)),
                    3
                );
            }
        }
    }
}
