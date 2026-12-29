//! The descriptor plan against the limits a server is started with.
//! `mut_descriptors_overcommit` must turn the first test red.
use glidenfs_kernels::descriptors::{
    HOLDS, MIN_OPENS, MINIMUM, PER_CONNECTION, PER_VOLUME, SHARES, STANDING, admits, plan,
};

/// Everything the plan lets be held at once fits the limit, open files with
/// unflushed writes leave room in the table, and one volume's table is a part
/// of the pool, from the least limit up.
#[test]
fn every_plan_fits_the_limit_and_keeps_room_beside_the_open_files() {
    assert_eq!(plan(MINIMUM - 1), None);
    for limit in (MINIMUM..MINIMUM + 300).chain([1024, 4096, 65_536, 524_288, 1 << 30]) {
        let Some(p) = plan(limit) else {
            assert!(limit < MINIMUM, "{limit} refused");
            continue;
        };
        let held =
            STANDING + PER_CONNECTION * p.connections + p.writeback + p.transient + p.objects;
        assert!(held <= limit, "{limit}: {held} promised");
        assert!(p.opens >= MIN_OPENS, "{limit}: {p:?}");
        assert!(p.opens + p.writeback_ceiling + HOLDS <= p.table, "{p:?}");
        assert!(SHARES * 2 * p.table <= p.objects, "{p:?}");
    }
}

/// The limits the numbers in ARCHITECTURE.md come from: systemd's hard limit
/// serves volumes of the largest table but one bounded by its share.
#[test]
fn a_service_default_serves_tens_of_thousands_of_open_files_a_volume() {
    let opens = |limit| plan(limit).map(|p| p.opens);
    assert!(opens(1 << 20).is_some_and(|n| n > 100_000));
    assert!(opens(524_288).is_some_and(|n| n > 50_000));
    // A quarter of the pool for one volume, halved for nodes and data.
    assert!(opens(4096).is_some_and(|n| n >= 250));
}

#[test]
fn a_volume_is_admitted_only_past_the_reserve() {
    assert!(admits(PER_VOLUME, 0));
    assert!(!admits(PER_VOLUME - 1, 0));
    assert!(admits(PER_VOLUME + 3, 3));
    assert!(!admits(PER_VOLUME + 2, 3));
}
