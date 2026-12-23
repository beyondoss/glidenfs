//! The descriptor plan against the limits a server is started with.
//! `mut_descriptors_overcommit` must turn the first test red.
use glidenfs_kernels::descriptors::{
    HOLDS, MIN_OPENS, PER_CONNECTION, PER_EXPORT, STANDING, minimum, plan,
};

/// Everything the plan lets be held at once fits the limit, and open files
/// with unflushed writes leave room in the table, from the least limit up.
#[test]
fn every_plan_fits_the_limit_and_keeps_room_beside_the_open_files() {
    for exports in [1, 2, 3, 8, 64, 255, 256] {
        let least = minimum(exports);
        assert_eq!(plan(least - 1, exports), None, "{exports} exports");
        for limit in (least..least + 300).chain([1024, 4096, 65_536, 524_288, 1 << 30]) {
            let Some(p) = plan(limit, exports) else {
                assert!(limit < least, "{exports} exports at {limit} refused");
                continue;
            };
            let held = STANDING
                + (PER_EXPORT + glidenfs_kernels::handle::lanes_of(exports)) * exports
                + PER_CONNECTION * p.connections
                + p.writeback
                + p.transient
                + exports * 2 * p.table;
            assert!(held <= limit, "{exports} at {limit}: {held} promised");
            assert!(p.opens >= MIN_OPENS, "{exports} at {limit}: {p:?}");
            assert!(p.opens + p.writeback_ceiling + HOLDS <= p.table, "{p:?}");
            assert!(p.writeback >= exports && p.connections >= 2 * exports);
        }
    }
}

/// The limits the numbers in ARCHITECTURE.md come from. The service default is
/// systemd's hard limit; 4,096 is the fixture guest's.
#[test]
fn a_service_default_serves_over_a_hundred_thousand_open_files() {
    assert_eq!(minimum(1), 112);
    assert_eq!(minimum(2), 184);
    let opens = |limit, exports| plan(limit, exports).map(|p| p.opens);
    assert_eq!(opens(524_288, 1), Some(130_941));
    assert!(opens(524_288, 2).is_some_and(|n| n > 100_000));
    assert!(opens(4096, 1).is_some_and(|n| n >= 1_000));
}
