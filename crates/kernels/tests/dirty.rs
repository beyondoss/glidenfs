//! When a WRITE waits for its volume's pages (`kernels::dirty`).
//! `mut_dirty_*` turn these red.
use glidenfs_kernels::dirty::{CEILING, FLOOR, MOST_FILES, writes_out};

/// onep/limits/bounds.md, dirty pages: a small writer is answered whatever
/// the others hold, a volume past its share waits, and under the pool a
/// volume has up to its ceiling.
#[test]
fn a_volume_waits_for_its_own_pages_only_past_its_share() {
    let pool = 1 << 30;
    let full = u64::MAX;
    for (held, files, total, waits) in [
        (FLOOR, 1, full, false),
        (FLOOR + 1, 1, full, true),
        (CEILING, 1, pool, false),
        (CEILING + 1, 1, pool, true),
        (0, 0, full, false),
        (1, MOST_FILES, 0, false),
        (1, MOST_FILES + 1, 0, true),
    ] {
        assert_eq!(
            writes_out(held, files, total, pool),
            waits,
            "held {held} of {files} files, {total} in all"
        );
    }
}
