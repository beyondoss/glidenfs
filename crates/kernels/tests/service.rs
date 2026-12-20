//! Service acceptance against RFC 2203 §5, enumerated over every policy and
//! every service value that matters.
use glidenfs_kernels::service::{INTEGRITY, NONE, PRIVACY, Services};

fn all() -> Vec<Services> {
    (0..8)
        .map(|bits| Services {
            none: bits & 1 != 0,
            integrity: bits & 2 != 0,
            privacy: bits & 4 != 0,
        })
        .collect()
}

#[test]
fn a_service_is_accepted_exactly_when_enabled() {
    for s in all() {
        assert_eq!(s.accepts(NONE), s.none);
        assert_eq!(s.accepts(INTEGRITY), s.integrity);
        assert_eq!(s.accepts(PRIVACY), s.privacy);
        for other in [0, 4, 5, 0x8000_0000, u32::MAX] {
            assert!(!s.accepts(other), "{s:?} accepted {other}");
        }
    }
}

#[test]
fn the_standard_policy_refuses_authentication_only() {
    let s = Services::standard();
    assert!(!s.accepts(NONE) && s.accepts(INTEGRITY) && s.accepts(PRIVACY));
}
