//! Service acceptance against RFC 2203 §5, enumerated over every policy and
//! every service value that matters.
use glidenfs_kernels::admission::{INTEGRITY, NONE, PRIVACY, Services};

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

mod judge {
    use super::all;
    use glidenfs_kernels::admission::{
        Evidence, Flavor, Grant, INTEGRITY, NONE, PRIVACY, Verdict, judge, offered,
    };

    fn grant(services: glidenfs_kernels::admission::Services) -> Grant {
        Grant::Krb5i {
            principals: vec![b"alice".to_vec()],
            services,
        }
    }

    /// One decision for who and how: a member gets Allow under an accepted
    /// service and Wrongsec under a refused one; everyone else is denied
    /// whatever service they name.
    #[test]
    fn a_call_is_judged_by_caller_and_service_together() {
        for s in all() {
            let g = grant(s);
            for service in [NONE, INTEGRITY, PRIVACY, 0, 4, u32::MAX] {
                let member = judge(&g, Evidence::Name(b"alice"), Flavor::Gss, service);
                let expected = if s.accepts(service) {
                    Verdict::Allow
                } else {
                    Verdict::Wrongsec
                };
                assert_eq!(member, expected, "{s:?} service {service}");
                for stranger in [&b"bob"[..], b"", b"alicee"] {
                    assert_eq!(
                        judge(&g, Evidence::Name(stranger), Flavor::Gss, service),
                        Verdict::Deny
                    );
                }
                assert_eq!(
                    judge(&g, Evidence::Name(b"alice"), Flavor::Sys, service),
                    Verdict::Deny
                );
            }
        }
    }

    #[test]
    fn an_attested_grant_has_no_service_to_refuse() {
        let g = Grant::Attested {
            path: 1,
            peers: vec![2],
        };
        let ev = Evidence::Path { local: 1, peer: 2 };
        for service in [NONE, INTEGRITY, PRIVACY, 0, u32::MAX] {
            assert_eq!(judge(&g, ev, Flavor::Sys, service), Verdict::Allow);
        }
        assert_eq!(offered(&g), None);
    }

    #[test]
    fn secinfo_offers_exactly_the_grants_services() {
        for s in all() {
            assert_eq!(offered(&grant(s)), Some(s));
        }
    }
}
