//! Callback credential choice against RFC 8881 §§2.10.8.2 and 18.33.3, enumerated.
use glidenfs_kernels::callback_security::{Choice, Offered, choose};

const ALL: [Offered; 6] = [
    Offered::AuthNone,
    Offered::AuthSys,
    Offered::Gss {
        service: 1,
        known: true,
    },
    Offered::Gss {
        service: 2,
        known: true,
    },
    Offered::Gss {
        service: 3,
        known: true,
    },
    Offered::Gss {
        service: 2,
        known: false,
    },
];

fn lists() -> Vec<Vec<Offered>> {
    let mut out = vec![vec![]];
    for _ in 0..3 {
        let prev = out.clone();
        for list in prev {
            for o in ALL {
                let mut next = list.clone();
                next.push(o);
                if !out.contains(&next) {
                    out.push(next);
                }
            }
        }
    }
    out
}

#[test]
fn a_protected_export_never_picks_an_unprotected_credential() {
    for offers in lists() {
        if let Choice::Pick(i) = choose(true, &offers) {
            assert_eq!(
                offers.get(i),
                Some(&Offered::Gss {
                    service: 2,
                    known: true
                }),
                "{offers:?}"
            );
        }
    }
}

#[test]
fn a_protected_export_accepts_a_live_integrity_offer_among_unusable_ones() {
    for offers in lists() {
        let unknown = offers
            .iter()
            .any(|o| matches!(o, Offered::Gss { known: false, .. }));
        let first = offers.iter().position(|o| {
            *o == Offered::Gss {
                service: 2,
                known: true,
            }
        });
        let expected = match (unknown, first) {
            (true, _) => Choice::UnknownHandle,
            (false, Some(i)) => Choice::Pick(i),
            (false, None) => Choice::NoUsable,
        };
        assert_eq!(choose(true, &offers), expected, "{offers:?}");
    }
}

#[test]
fn an_open_export_takes_the_first_unprotected_credential() {
    for offers in lists() {
        let unknown = offers
            .iter()
            .any(|o| matches!(o, Offered::Gss { known: false, .. }));
        let first = offers
            .iter()
            .position(|o| matches!(o, Offered::AuthNone | Offered::AuthSys));
        let expected = match (unknown, first) {
            (true, _) => Choice::UnknownHandle,
            (false, Some(i)) => Choice::Pick(i),
            (false, None) => Choice::NoUsable,
        };
        assert_eq!(choose(false, &offers), expected, "{offers:?}");
    }
}
