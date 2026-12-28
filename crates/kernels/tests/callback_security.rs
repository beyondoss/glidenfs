//! Callback credential choice against RFC 8881 §§2.10.8.2 and 18.33.3, enumerated.
use glidenfs_kernels::callback_security::{Choice, Offered, choose};

#[test]
fn the_first_offered_credential_is_taken() {
    assert_eq!(choose(&[]), Choice::NoUsable);
    for first in [Offered::AuthNone, Offered::AuthSys] {
        for rest in [vec![], vec![Offered::AuthNone], vec![Offered::AuthSys]] {
            let mut offers = vec![first];
            offers.extend(rest);
            assert_eq!(choose(&offers), Choice::Pick(0), "{offers:?}");
        }
    }
}
