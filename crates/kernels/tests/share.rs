//! Compare the production scan against RFC 8881 §9.7 independently of Verus.
use glidenfs_kernels::shares::{Modes, Scan};

#[path = "../../../verify/fixtures/share_spec.rs"]
mod share_spec;

fn all() -> impl Iterator<Item = Modes> {
    (0..=3).flat_map(|access| (0..=3).map(move |deny| Modes { access, deny }))
}

fn union(a: Modes, b: Modes) -> Modes {
    Modes {
        access: a.access | b.access,
        deny: a.deny | b.deny,
    }
}

#[test]
fn all_base_masks_and_two_prior_reservations() {
    for request in all() {
        for first in all() {
            for second in all() {
                let held = union(first, second);
                let expected =
                    share_spec::status(held.access, held.deny, request.access, request.deny);
                for owner in [None, Some(0), Some(1)] {
                    let Some(mut scan) = Scan::new(request) else {
                        assert_eq!(expected, 22);
                        continue;
                    };
                    let accepted =
                        scan.add(first, owner == Some(0)) && scan.add(second, owner == Some(1));
                    assert_eq!(
                        if accepted { 0 } else { 10015 },
                        expected,
                        "{request:?} {first:?} {second:?} {owner:?}"
                    );
                    if accepted {
                        let granted = match owner {
                            Some(0) => union(first, request),
                            Some(_) => union(second, request),
                            None => request,
                        };
                        assert_eq!(scan.granted(), granted);
                    }
                }
            }
        }
    }
}
