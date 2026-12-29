use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// What the check said of `take`, run on this thread.
fn reported(take: impl FnOnce()) -> Option<String> {
    let before = crate::report::reported();
    let unwound = catch_unwind(AssertUnwindSafe(take)).is_err();
    let said = crate::report::reports_since(before).pop();
    assert_eq!(unwound, said.is_some());
    said
}

/// The planted wrong orders: each is reported, and the right one is not.
#[test]
fn a_lock_taken_out_of_order_is_reported() {
    let state = Ranked::new(Rank::State, ());
    let leaf = Ranked::new(Rank::Leaf, ());
    let other = Ranked::new(Rank::Leaf, ());
    let routes = RankedRw::new(Rank::Routes, ());

    assert_eq!(
        reported(|| {
            let _state = state.lock();
            let _routes = routes.read();
            let _leaf = leaf.try_lock();
        }),
        None
    );
    // A guard dropped before the one taken after it leaves no entry behind.
    assert_eq!(
        reported(|| {
            let first = state.lock();
            let second = leaf.lock();
            drop(first);
            drop(second);
            let _state = state.lock();
        }),
        None
    );
    for (wrong, said) in [
        (
            (&leaf, &state),
            "lock order: State taken while Leaf is held",
        ),
        ((&leaf, &other), "lock order: Leaf taken while Leaf is held"),
    ] {
        let got = reported(|| {
            let _first = wrong.0.lock();
            let _second = wrong.1.lock();
        });
        assert_eq!(got.as_deref(), Some(said));
    }
}

#[test]
fn a_lock_of_a_second_volume_is_reported() {
    let first = Ranked::new(Rank::State, ());
    let second = Ranked::new(Rank::Leaf, ());
    let shared = Ranked::new(Rank::Shared, ());
    // Each is taken first by a request of its own volume.
    for (lock, volume) in [(&first, 1), (&second, 2)] {
        let _serving = serving(volume);
        assert_eq!(reported(|| drop(lock.lock())), None);
    }
    let got = reported(|| {
        let _one = first.lock();
        let _two = second.lock();
    });
    assert_eq!(got.as_deref(), Some("lock order: Leaf of a second volume"));
    let _serving = serving(1);
    let got = reported(|| drop(second.lock()));
    assert_eq!(got.as_deref(), Some("lock order: Leaf of a second volume"));
    assert_eq!(reported(|| drop(shared.lock())), None);
}
