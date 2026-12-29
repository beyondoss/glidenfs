use super::*;
use std::sync::{Arc, atomic::AtomicUsize};

/// Who serves the volume hears once, also when it asks after the fact.
#[test]
fn a_panic_ends_every_later_request_and_is_told_once() {
    for early in [true, false] {
        let fence = Fence::default();
        let told = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&told);
        let listen = move || {
            count.fetch_add(1, Ordering::SeqCst);
        };
        let mut listen = Some(listen);
        if early && let Some(listen) = listen.take() {
            fence.on_trip(listen);
        }
        assert_eq!(fence.run("request", || 1), Some(1));
        let planted = || std::panic::resume_unwind(Box::new("planted"));
        assert_eq!(fence.run("request", planted), None::<()>);
        assert_eq!(fence.run("request", || 1), None);
        // A request that was running when another one panicked.
        fence.trip(&"again");
        if let Some(listen) = listen.take() {
            fence.on_trip(listen);
        }
        assert!(fence.down());
        assert_eq!(told.load(Ordering::SeqCst), 1, "early {early}");
    }
}
