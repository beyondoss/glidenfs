//! Unit tests for the server's reports.
use crate::report::{Counter, reported};

/// Unit test because the counter is internal and its log line is not capturable over the wire.
/// The counter's own contract (its doc comment): a peer can cause one event per
/// request, so the first, second, fourth, eighth... is reported, with the
/// count, and no other.
#[test]
fn a_peer_event_counter_reports_the_powers_of_two_and_counts_every_event() {
    let counter = Counter::default();
    let before = reported();
    let mut seen = Vec::new();
    for n in 1..=9u64 {
        counter.bump("peer_event", &"cause");
        seen.push(reported() - before);
        assert_eq!(counter.get(), n);
    }
    assert_eq!(seen, [1, 2, 2, 3, 3, 3, 3, 4, 4]);
}
