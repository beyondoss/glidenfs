//! Unit tests for `server.rs` internals whose inputs no peer can choose.
use super::*;
#[cfg(feature = "krb5i")]
use crate::report::reported;
use rustix::io::Errno;

/// Unit test because no client can make the kernel report these errnos.
/// accept(2) ERRORS and poll(2) ERRORS: a signal (EINTR), a connection that
/// went away (ECONNABORTED), a timeout and resource exhaustion (EMFILE, ENFILE,
/// ENOBUFS, ENOMEM, EAGAIN) each leave the listener running; any other error
/// (here EBADF, a dead listener) ends it. A table: no client can make the
/// kernel report most of these.
#[test]
fn an_accept_loop_survives_what_accept_and_poll_say_is_transient_and_ends_on_the_rest() {
    let transient = [
        Errno::INTR,
        Errno::MFILE,
        Errno::NFILE,
        Errno::NOBUFS,
        Errno::NOMEM,
        Errno::AGAIN,
    ];
    for errno in transient {
        assert!(
            matches!(polled(Err(errno)), Ok(false)),
            "poll {errno:?} keeps listening"
        );
        assert!(
            matches!(settled::<()>(Err(errno.into())), Ok(None)),
            "accept {errno:?} keeps listening"
        );
    }
    assert!(matches!(polled(Ok(0)), Ok(false)), "poll timeout");
    assert!(matches!(polled(Ok(1)), Ok(true)), "poll readable");
    assert!(polled(Err(Errno::BADF)).is_err(), "poll EBADF");
    assert!(
        matches!(settled::<()>(Err(Errno::CONNABORTED.into())), Ok(None)),
        "accept ECONNABORTED"
    );
    assert!(
        settled::<()>(Err(Errno::BADF.into())).is_err(),
        "accept EBADF"
    );
    assert!(matches!(settled(Ok(7)), Ok(Some(7))));
    for errno in [Errno::BADF, Errno::ACCESS, Errno::INVAL, Errno::IO] {
        assert!(
            !resource_pressure(&errno.into()),
            "{errno:?} is not resource pressure"
        );
    }
}

/// Unit test because the counter is internal and its log line is not capturable over the wire.
/// The counter's own contract (its doc comment): a peer can cause one event per
/// request, so the first, second, fourth, eighth... is reported, with the
/// count, and no other.
#[cfg(feature = "krb5i")]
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
