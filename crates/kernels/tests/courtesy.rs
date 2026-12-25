//! Courtesy-client transitions against RFC 8881 §§8.3 and 8.4.3, independent of
//! the Verus proof. Run with each `mut_courtesy_*` feature to see its rule go red.
use glidenfs_kernels::courtesy::{Action, Event, MAX_HOLD, Standing, oldest, step};

const LAPSED: Standing = Standing::Courtesy { since: 100 };

/// §8.4.3: "locks associated with an expired lease do not prevent such a
/// conflicting lock from being granted", and the server "may free all locks
/// held for the client".
#[test]
fn a_conflict_with_a_courtesy_client_ends_it_and_proceeds() {
    let out = step(LAPSED, Event::Conflict, 200);
    assert_eq!(
        (out.standing, out.action),
        (Standing::Expired, Action::Discard)
    );
    // A client with a current lease still blocks.
    let out = step(Standing::Active, Event::Conflict, 200);
    assert_eq!((out.standing, out.action), (Standing::Active, Action::Deny));
}

/// §8.4.3 allows keeping state for "a considerable period", so the server
/// bounds it: not one second past `MAX_HOLD`.
#[test]
fn state_is_not_held_past_the_cap() {
    let last = 100 + MAX_HOLD;
    let kept = step(LAPSED, Event::Tick, last - 1);
    assert_eq!((kept.standing, kept.action), (LAPSED, Action::Keep));
    for now in [last, last + 1, u64::MAX] {
        let out = step(LAPSED, Event::Tick, now);
        assert_eq!(
            (out.standing, out.action),
            (Standing::Expired, Action::Discard)
        );
    }
}

/// §8.3: a SEQUENCE on an expired lease "MAY" renew it; a resume drops nothing.
#[test]
fn a_renewal_resumes_without_dropping_state() {
    let out = step(LAPSED, Event::Renewed, 200);
    assert_eq!(
        (out.standing, out.action),
        (Standing::Active, Action::Resume)
    );
    let out = step(Standing::Active, Event::Renewed, 200);
    assert_eq!(
        (out.standing, out.action),
        (Standing::Active, Action::Nothing)
    );
}

#[test]
fn a_lapse_takes_a_pool_slot_or_discards() {
    let kept = step(
        Standing::Active,
        Event::Lapse {
            at: 100,
            room: true,
        },
        100,
    );
    assert_eq!((kept.standing, kept.action), (LAPSED, Action::Keep));
    let full = step(
        Standing::Active,
        Event::Lapse {
            at: 100,
            room: false,
        },
        100,
    );
    assert_eq!(
        (full.standing, full.action),
        (Standing::Expired, Action::Discard)
    );
    let twice = step(
        LAPSED,
        Event::Lapse {
            at: 150,
            room: true,
        },
        150,
    );
    assert_eq!((twice.standing, twice.action), (LAPSED, Action::Keep));
}

#[test]
fn an_expired_client_stays_expired() {
    for event in [
        Event::Lapse { at: 1, room: true },
        Event::Renewed,
        Event::Conflict,
        Event::Tick,
    ] {
        let out = step(Standing::Expired, event, 1 << 40);
        assert_eq!(
            (out.standing, out.action),
            (Standing::Expired, Action::Nothing)
        );
    }
}

#[test]
fn the_pool_expires_the_oldest_first() {
    assert_eq!(oldest(&[]), None);
    assert_eq!(oldest(&[7]), Some(0));
    assert_eq!(oldest(&[5, 3, 9, 3]), Some(1));
    assert_eq!(oldest(&[9, 8, 7]), Some(2));
}
