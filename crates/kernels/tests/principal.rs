//! RFC 8881 18.35.4 scenarios 1-9 and 18.36.4 phase 3 against the binding
//! kernel. The `mut_principal_ignored` and `mut_replace_live` features must
//! turn these red.
use glidenfs_kernels::principal::{Exchange, Held, create_session, destroy_client, exchange};

fn held(same_principal: bool, same_verifier: bool, live: bool) -> Option<Held> {
    Some(Held {
        same_principal,
        same_verifier,
        live,
    })
}

#[test]
fn every_scenario_of_the_rfc_table() {
    use Exchange::*;
    // (confirmed record, update flag) -> section 18.35.4 scenario
    let rows = [
        (None, false, New),                        // 1
        (held(true, true, true), false, Reuse),    // 2
        (held(true, false, true), false, Restart), // 5
        (None, true, NoEnt),                       // 7
        (held(true, false, false), true, NotSame), // 8
        (held(false, false, true), true, NotSame), // 8, any principal
        (held(false, true, true), true, Perm),     // 9
        (held(false, true, false), true, Perm),    // 9
        (held(true, true, true), true, Update),    // 6
    ];
    for (record, update, want) in rows {
        assert_eq!(exchange(record, update), want, "{record:?} {update}");
    }
}

/// Scenario 3: another principal with the same owner collides.
#[test]
fn collision_is_in_use_only_while_the_old_client_has_live_state() {
    for same_verifier in [false, true] {
        assert_eq!(
            exchange(held(false, same_verifier, true), false),
            Exchange::InUse
        );
        assert_eq!(
            exchange(held(false, same_verifier, false), false),
            Exchange::Replace
        );
    }
}

#[test]
fn the_owner_is_never_locked_out() {
    for same_verifier in [false, true] {
        for live in [false, true] {
            for update in [false, true] {
                let r = exchange(held(true, same_verifier, live), update);
                assert!(!matches!(
                    r,
                    Exchange::InUse | Exchange::Perm | Exchange::Replace
                ));
            }
        }
    }
    assert!(create_session(true));
}

#[test]
fn a_foreign_principal_cannot_confirm_or_replay_a_create_session() {
    assert!(!create_session(false));
}

/// RFC 8881 18.50.3, 15.1.6.4: only the establishing principal destroys a client ID.
#[test]
fn only_the_establishing_principal_destroys_a_client_id() {
    assert!(destroy_client(true));
    assert!(!destroy_client(false));
}
