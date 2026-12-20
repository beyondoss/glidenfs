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

mod pending {
    use glidenfs_kernels::principal::{PENDING_TOTAL, pending_victim};

    /// A table with room drops nothing; a full one names the largest holder
    /// (the first of equals), and a smaller holder is never shed for a larger
    /// one. `mut_pending_smallest` turns this red.
    #[test]
    fn a_full_table_sheds_the_largest_holder_and_only_then() {
        assert_eq!(pending_victim(&[3, 1000, 21], PENDING_TOTAL - 1), None);
        assert_eq!(pending_victim(&[3, 1000, 21], PENDING_TOTAL), Some(1));
        assert_eq!(pending_victim(&[1, 1023], PENDING_TOTAL), Some(1));
        assert_eq!(pending_victim(&[500, 500, 24], PENDING_TOTAL), Some(0));
        // One flooder alone sheds itself.
        assert_eq!(pending_victim(&[PENDING_TOTAL], PENDING_TOTAL), Some(0));
        // Nobody holds anything: nothing to name.
        assert_eq!(pending_victim(&[], PENDING_TOTAL), None);
        // Whoever floods, a principal holding fewer is never named while a
        // larger holder exists.
        for flood in [600_usize, 900, 1023] {
            let counts = [1, flood, PENDING_TOTAL - 1 - flood + 1];
            let total: usize = counts.iter().sum();
            if let Some(v) = pending_victim(&counts, total.max(PENDING_TOTAL)) {
                assert_eq!(counts.get(v).copied(), counts.iter().copied().max());
            }
        }
    }
}

/// RFC 8881 18.35.3: the result `spo_must_enforce` "MUST include the
/// operations the client requested from that set" { EXCHANGE_ID,
/// CREATE_SESSION, DELEGPURGE, DESTROY_SESSION, BIND_CONN_TO_SESSION,
/// DESTROY_CLIENTID }. `mut_machine_enforces_nothing` must turn this red.
#[test]
fn every_requested_machine_operation_is_enforced() {
    use glidenfs_kernels::principal::{MACHINE_OPS, machine_enforced};
    let bit = |op: u32| 1u64 << op;
    let set = [7, 41, 42, 43, 44, 57];
    for op in set {
        assert_eq!(machine_enforced(bit(op)), bit(op), "op {op}");
    }
    // OPEN (18) and READ (25) are outside the set: not promised.
    assert_eq!(machine_enforced(bit(18) | bit(25) | bit(44)), bit(44));
    assert_eq!(machine_enforced(u64::MAX), MACHINE_OPS);
    assert_eq!(machine_enforced(0), 0);
}

/// RFC 8881 18.35.3 and 2.10.8.3: an enforced operation is sent with the
/// machine credential. `mut_machine_permits_all` and
/// `mut_machine_credential_refused` must turn this red.
#[test]
fn an_enforced_operation_needs_the_machine_credential() {
    use glidenfs_kernels::principal::machine_permits;
    let enforced = (1u64 << 44) | (1u64 << 41);
    for (op, same, want) in [
        (44, true, true),
        (44, false, false),
        (41, false, false),
        (41, true, true),
        (43, false, true), // not enforced by this client
        (18, false, true), // OPEN is not in the enforced set
        (100, false, true),
    ] {
        assert_eq!(machine_permits(enforced, op, same), want, "op {op} {same}");
    }
    assert!(machine_permits(0, 44, false), "SP4_NONE enforces nothing");
}
