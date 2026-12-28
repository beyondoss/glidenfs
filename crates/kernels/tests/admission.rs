//! The admission kernel against attacks derived from the isolation design
//! (verify/isolation-design.md M1) and RFC 5531 flavors. Each
//! case names the invariant. `mut_admit_*` features must turn them red.
use glidenfs_kernels::admission::{Decision, Evidence, Flavor, Grant, Principal, admit};

const A: u32 = 0x0a00_0001;
const B: u32 = 0x0a00_0002;
const PATH_A: u32 = 0x0a01_0001;
const PATH_B: u32 = 0x0a01_0002;

fn attested(path: u32, peers: &[u32]) -> Grant {
    Grant::Attested {
        path,
        peers: peers.to_vec(),
    }
}

fn path(local: u32, peer: u32) -> Evidence {
    Evidence::Path { local, peer }
}

#[test]
fn members_with_valid_evidence_are_admitted() {
    assert_eq!(
        admit(&attested(PATH_A, &[A, B]), path(PATH_A, B), Flavor::Sys),
        Decision::Admit(Principal::Peer(B))
    );
}

/// M1: a peer from another path, or one the host did not attest on this
/// path, is not admitted, even if its address is in the set.
#[test]
fn peer_from_another_path_is_denied() {
    let g = attested(PATH_A, &[A]);
    assert_eq!(admit(&g, path(PATH_B, A), Flavor::Sys), Decision::Deny);
    assert_eq!(admit(&g, path(PATH_A, B), Flavor::Sys), Decision::Deny);
}

/// Default deny: no evidence and empty grants.
#[test]
fn default_deny() {
    assert_eq!(
        admit(&attested(PATH_A, &[A]), Evidence::Nothing, Flavor::Sys),
        Decision::Deny
    );
    assert_eq!(
        admit(&attested(PATH_A, &[]), path(PATH_A, A), Flavor::Sys),
        Decision::Deny
    );
}

/// M4: one source address stops at the cap and a closed connection frees a
/// place. `mut_connect_unbounded` turns this red.
#[test]
fn one_source_is_bounded_on_a_listener() {
    use glidenfs_kernels::admission::{CONNECTIONS_PER_SOURCE, may_connect};
    assert!(may_connect(0));
    assert!(may_connect(CONNECTIONS_PER_SOURCE - 1));
    assert!(!may_connect(CONNECTIONS_PER_SOURCE));
    assert!(!may_connect(CONNECTIONS_PER_SOURCE + 1));
    // Linux nconnect (up to 16 per mount) stays legal.
    const { assert!(CONNECTIONS_PER_SOURCE >= 16) };
}

/// M4: one source cannot hold the pre-authentication pool, and at its cap it
/// still frees a place by closing one. `mut_preauth_source_unbounded` turns
/// this red.
#[test]
fn one_source_is_bounded_in_the_pre_auth_pool() {
    use glidenfs_kernels::admission::{
        PRE_AUTH_PER_SOURCE, PRE_AUTH_POOL, may_preauth_from, may_preauth_pool,
    };
    assert!(may_preauth_from(0));
    assert!(may_preauth_from(PRE_AUTH_PER_SOURCE - 1));
    assert!(!may_preauth_from(PRE_AUTH_PER_SOURCE));
    assert!(may_preauth_pool(PRE_AUTH_POOL - 1));
    assert!(!may_preauth_pool(PRE_AUTH_POOL));
    // A source at its cap leaves the pool room for another address.
    const { assert!(PRE_AUTH_PER_SOURCE < PRE_AUTH_POOL) };
}
