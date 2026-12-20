//! The admission kernel against attacks derived from the isolation design
//! (verify/isolation-design.md M1) and RFC 5531 / RFC 2203 flavors. Each
//! case names the invariant. `mut_admit_*` features must turn them red.
use glidenfs_kernels::admission::{Decision, Evidence, Flavor, Grant, Principal, Services, admit};

const A: u32 = 0x0a00_0001;
const B: u32 = 0x0a00_0002;
const PATH_A: u32 = 0x0a01_0001;
const PATH_B: u32 = 0x0a01_0002;

fn krb(names: &[&[u8]]) -> Grant {
    Grant::Krb5i {
        principals: names.iter().map(|n| n.to_vec()).collect(),
        services: Services::standard(),
    }
}

fn attested(path: u32, peers: &[u32]) -> Grant {
    Grant::Attested {
        path,
        peers: peers.to_vec(),
    }
}

fn path(local: u32, peer: u32) -> Evidence<'static> {
    Evidence::Path { local, peer }
}

#[test]
fn members_with_valid_evidence_are_admitted() {
    let g = krb(&[b"alice", b"bob"]);
    for who in [&b"alice"[..], b"bob"] {
        assert_eq!(
            admit(&g, Evidence::Name(who), Flavor::Gss),
            Decision::Admit(Principal::Gss(who.to_vec()))
        );
    }
    assert_eq!(
        admit(&attested(PATH_A, &[A, B]), path(PATH_A, B), Flavor::Sys),
        Decision::Admit(Principal::Peer(B))
    );
}

/// M1: a principal granted another export is not admitted here.
#[test]
fn foreign_name_is_denied() {
    let g = krb(&[b"alice"]);
    assert_eq!(
        admit(&g, Evidence::Name(b"bob"), Flavor::Gss),
        Decision::Deny
    );
    assert_eq!(
        admit(&g, Evidence::Name(b"alic"), Flavor::Gss),
        Decision::Deny
    );
    assert_eq!(
        admit(&g, Evidence::Name(b"alicee"), Flavor::Gss),
        Decision::Deny
    );
    assert_eq!(admit(&g, Evidence::Name(b""), Flavor::Gss), Decision::Deny);
}

/// M1: a peer from another path, or one the host did not attest on this
/// path, is not admitted, even if its address is in the set.
#[test]
fn peer_from_another_path_is_denied() {
    let g = attested(PATH_A, &[A]);
    assert_eq!(admit(&g, path(PATH_B, A), Flavor::Sys), Decision::Deny);
    assert_eq!(admit(&g, path(PATH_A, B), Flavor::Sys), Decision::Deny);
}

/// D1: AUTH_SYS is accepted only on an attested listener; any AUTH_SYS body
/// on a Kerberos listener, and GSS on an attested one, is denied.
#[test]
fn flavor_must_match_the_grant() {
    assert_eq!(
        admit(&krb(&[b"alice"]), Evidence::Name(b"alice"), Flavor::Sys),
        Decision::Deny
    );
    assert_eq!(
        admit(&krb(&[b"alice"]), Evidence::Nothing, Flavor::Sys),
        Decision::Deny
    );
    assert_eq!(
        admit(&attested(PATH_A, &[A]), path(PATH_A, A), Flavor::Gss),
        Decision::Deny
    );
}

/// Default deny: the wrong evidence kind, no evidence and empty grants.
#[test]
fn default_deny() {
    assert_eq!(
        admit(&krb(&[b"alice"]), path(PATH_A, A), Flavor::Gss),
        Decision::Deny
    );
    assert_eq!(
        admit(&attested(PATH_A, &[A]), Evidence::Name(b"x"), Flavor::Sys),
        Decision::Deny
    );
    assert_eq!(
        admit(&krb(&[b"alice"]), Evidence::Nothing, Flavor::Gss),
        Decision::Deny
    );
    assert_eq!(
        admit(&krb(&[]), Evidence::Name(b"alice"), Flavor::Gss),
        Decision::Deny
    );
    assert_eq!(
        admit(&attested(PATH_A, &[]), path(PATH_A, A), Flavor::Sys),
        Decision::Deny
    );
}

/// M4: an unauthenticated peer cannot hold more than its share of the
/// negotiation table, and one source cannot take the export's share.
#[test]
fn negotiation_is_bounded_per_export_and_per_source() {
    use glidenfs_kernels::admission::{
        NEGOTIATING_PER_EXPORT, NEGOTIATING_PER_SOURCE, may_negotiate,
    };
    assert!(may_negotiate(0, 0));
    assert!(may_negotiate(
        NEGOTIATING_PER_EXPORT - 1,
        NEGOTIATING_PER_SOURCE - 1
    ));
    assert!(!may_negotiate(NEGOTIATING_PER_EXPORT, 0));
    assert!(!may_negotiate(0, NEGOTIATING_PER_SOURCE));
    // Another source still negotiates while one source is at its cap.
    assert!(!may_negotiate(
        NEGOTIATING_PER_SOURCE,
        NEGOTIATING_PER_SOURCE
    ));
    assert!(may_negotiate(NEGOTIATING_PER_SOURCE, 0));
}

/// M4: one source address stops at the cap and a closed connection frees a
/// place. `mut_connect_unbounded` turns this red.
#[test]
fn one_source_is_bounded_on_a_kerberos_listener() {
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

/// M4: one principal stops at its cap of established contexts; another
/// principal is unaffected. `mut_establish_unbounded` turns this red.
#[test]
fn one_principal_is_bounded_in_established_contexts() {
    use glidenfs_kernels::admission::{
        CONTEXTS_PER_EXPORT, ESTABLISHED_PER_PRINCIPAL, may_establish,
    };
    assert!(may_establish(0));
    assert!(may_establish(ESTABLISHED_PER_PRINCIPAL - 1));
    assert!(!may_establish(ESTABLISHED_PER_PRINCIPAL));
    const { assert!(ESTABLISHED_PER_PRINCIPAL < CONTEXTS_PER_EXPORT) };
}
