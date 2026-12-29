//! The identity kernels on the cases their faults break (design: real file
//! owners, section 4.7). Each `mut_*` feature named on a test turns it red.
//! Unit tests because nothing calls these kernels yet.
use glidenfs_kernels::admission::Flavor;
use glidenfs_kernels::admission::Principal;
use glidenfs_kernels::claim::{Claim, Holder, PortPolicy, claim_free, port_admission, range_claim};
use glidenfs_kernels::identity::{
    Credentials, NOBODY, PRIVATE, Policy, Refusal, Window, Wire, credentials, lends,
};
use glidenfs_kernels::io_check::owner_allowance;
use glidenfs_kernels::io_check::{Access, Approval, Check, File, io_check};
use glidenfs_kernels::switch::{PLAN, Record, STEPS, Step};

const WINDOW: u32 = 1 << 20;
const PEER: Principal = Principal::Peer(1);

fn user(uid: u32, gid: u32, groups: &[u32]) -> Credentials {
    Credentials {
        uid,
        gid,
        groups: groups.to_vec(),
    }
}

fn policy(root_squash: bool, forced: Option<Credentials>) -> Policy {
    Policy {
        window: WINDOW,
        root_squash,
        forced,
    }
}

fn sys(uid: u32, gid: u32, groups: &[u32]) -> Wire<'_> {
    Wire::Sys { uid, gid, groups }
}

/// Section 4.4 "Root" and "Forced identity", section 4.3 "Make".
/// `mut_squash_keeps_group_zero`, `mut_drop_window_group`,
/// `mut_window_uid_accepted`, `mut_forced_loses`.
#[test]
fn credentials_by_policy() {
    let plain = policy(false, None);
    let squash = policy(true, None);
    let forced = policy(false, Some(user(7, 8, &[9])));
    let rows = [
        (&plain, &PEER, sys(0, 0, &[0, 5]), Ok(user(0, 0, &[0, 5]))),
        (
            &squash,
            &PEER,
            sys(0, 0, &[0, 5]),
            Ok(user(NOBODY, NOBODY, &[NOBODY, 5])),
        ),
        (
            &plain,
            &PEER,
            sys(5, 5, &[6, WINDOW, 7]),
            Ok(user(5, 5, &[6, 7])),
        ),
        (&plain, &PEER, sys(WINDOW, 5, &[]), Err(Refusal::Unmapped)),
        (&plain, &PEER, sys(5, u32::MAX, &[]), Err(Refusal::Unmapped)),
        (
            &plain,
            &PEER,
            Wire::Anonymous,
            Ok(user(NOBODY, NOBODY, &[])),
        ),
        (&forced, &PEER, sys(0, 0, &[1]), Ok(user(7, 8, &[9]))),
        (&forced, &PEER, Wire::Anonymous, Ok(user(7, 8, &[9]))),
    ];
    for (policy, principal, wire, want) in rows {
        assert_eq!(
            credentials(policy, principal, wire),
            want,
            "{policy:?} {principal:?} {wire:?}"
        );
    }
    // A window as wide as the id space still excludes the private id and -1.
    let wide = Policy {
        window: u32::MAX,
        ..plain
    };
    for id in [PRIVATE, u32::MAX] {
        assert_eq!(
            credentials(&wide, &PEER, sys(id, 1, &[])),
            Err(Refusal::Unmapped)
        );
    }
}

/// Linux's rules for the plan's calls, as `switch::apply` states them.
fn call(thread: &mut Credentials, step: Step, wanted: &Credentials) -> bool {
    if step != Step::Root && thread.uid != 0 {
        return false;
    }
    match step {
        Step::Root => thread.uid = 0,
        Step::Groups => thread.groups.clone_from(&wanted.groups),
        Step::Gid => thread.gid = wanted.gid,
        Step::Uid => thread.uid = wanted.uid,
    }
    true
}

/// Enters `wanted`, failing the call numbered `fail`.
fn enter(record: &mut Record, thread: &mut Credentials, wanted: &Credentials, fail: usize) {
    let Some(switch) = record.enter(wanted) else {
        return;
    };
    let succeeded = PLAN
        .iter()
        .enumerate()
        .take_while(|&(at, &step)| at != fail && call(thread, step, switch.wanted()))
        .count();
    record.finish(switch, succeeded);
}

/// Section 4.3 "Enter": from any identity, exactly the wanted one.
/// `mut_switch_uid_first`, `mut_thread_trusts_record`.
#[test]
fn a_switch_arrives_from_any_identity() {
    let identities = [
        user(0, 0, &[]),
        user(5, 6, &[7]),
        user(8, 8, &[]),
        user(PRIVATE, PRIVATE, &[]),
    ];
    for start in &identities {
        for wanted in &identities {
            // A new thread has whatever its creator had.
            let mut thread = start.clone();
            let mut record = Record::new();
            enter(&mut record, &mut thread, wanted, STEPS);
            assert_eq!(&thread, wanted, "from {start:?}");
            assert!(record.enter(wanted).is_none());
        }
    }
}

/// Section 4.3 "Enter": after a failed step the thread is neither identity, so
/// neither is taken for granted. `mut_record_after_failure`,
/// `mut_switch_keeps_old_record`.
#[test]
fn a_failed_step_leaves_the_record_unknown() {
    let old = user(5, 5, &[5]);
    let new = user(6, 6, &[6]);
    for fail in 0..STEPS {
        for again in [&old, &new] {
            let mut thread = user(0, 0, &[]);
            let mut record = Record::new();
            enter(&mut record, &mut thread, &old, STEPS);
            enter(&mut record, &mut thread, &new, fail);
            enter(&mut record, &mut thread, again, STEPS);
            assert_eq!(&thread, again, "step {fail}");
        }
    }
}

/// Section 4.3 `io_check`. `mut_approval_ignores_mode`,
/// `mut_approval_ignores_groups`.
#[test]
fn an_approval_lasts_while_nothing_changed() {
    let caller = user(5, 5, &[9]);
    let file = File {
        uid: 1,
        gid: 9,
        mode: 0o100_660,
    };
    let approval = Approval {
        who: caller.clone(),
        access: Access::Both,
        file,
    };
    let check =
        |caller: &Credentials, access, file| io_check(caller, access, file, Some(&approval));
    for access in [Access::Read, Access::Write, Access::Both] {
        assert_eq!(check(&caller, access, file), Check::Allow);
    }
    for changed in [
        File {
            mode: 0o100_600,
            ..file
        },
        File { gid: 8, ..file },
        File { uid: 2, ..file },
    ] {
        assert_eq!(
            check(&caller, Access::Write, changed),
            Check::Ask,
            "{changed:?}"
        );
    }
    for other in [user(5, 5, &[]), user(5, 4, &[9]), user(4, 5, &[9])] {
        assert_eq!(check(&other, Access::Read, file), Check::Ask, "{other:?}");
    }
    let read_only = Approval {
        access: Access::Read,
        ..approval.clone()
    };
    assert_eq!(
        io_check(&caller, Access::Write, file, Some(&read_only)),
        Check::Ask
    );
    assert_eq!(io_check(&caller, Access::Read, file, None), Check::Ask);
    let owner = user(1, 1, &[]);
    assert_eq!(io_check(&owner, Access::Write, file, None), Check::Allow);
}

/// Section 4.4 "Source port". `mut_port_boundary`.
#[test]
fn source_ports_below_1024() {
    for (policy, flavor, port, admitted) in [
        (PortPolicy::Privileged, Flavor::Sys, 1023, true),
        (PortPolicy::Privileged, Flavor::Sys, 1024, false),
        (PortPolicy::Any, Flavor::Sys, 40_000, true),
    ] {
        assert_eq!(
            port_admission(policy, flavor, port),
            admitted,
            "{policy:?} {flavor:?} {port}"
        );
    }
}

fn export(root: &[u8], locked: bool, populated: bool) -> Claim {
    Claim {
        base: 100_000,
        len: 11,
        holder: Holder::Export {
            root: root.to_vec(),
            cgroup: b"/c".to_vec(),
            locked,
            populated,
        },
    }
}

/// Section 4.2 "Startup checks": the range overlaps no claim that is still
/// held; the same ROOT again, with the same ids and cgroup, is fine.
/// `mut_claims_overlap`, `mut_own_ignores_cgroup`, `mut_own_ignores_len`.
#[test]
fn claimed_ranges_never_overlap() {
    let held = [
        Claim {
            base: 1000,
            len: 1,
            holder: Holder::Host,
        },
        export(b"/a", true, true),
    ];
    for (root, cgroup, base, window, granted) in [
        (&b"/a"[..], &b"/c"[..], 100_000, 10, true),
        (b"/a", b"/d", 100_000, 10, false),
        (b"/a", b"/c", 100_000, 9, false),
        (b"/a", b"/c", 100_000, 11, false),
        (b"/b", b"/c", 100_000, 10, false),
        (b"/b", b"/c", 100_010, 10, false),
        (b"/b", b"/c", 100_011, 10, true),
        (b"/b", b"/c", 99_990, 10, false),
        (b"/b", b"/c", 99_989, 10, true),
        (b"/b", b"/c", 990, 10, false),
        (b"/b", b"/c", 1001, 10, true),
        (b"/a", b"/c", 99_995, 10, false),
        (b"/b", b"/c", 0, 10, false),
        (b"/b", b"/c", 5, 0, false),
        (b"/b", b"/c", u32::MAX - 11, 10, true),
        (b"/b", b"/c", u32::MAX - 10, 10, false),
    ] {
        assert_eq!(
            range_claim(&held, root, cgroup, base, window),
            granted,
            "{root:?} {cgroup:?} {base} {window}"
        );
    }
}

/// A claim is given up only when its lock is free and its cgroup is empty:
/// either alone holds it. `mut_free_ignores_lock`, `mut_free_ignores_cgroup`.
#[test]
fn a_claim_is_free_only_when_nothing_can_use_it() {
    for (locked, populated, free) in [
        (false, false, true),
        (true, false, false),
        (false, true, false),
        (true, true, false),
    ] {
        let claim = export(b"/a", locked, populated);
        assert_eq!(claim_free(&claim), free, "{locked} {populated}");
        assert_eq!(
            range_claim(&[claim], b"/b", b"/c", 100_000, 10),
            free,
            "{locked} {populated}"
        );
    }
    let host = Claim {
        base: 7,
        len: 1,
        holder: Holder::Host,
    };
    assert!(!claim_free(&host));
}

/// Unit: a kernel table. The owner's allowance is the file owner's alone, and
/// only where the operation gives it.
#[test]
fn the_owners_allowance_is_the_owners_alone() {
    for (given, caller, owner, check) in [
        (true, 1000, 1000, Check::Allow),
        (true, 2000, 1000, Check::Ask),
        (true, 0, 1000, Check::Ask),
        (false, 1000, 1000, Check::Ask),
    ] {
        assert_eq!(
            owner_allowance(given, caller, owner),
            check,
            "{given} {caller} {owner}"
        );
    }
}

/// A folder is lent only where the ids a client claims are the ids it acts
/// with: the server asks no permission under a grant.
#[test]
fn only_a_policy_that_changes_no_id_lends() {
    assert!(lends(&policy(false, None)));
    assert!(!lends(&policy(true, None)));
    assert!(!lends(&policy(false, Some(user(7, 8, &[9])))));
    assert!(!lends(&policy(true, Some(user(7, 8, &[9])))));
}

/// The one-process server's own check of an id, which no user namespace makes
/// for it. `mut_window_takes_private_id`, `mut_window_reads_one_past`,
/// `mut_window_over_overflow_id`.
#[test]
fn the_window_holds_no_id_but_its_own() {
    const BASE: u32 = 1 << 30;
    const COUNT: u32 = 1 << 16;
    // Not over the overflow id, and not up to "leave unchanged".
    for (base, count) in [
        (0, COUNT),
        (NOBODY, COUNT),
        (BASE, 0),
        (PRIVATE - COUNT, COUNT),
        (u32::MAX, 1),
    ] {
        assert_eq!(Window::new(base, count), None, "{base} {count}");
    }
    assert!(Window::new(NOBODY + 1, 1).is_some());
    let made = Window::new(BASE, COUNT);
    assert!(made.is_some());
    let Some(window) = made else {
        return;
    };
    for id in [0, 1, NOBODY, COUNT - 1] {
        let host = BASE + id;
        assert_eq!(window.to_host(id), Some(host));
        assert_eq!(window.from_host(host), Some(id));
        assert_eq!(window.thread_id(id), Some(host));
    }
    for id in [COUNT, BASE, PRIVATE, u32::MAX] {
        assert_eq!(window.to_host(id), None, "{id}");
    }
    assert_eq!(window.private_host(), BASE + COUNT);
    assert_eq!(window.thread_id(PRIVATE), Some(BASE + COUNT));
    for id in [COUNT, u32::MAX] {
        assert_eq!(window.thread_id(id), None, "{id}");
    }
    for host in [0, NOBODY, BASE - 1, BASE + COUNT, u32::MAX] {
        assert_eq!(window.from_host(host), None, "{host}");
    }
}
