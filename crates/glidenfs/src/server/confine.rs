//! What an export process does to itself before it serves an export with
//! `owners` on: it enters the export's user namespace and gives up everything
//! a root there could use to reach past the export's two mounts (design: real
//! file owners, section 4.2). It must run while the process has one thread, so
//! every later thread inherits all of it.
use super::{
    owned::{Settings, window},
    room,
};
use crate::identity::{KEPT, RAISED, act_as_owners};
use rustix::{
    process::{
        DumpableBehavior, Pid, Signal, getpid, getppid, set_dumpable_behavior,
        set_parent_process_death_signal,
    },
    thread::{
        CapabilitySet, CapabilitySets, Gid, LinkNameSpaceType, Uid, move_into_link_name_space,
        remove_capability_from_bounding_set, set_capabilities, set_no_new_privs, set_thread_groups,
        set_thread_res_gid, set_thread_res_uid,
    },
};
use seccompiler::sock_filter;
use std::{
    io,
    os::fd::{AsFd, OwnedFd},
};

/// `CAP_*` numbers end below this; the kernel answers EINVAL past its last.
const CAPABILITY_BITS: u32 = 64;

/// Each is set to zero in the namespace, so it can make none below itself.
const NAMESPACES: [&str; 8] = ["user", "mnt", "pid", "net", "ipc", "uts", "cgroup", "time"];

/// The calls refused with EPERM. Each group is kernel surface that root in a
/// namespace could reach and that serving an export never needs.
const REFUSED: &[libc::c_long] = &[
    // Namespaces: a new one is full capabilities again.
    libc::SYS_unshare,
    libc::SYS_setns,
    // Mounts and roots: the two mounts handed over are the whole world.
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_mount_setattr,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    // Large kernel interfaces with a history of holes.
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_io_uring_setup,
];

/// Refusals with a test switch each (PROTOTYPE).
const WALLED: &[(&str, &[libc::c_long])] = &[
    // Other processes' memory and descriptors.
    (
        "sec-procs",
        &[
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_process_madvise,
            libc::SYS_process_mrelease,
            libc::SYS_pidfd_getfd,
            libc::SYS_kcmp,
        ],
    ),
    // Opening by handle skips the path, and with it the export's boundary.
    ("sec-handle", &[libc::SYS_open_by_handle_at]),
    // Kernel keyrings are not divided by export.
    (
        "sec-keys",
        &[libc::SYS_keyctl, libc::SYS_add_key, libc::SYS_request_key],
    ),
    // The handed-over listener is a socket of the host's network: it must not
    // be turned round to dial out.
    ("sec-connect", &[libc::SYS_connect]),
    // What reaches another process of the same user, with none of its own.
    (
        "sec-signal",
        &[
            libc::SYS_tkill,
            libc::SYS_pidfd_send_signal,
            libc::SYS_setpriority,
            libc::SYS_ioprio_set,
        ],
    ),
];

/// These take a process id first and are allowed on the caller's own only.
const SELF_ONLY: &[libc::c_long] = &[
    libc::SYS_kill,
    libc::SYS_tgkill,
    libc::SYS_rt_sigqueueinfo,
    libc::SYS_rt_tgsigqueueinfo,
];

/// `clone` with any of these makes a namespace.
const CLONE_NEW: libc::c_int = libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;
/// x86-64 numbers its x32 calls from here under the same architecture; none
/// is used, and each would pass a filter written for the plain numbers.
const X32_BIT: u32 = 0x4000_0000;
/// Offsets in `struct seccomp_data`; the flags are the first argument's low word.
const NR_AT: u32 = 0;
const ARCH_AT: u32 = 4;
const FIRST_ARGUMENT_AT: u32 = 16;

/// Enter the namespace behind `namespace` and drop to what serving needs.
/// `parent` is the supervisor: if it has already died, this fails.
pub(crate) fn confine(
    namespace: Option<impl AsFd>,
    parent: Pid,
    settings: Settings,
    volume: Option<(&OwnedFd, &OwnedFd)>,
) -> io::Result<()> {
    // None: the process already stands in its room, inside the namespace.
    let outside = namespace.is_some();
    if let Some(namespace) = namespace {
        move_into_link_name_space(namespace.as_fd(), Some(LinkNameSpaceType::User))?;
    }
    // The process has one thread here, so the per-thread calls are whole.
    set_thread_groups(&[])?;
    set_thread_res_gid(Gid::ROOT, Gid::ROOT, Gid::ROOT)?;
    set_thread_res_uid(Uid::ROOT, Uid::ROOT, Uid::ROOT)?;
    // Every token switches identity from here, while there is one thread. A
    // client applies its own umask; the server's would strip bits from what a
    // caller makes.
    act_as_owners(settings.owned(window()?)?)?;
    rustix::process::umask(rustix::fs::Mode::empty());
    // While it still may: no namespace below this one. Not where a test has
    // two exports share the namespace: the second still has its own to make.
    if !room::off("userns") {
        for kind in NAMESPACES {
            #[allow(clippy::disallowed_methods, reason = "host settings, not an export")]
            std::fs::write(format!("/proc/sys/user/max_{kind}_namespaces"), "0")?;
        }
    }
    if let Some((tree, private)) = volume {
        room::furnish(tree, private)?;
    }
    drop_capabilities()?;
    set_no_new_privs(true)?;
    seccompiler::apply_filter(&filter()?).map_err(io::Error::other)?;
    // Said, not left to the id change.
    if !room::off("dumpable") {
        set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    }
    // Last: a change of credentials clears the signal. A parent that died
    // before it was set left this process to another.
    set_parent_process_death_signal(Some(Signal::KILL))?;
    // PROTOTYPE: in its room the parent is outside the PID namespace and reads
    // as none; the parent's own death signal ends it first.
    if outside && getppid() != Some(parent) {
        return Err(io::Error::other("the supervisor is gone"));
    }
    Ok(())
}

fn drop_capabilities() -> io::Result<()> {
    for bit in 0..CAPABILITY_BITS {
        let capability = CapabilitySet::from_bits_retain(1 << bit);
        if KEPT.union(RAISED).contains(capability) {
            continue;
        }
        match remove_capability_from_bounding_set(capability) {
            Ok(()) | Err(rustix::io::Errno::INVAL) => {}
            Err(e) => return Err(e.into()),
        }
    }
    set_capabilities(
        None,
        CapabilitySets {
            effective: KEPT,
            permitted: KEPT.union(RAISED),
            inheritable: CapabilitySet::empty(),
        },
    )?;
    Ok(())
}

/// The seccomp program: [`REFUSED`] and namespace flags of `clone` answer
/// EPERM, `clone3` answers ENOSYS (its flags cannot be read, and libc then
/// uses `clone`), a foreign architecture or an x32 call kills, the rest runs.
fn filter() -> io::Result<Vec<sock_filter>> {
    use libc::{BPF_ABS, BPF_JEQ, BPF_JGE, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_RET, BPF_W};
    let code = |parts: u32| u16::try_from(parts).map_err(io::Error::other);
    let number = |n: libc::c_long| u32::try_from(n).map_err(io::Error::other);
    let load = code(BPF_LD | BPF_W | BPF_ABS)?;
    let ret = code(BPF_RET | BPF_K)?;
    let step = |code, k| sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    // Skip the next `otherwise` instructions unless the test holds.
    let test = |op: u32, k, then, otherwise| {
        code(BPF_JMP | op | BPF_K).map(|code| sock_filter {
            code,
            jt: then,
            jf: otherwise,
            k,
        })
    };
    let refuse = |errno: i32| u32::try_from(errno).map(|e| step(ret, libc::SECCOMP_RET_ERRNO | e));
    let kill = step(ret, libc::SECCOMP_RET_KILL_PROCESS);
    let mut program = vec![
        step(load, ARCH_AT),
        test(BPF_JEQ, AUDIT_ARCH, 1, 0)?,
        kill.clone(),
        step(load, NR_AT),
    ];
    if cfg!(target_arch = "x86_64") {
        program.extend([test(BPF_JGE, X32_BIT, 0, 1)?, kill]);
    }
    program.extend([
        test(BPF_JEQ, number(libc::SYS_clone3)?, 0, 1)?,
        refuse(libc::ENOSYS).map_err(io::Error::other)?,
    ]);
    let walled = WALLED
        .iter()
        .filter(|(wall, _)| !room::off(wall))
        .flat_map(|(_, calls)| calls.iter());
    for &call in REFUSED.iter().chain(walled) {
        program.extend([
            test(BPF_JEQ, number(call)?, 0, 1)?,
            refuse(libc::EPERM).map_err(io::Error::other)?,
        ]);
    }
    if !room::off("sec-signal") {
        let own = u32::try_from(getpid().as_raw_nonzero().get()).map_err(io::Error::other)?;
        let denied = refuse(libc::EPERM).map_err(io::Error::other)?;
        let allow = step(ret, libc::SECCOMP_RET_ALLOW);
        for &call in SELF_ONLY {
            program.extend([
                test(BPF_JEQ, number(call)?, 0, 4)?,
                step(load, FIRST_ARGUMENT_AT),
                test(BPF_JEQ, own, 0, 1)?,
                allow.clone(),
                denied.clone(),
            ]);
        }
        // prlimit64 of itself is said as 0 too.
        program.extend([
            test(BPF_JEQ, number(libc::SYS_prlimit64)?, 0, 5)?,
            step(load, FIRST_ARGUMENT_AT),
            test(BPF_JEQ, 0, 1, 0)?,
            test(BPF_JEQ, own, 0, 1)?,
            allow,
            denied,
        ]);
    }
    let flags = u32::try_from(CLONE_NEW).map_err(io::Error::other)?;
    program.extend([
        test(BPF_JEQ, number(libc::SYS_clone)?, 0, 3)?,
        step(load, FIRST_ARGUMENT_AT),
        test(BPF_JSET, flags, 0, 1)?,
        refuse(libc::EPERM).map_err(io::Error::other)?,
        step(ret, libc::SECCOMP_RET_ALLOW),
    ]);
    Ok(program)
}
