//! What the server does to itself before it serves a volume: it keeps the
//! capabilities that acting as a file's owner takes and gives up the rest,
//! and refuses the calls serving never makes (design: real file owners,
//! section 4.2). It is done once, on the main thread, after the one thread
//! that keeps the host's privilege ([`crate::host::Host`]) is made: every
//! thread made later inherits it.
use crate::identity::{KEPT, RAISED, Window, act_as_owners};
use rustix::thread::{
    CapabilitySet, CapabilitySets, Gid, Uid, remove_capability_from_bounding_set,
    set_capabilities, set_no_new_privs, set_thread_groups, set_thread_res_gid,
    set_thread_res_uid,
};
use seccompiler::sock_filter;
use std::io;

/// `CAP_*` numbers end below this; the kernel answers EINVAL past its last.
const CAPABILITY_BITS: u32 = 64;

/// The calls refused with EPERM: kernel surface that serving never needs.
const REFUSED: &[libc::c_long] = &[
    // Namespaces: a new one is full capabilities again.
    libc::SYS_unshare,
    libc::SYS_setns,
    // Mounts and roots: the volumes' mounts are made before they get here.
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
    // Other processes.
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    // Large kernel interfaces with a history of holes.
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_io_uring_setup,
    // Kernel keyrings are not divided by volume.
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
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

/// Drop this thread, and every one made from it, to what serving needs, with
/// the ids of `window` to act as.
pub(super) fn confine(window: Window) -> io::Result<()> {
    set_thread_groups(&[])?;
    set_thread_res_gid(Gid::ROOT, Gid::ROOT, Gid::ROOT)?;
    set_thread_res_uid(Uid::ROOT, Uid::ROOT, Uid::ROOT)?;
    act_as_owners(window)?;
    // A client applies its own umask; the server's would strip bits from what
    // a caller makes.
    rustix::process::umask(rustix::fs::Mode::empty());
    drop_capabilities()?;
    set_no_new_privs(true)?;
    seccompiler::apply_filter(&filter()?).map_err(io::Error::other)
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
    for &call in REFUSED {
        program.extend([
            test(BPF_JEQ, number(call)?, 0, 1)?,
            refuse(libc::EPERM).map_err(io::Error::other)?,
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
