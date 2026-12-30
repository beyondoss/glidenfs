//! What the server does to itself before anyone can ask it anything: it leaves
//! the host's files behind, keeps the capabilities that acting as a file's
//! owner takes and no other, and refuses the calls serving never makes
//! (onep/privilege.md, design: real file owners, section 4.2). It is done on
//! the main thread before any other is made, so every thread inherits it.
use crate::identity::{KEPT, RAISED, act_as_owners};
use crate::volume::HOST;
use glidenfs_kernels::identity::Window;
use nix::sched::{CloneFlags, unshare};
use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_change,
    mount_remount, unmount,
};
use rustix::thread::{
    CapabilitySet, CapabilitySets, Gid, Uid, remove_capability_from_bounding_set, set_capabilities,
    set_no_new_privs, set_thread_groups, set_thread_res_gid, set_thread_res_uid,
};
use seccompiler::sock_filter;
use std::io;
use std::os::unix::fs::DirBuilderExt;

/// `CAP_*` numbers end below this; the kernel answers EINVAL past its last.
const CAPABILITY_BITS: u32 = 64;

/// The calls refused with EPERM: kernel surface that serving never needs.
const REFUSED: &[libc::c_long] = &[
    // Another program: serving runs none.
    libc::SYS_execve,
    libc::SYS_execveat,
    // Kernel modules.
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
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

/// Where the empty root is made: a directory every Linux has, and none of
/// those bound into it. The mount is in a namespace of the server's own and
/// hides nothing from the host.
const EMPTY: &str = "/tmp";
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

/// What the durability check of a volume reads (`volume::storage`): device
/// names and ext4 options.
const KEPT_OF_HOST: [&str; 2] = ["/sys/dev/block", "/proc/fs/ext4"];

/// Leave the host's files: a mount namespace of this thread's own whose root
/// is an empty read-only directory with nothing in it but a `/proc` of
/// processes alone, for `/proc/self`. Volumes arrive as detached mounts, so
/// nothing is looked up by a path of the host after this but what
/// [`KEPT_OF_HOST`] names, read-only.
#[allow(
    clippy::disallowed_methods,
    reason = "umask and chdir are the process's: once, before any other thread"
)]
pub(super) fn isolate() -> io::Result<()> {
    // A client applies its own umask; the server's would strip bits from what
    // a caller makes, and close the directories below to the ids it acts as.
    rustix::process::umask(rustix::fs::Mode::empty());
    unshare(CloneFlags::CLONE_NEWNS)?;
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )?;
    let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    mount("tmpfs", EMPTY, "tmpfs", flags, None)?;
    let empty = std::path::Path::new(EMPTY);
    let proc = empty.join("proc");
    make_directory(&proc)?;
    mount("proc", &proc, "proc", flags, Some(c"subset=pid"))?;
    for kept in KEPT_OF_HOST {
        let at = format!("{EMPTY}{HOST}{kept}");
        make_directory(std::path::Path::new(&at))?;
        mount_bind(kept, &at)?;
        mount_remount(&*at, flags | MountFlags::BIND | MountFlags::RDONLY, "")?;
    }
    rustix::process::chdir(EMPTY)?;
    // The old root ends up over the new one, where it is detached.
    rustix::process::pivot_root(".", ".")?;
    unmount(".", UnmountFlags::DETACH)?;
    rustix::process::chdir("/")?;
    mount_remount("/", flags | MountFlags::BIND | MountFlags::RDONLY, "")?;
    Ok(())
}

/// `path` and what is above it, under the empty root, for any id to pass.
fn make_directory(path: &std::path::Path) -> io::Result<()> {
    #[allow(clippy::disallowed_methods, reason = "the server's own empty root")]
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(path)
}

/// Drop this thread, and every one made from it, to what serving needs, with
/// the ids of `window` to act as.
pub(super) fn confine(window: Window) -> io::Result<()> {
    set_thread_groups(&[])?;
    set_thread_res_gid(Gid::ROOT, Gid::ROOT, Gid::ROOT)?;
    set_thread_res_uid(Uid::ROOT, Uid::ROOT, Uid::ROOT)?;
    act_as_owners(window)?;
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

#[cfg(test)]
mod tests;
