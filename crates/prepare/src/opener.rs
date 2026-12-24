//! The helper of one volume: it opens an object of the volume's file system by
//! its ext4 handle, which the export's process cannot (the call needs
//! `CAP_DAC_READ_SEARCH` in the host's user namespace), and gives back a
//! descriptor that only names the object (`O_PATH`).
//!
//! [`start`] runs `--open-detach UID GID CELL`, which puts itself in the
//! cgroup CELL (unless it is `-`), starts `--open UID GID` and leaves, so that
//! init reaps it. Stdin of both is a `SOCK_SEQPACKET` control socket, stdout
//! the volume's mount. The helper takes its lanes from the control socket: K messages of one byte, K, each with one `SOCK_SEQPACKET`
//! socket, and with the first one the stderr it reports on. One thread answers each lane, so the process has K threads. A
//! request on a lane is the eight bytes of an ext4 handle: inode and
//! generation, little-endian. The reply is the same eight bytes and an errno,
//! with the descriptor when the errno is 0. It never runs with fewer lanes
//! than it took: the end of any one ends the process.
use crate::arguments::word;
use glidenfs_kernels::handle::{MAX_LANES, openable};
use name_to_handle_at::{FileHandle, open_by_handle_at};
use rustix::{
    fs::{self, Mode, OFlags},
    io::Errno,
    net::{AddressFamily, RecvFlags, SocketFlags, SocketType, recv, socketpair},
    process::{DumpableBehavior, set_dumpable_behavior},
    thread::{
        CapabilitySet, CapabilitySets, Gid, Uid, remove_capability_from_bounding_set,
        set_capabilities, set_keep_capabilities, set_no_new_privs, set_thread_groups,
        set_thread_res_gid, set_thread_res_uid,
    },
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};
use std::{
    ffi::OsString,
    io,
    os::fd::{AsFd, OwnedFd},
    path::Path,
    process::{Command, Stdio},
    sync::Barrier,
    thread,
};

/// A helper in no cgroup of its own, as tests run it.
const NO_CELL: &str = "-";
/// `--open-detach UID GID CELL`.
pub(crate) const DETACH: &str = "--open-detach";
/// `--open UID GID`.
pub(crate) const HELPER: &str = "--open";
/// `FILEID_INO32_GEN`: the type of an ext4 handle.
const EXT4_HANDLE: i32 = 1;
/// The inode and the generation.
const REQUEST: usize = 8;
/// The only way an object is opened: a name for it, no access to it.
const FLAGS: i32 = libc::O_PATH | libc::O_CLOEXEC;

/// What the supervisor writes to limit the helper.
const LIMITS: [&str; 4] = [
    "memory.max",
    "memory.oom.group",
    "memory.swap.max",
    "pids.max",
];

/// The supervisor limits the helper's cgroup. A controller turned on before
/// the cgroup was made left its files root's; one turned on later, by the
/// supervisor, gives it the files itself.
fn give_limits(cell: &Path, user: u32, group: u32) -> io::Result<()> {
    for file in LIMITS {
        match std::os::unix::fs::chown(cell.join(file), Some(user), Some(group)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// Start the helper of the volume mounted at `mount`, in the cgroup `cell`,
/// and return the control socket its lanes go to.
pub(crate) fn start(mount: &OwnedFd, cell: &Path, user: u32, group: u32) -> io::Result<OwnedFd> {
    let (ours, theirs) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let status = Command::new("/proc/self/exe")
        .arg(DETACH)
        .args([user.to_string(), group.to_string()])
        .arg(cell)
        .stdin(Stdio::from(theirs))
        .stdout(Stdio::from(mount.try_clone()?))
        .status()?;
    if status.success() {
        Ok(ours)
    } else {
        Err(io::Error::other(format!("the open helper: {status}")))
    }
}

pub(crate) fn detach(args: &[OsString]) -> io::Result<()> {
    let [user, group, cell] = args else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    if cell != NO_CELL {
        let cell = Path::new(cell);
        if let Err(e) = std::fs::create_dir(cell)
            && e.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(e);
        }
        give_limits(cell, word(user)?, word(group)?)?;
        // What this starts is in the same cgroup.
        std::fs::write(cell.join("cgroup.procs"), "0")?;
    }
    Command::new("/proc/self/exe")
        .arg(HELPER)
        .args([user, group])
        // It outlives its starter, whose caller may wait for this pipe to
        // close. The first lane brings the server's.
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
}

pub(crate) fn serve(args: &[OsString]) -> io::Result<()> {
    let [user, group] = args else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    // The handed mount only names its root: the call wants a real directory,
    // opened while this process still may.
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mount = fs::openat(io::stdout(), c".", flags, Mode::empty())?;
    drop_to(Uid::from_raw(word(user)?), Gid::from_raw(word(group)?))?;
    let (first, rest) = lanes()?;
    serve_lanes(&mount, &first, &rest, &filter().map_err(io::Error::other)?)
}

/// The sockets the control socket brings, one a message, each saying how many
/// there are.
fn lanes() -> io::Result<(OwnedFd, Vec<OwnedFd>)> {
    let next = || -> io::Result<(usize, OwnedFd)> {
        let mut count = [0u8];
        let (_, [lane]) = crate::handover::receive::<1>(io::stdin(), &mut count)?;
        Ok((usize::from(u8::from_le_bytes(count)), lane))
    };
    let other = || io::Error::other("a lane count that is none");
    let mut count = [0u8];
    let (_, [first, errors]) = crate::handover::receive::<2>(io::stdin(), &mut count)?;
    rustix::stdio::dup2_stderr(errors)?;
    let count = usize::from(u8::from_le_bytes(count));
    if !(1..=MAX_LANES).contains(&count) {
        return Err(other());
    }
    let mut rest = Vec::with_capacity(count - 1);
    for _ in 1..count {
        match next()? {
            (same, lane) if same == count => rest.push(lane),
            _ => return Err(other()),
        }
    }
    Ok((first, rest))
}

/// One thread a lane, this one included, every one of them under `filter`
/// before it answers.
fn serve_lanes(
    mount: &OwnedFd,
    first: &OwnedFd,
    rest: &[OwnedFd],
    filter: &BpfProgram,
) -> io::Result<()> {
    // Met twice: once every thread has started, whose calls the filter does
    // not have, and once the filter is on all of them.
    let gate = Barrier::new(rest.len() + 1);
    thread::scope(|scope| {
        for lane in rest {
            let gate = &gate;
            let started = thread::Builder::new().spawn_scoped(scope, move || {
                gate.wait();
                gate.wait();
                whole(answer(mount, lane));
            });
            if let Err(e) = started {
                whole(Err(e));
            }
        }
        gate.wait();
        if let Err(e) = seccompiler::apply_filter_all_threads(filter) {
            whole(Err(io::Error::other(e)));
        }
        gate.wait();
        whole(answer(mount, first))
    })
}

/// End the process with what ended one lane, so that none is served without
/// the others. A panic here or a seccomp kill ends it too.
fn whole(lane: io::Result<()>) -> ! {
    let code = match lane {
        Ok(()) => 0,
        Err(e) => {
            crate::report(format_args!("opener: {e}"));
            1
        }
    };
    std::process::exit(code)
}

/// Run as `user` with the one capability the call needs and no way to more.
fn drop_to(user: Uid, group: Gid) -> io::Result<()> {
    // While this still holds CAP_SETPCAP.
    for bit in 0..64 {
        match remove_capability_from_bounding_set(CapabilitySet::from_bits_retain(1 << bit)) {
            Ok(()) | Err(Errno::INVAL) => {}
            Err(e) => return Err(e.into()),
        }
    }
    set_keep_capabilities(true)?;
    set_thread_groups(&[])?;
    set_thread_res_gid(group, group, group)?;
    set_thread_res_uid(user, user, user)?;
    let kept = CapabilitySet::DAC_READ_SEARCH;
    set_capabilities(
        None,
        CapabilitySets {
            effective: kept,
            permitted: kept,
            inheritable: CapabilitySet::empty(),
        },
    )?;
    // Said, not left to the id change: that only does it when an id really
    // changes, and to what `fs.suid_dumpable` says. The supervisor has this
    // uid and must not reach into this process.
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    Ok(set_no_new_privs(true)?)
}

/// The calls the loop makes. Anything else kills the process.
fn filter() -> Result<BpfProgram, seccompiler::BackendError> {
    let any = [
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_close,
        libc::SYS_exit,
        libc::SYS_exit_group,
        // A thread that calls exit while another is exiting waits here.
        #[cfg(target_arch = "x86_64")]
        libc::SYS_pause,
        #[cfg(not(target_arch = "x86_64"))]
        libc::SYS_ppoll,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigprocmask,
        libc::SYS_sigaltstack,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_futex,
    ];
    // One argument of a call, which must be `value`.
    let only = |argument, value: i32| {
        SeccompCondition::new(
            argument,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            u64::from(value.unsigned_abs()),
        )
        .and_then(|c| SeccompRule::new(vec![c]))
    };
    let mut rules: std::collections::BTreeMap<i64, Vec<SeccompRule>> =
        any.into_iter().map(|call| (call, Vec::new())).collect();
    rules.insert(libc::SYS_open_by_handle_at, vec![only(2, FLAGS)?]);
    // Its own complaint, and nothing else it may hold open.
    rules.insert(libc::SYS_write, vec![only(0, libc::STDERR_FILENO)?]);
    // The standard library's check of a descriptor it closes, in debug builds.
    rules.insert(libc::SYS_fcntl, vec![only(1, libc::F_GETFD)?]);
    SeccompFilter::new(
        rules,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()
}

fn answer(mount: &OwnedFd, socket: &OwnedFd) -> io::Result<()> {
    // A panic unwinds one thread only.
    let _abort = AbortOnPanic;
    loop {
        // One byte more than a request, so that a longer one is seen.
        let mut request = [0u8; REQUEST + 1];
        // No room for descriptors: any the peer sends are dropped.
        let (_, length) = recv(socket, &mut request[..], RecvFlags::TRUNC)?;
        if length == 0 {
            return Ok(());
        }
        let Some((asked, [])) = request
            .get(..length)
            .and_then(<[u8]>::split_first_chunk::<REQUEST>)
        else {
            return Err(io::Error::other("a request that is no handle"));
        };
        let opened = open(mount, asked);
        let mut reply = [0u8; REQUEST + 4];
        let errno = opened.as_ref().err().map_or(0, |e| e.raw_os_error());
        let (echo, status) = reply.split_at_mut(REQUEST);
        echo.copy_from_slice(asked);
        status.copy_from_slice(&errno.to_le_bytes());
        let fds: Vec<_> = opened.iter().map(AsFd::as_fd).collect();
        crate::handover::send(socket, &reply, &fds)?;
    }
}

struct AbortOnPanic;

impl Drop for AbortOnPanic {
    fn drop(&mut self) {
        if thread::panicking() {
            std::process::exit(1);
        }
    }
}

fn open(mount: &OwnedFd, asked: &[u8; REQUEST]) -> Result<OwnedFd, Errno> {
    let [a, b, c, d, ..] = *asked;
    if !openable(u32::from_le_bytes([a, b, c, d])) {
        return Err(Errno::PERM);
    }
    let handle = FileHandle {
        handle_type: EXT4_HANDLE,
        handle: asked.to_vec(),
    };
    open_by_handle_at(mount, &handle, FLAGS)
        .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))
}
