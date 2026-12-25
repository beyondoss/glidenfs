//! The preparation program (design: real file owners, section 4.2). Root runs
//! it once before a supervisor: for each export it checks the
//! volume root and the id range, makes a user namespace the supervisor's user
//! owns, maps it, and clones two idmapped mounts of the volume. It then becomes
//! the supervisor, as that user, with those descriptors waiting on stdin, so
//! nothing that ran as root stays.
//!
//! Run with `--add`, it prepares the same way and then, instead of becoming
//! the supervisor, sends each export to the one whose socket is stdin as an
//! `ADD` line with its descriptors, and exits.
//!
//! An export that fails any step is not started, and says why. Every step can
//! be repeated after a crash at any point: the namespace and mounts die with
//! the process, and the claim on the id range it leaves is free once nothing
//! holds it (see `ranges`).
mod arguments;
mod checks;
#[path = "../../glidenfs/src/handover.rs"]
mod handover;
mod mounts;
mod namespace;
mod opener;
mod ranges;
mod reserve;

use arguments::{Arguments, Request, Then};
use rustix::{
    net::{AddressFamily, SocketFlags, SocketType, socketpair},
    process::{Resource, getrlimit, setrlimit},
    thread::{Gid, Uid, set_thread_groups, set_thread_res_gid, set_thread_res_uid},
};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Write},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::process::CommandExt,
    },
    path::Path,
    process::{Command, ExitCode, Stdio},
    thread,
};

/// Room for every export's message before anyone reads them.
const SEND_BUFFER: usize = 4 << 20;

/// One export, ready to hand over.
struct Prepared<'a> {
    request: &'a Request,
    namespace: File,
    tree: OwnedFd,
    private: OwnedFd,
    /// The locked claim on its range, which the supervisor keeps.
    claim: File,
    /// The control socket of the volume's open helper.
    opener: OwnedFd,
}

impl Prepared<'_> {
    /// What the supervisor gets, in this order.
    fn descriptors(&self) -> [BorrowedFd<'_>; 5] {
        [
            self.namespace.as_fd(),
            self.tree.as_fd(),
            self.private.as_fd(),
            self.claim.as_fd(),
            self.opener.as_fd(),
        ]
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let result = match args.split_first() {
        Some((first, rest)) if first == namespace::HOLD => namespace::hold(rest),
        Some((first, rest)) if first == mounts::HELPER => mounts::helper(rest),
        Some((first, rest)) if first == opener::DETACH => opener::detach(rest),
        Some((first, rest)) if first == opener::HELPER => opener::serve(rest),
        _ => run(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            report(format_args!("{e}"));
            ExitCode::FAILURE
        }
    }
}

fn report(line: std::fmt::Arguments<'_>) {
    // Nowhere left to say that stderr is gone.
    let _closed = writeln!(io::stderr(), "glidenfs-prepare: {line}").is_err();
}

/// Returns only on failure: success becomes the supervisor.
fn run(args: &[OsString]) -> io::Result<()> {
    let args = Arguments::parse(args)?;
    if !rustix::process::geteuid().is_root() {
        return Err(io::Error::other("must run as root"));
    }
    // Neither needs the other: the version of `mount` and the host's users.
    let claims = thread::scope(|scope| {
        let version = scope.spawn(mounts::require_util_linux);
        let claims = ranges::Claims::open(&args.claims);
        joined(version).and(claims)
    })?;
    open_files_to_the_limit()?;
    checks::apart(&args.exports)?;
    let mut ready = Vec::with_capacity(args.exports.len());
    for request in &args.exports {
        match prepare(&args, &claims, request) {
            Ok(prepared) => ready.push(prepared),
            Err(e) => report(format_args!(
                "export {} {}: not started: {e}",
                request.address, request.port
            )),
        }
    }
    if ready.is_empty() {
        return Err(io::Error::other("no export could be prepared"));
    }
    match &args.then {
        Then::Add => hand_to_running(&ready, args.exports.len()),
        Then::Serve { server, args: rest } => {
            delegate(&args.cgroup, args.user, args.group)?;
            become_supervisor(&args, &ready, server, rest)
        }
    }
}

/// Each export is one message: its `ADD` line and its descriptors, which the
/// server pairs. Fails if any export was not sent.
fn hand_to_running(ready: &[Prepared<'_>], asked: usize) -> io::Result<()> {
    for p in ready {
        let request = p.request;
        let (Some(root), Some(grant)) = (request.root.to_str(), request.grant.to_str()) else {
            return Err(io::Error::other("a root or grant that is no text"));
        };
        if [root, grant]
            .iter()
            .any(|w| w.contains(char::is_whitespace))
        {
            return Err(io::Error::other("a root or grant with a space"));
        }
        let mut line = format!("ADD {} {} {root} {grant}", request.address, request.port);
        if request.restored {
            line.push_str(" restored");
        }
        if let Some(token) = &request.resume {
            line.push_str(" resume=");
            line.push_str(token);
        }
        for setting in &request.settings {
            line.push(' ');
            line.push_str(setting);
        }
        line.push('\n');
        handover::send(io::stdin(), line.as_bytes(), &p.descriptors())?;
    }
    if ready.len() == asked {
        Ok(())
    } else {
        Err(io::Error::other("not every export was added"))
    }
}

/// Every export's five descriptors are held until the handover, which for the
/// most a server takes is past the usual soft limit.
fn open_files_to_the_limit() -> io::Result<()> {
    let mut limit = getrlimit(Resource::Nofile);
    limit.current = limit.maximum;
    Ok(setrlimit(Resource::Nofile, limit)?)
}

fn prepare<'a>(
    args: &Arguments,
    claims: &ranges::Claims,
    request: &'a Request,
) -> io::Result<Prepared<'a>> {
    checks::volume_root(&request.root)?;
    // A revoked folder is not added to a running server.
    if matches!(args.then, Then::Add) {
        checks::not_revoked(&request.root)?;
    }
    let cell = args.cgroup.join(format!("export-{}", request.base));
    let claim = claims.claim(&ranges::Wanted {
        root: &request.root,
        cgroup: &cell,
        base: request.base,
        window: args.window,
        user: args.user,
        group: args.group,
    })?;
    // The private id of the export, as the host numbers it (`namespace`).
    let private = request
        .base
        .checked_add(args.window)
        .ok_or(io::ErrorKind::InvalidInput)?;
    // The reserve remounts the volume, which takes longer than the rest here
    // and needs none of it: side by side, and both done before the helper,
    // so that a volume refused for its reserve gets no cgroup.
    let (reserved, mapped) = thread::scope(|scope| {
        let reserve = scope.spawn(|| reserve::give(&request.root, private));
        let mapped = idmapped(args, request);
        (joined(reserve), mapped)
    });
    reserved?;
    let (held, [tree, private]) = mapped?;
    let opener = opener::start(&tree, &handover::opener_cell(&cell), args.user, args.group)?;
    Ok(Prepared {
        request,
        namespace: held.finish()?,
        tree,
        private,
        claim,
        opener,
    })
}

/// The export's user namespace, and its two mounts mapped by it.
fn idmapped(args: &Arguments, request: &Request) -> io::Result<(namespace::Held, [OwnedFd; 2])> {
    let held = namespace::Held::make(args.user, request.base, args.window)?;
    let mounts = mounts::idmapped(
        &held.path(),
        &[request.root.join("v000"), request.root.join("private")],
    )?;
    Ok((held, mounts))
}

/// What `thread` returned; its panic goes on here.
fn joined<T>(thread: thread::ScopedJoinHandle<'_, T>) -> T {
    thread
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Give the supervisor's user the files of a delegated cgroup subtree, as a
/// service manager does for the unit's own user.
fn delegate(cgroup: &Path, user: u32, group: u32) -> io::Result<()> {
    let files = ["cgroup.procs", "cgroup.subtree_control", "cgroup.threads"];
    let owned = files.iter().map(|f| cgroup.join(f));
    for path in std::iter::once(cgroup.to_path_buf()).chain(owned) {
        std::os::unix::fs::chown(&path, Some(user), Some(group))?;
    }
    Ok(())
}

fn become_supervisor(
    args: &Arguments,
    ready: &[Prepared<'_>],
    server: &Path,
    server_args: &[OsString],
) -> io::Result<()> {
    let (ours, theirs) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::net::sockopt::set_socket_send_buffer_size(&ours, SEND_BUFFER)?;
    // A queue too small for the messages is an error, never a wait.
    rustix::io::ioctl_fionbio(&ours, true)?;
    for p in ready {
        let name = format!(
            "{} {} {}",
            p.request.address,
            p.request.port,
            p.request.settings.join(" ")
        );
        handover::send(&ours, name.as_bytes(), &p.descriptors())?;
    }
    handover::send(&ours, b"C", &[io::stdin().as_fd()])?;
    drop(ours);

    // This process has one thread, so the per-thread calls are whole.
    let (uid, gid) = (Uid::from_raw(args.user), Gid::from_raw(args.group));
    set_thread_groups(&[])?;
    set_thread_res_gid(gid, gid, gid)?;
    set_thread_res_uid(uid, uid, uid)?;

    let mut command = Command::new(server);
    command
        .arg("--handed-over")
        .arg(ready.len().to_string())
        .args(server_args);
    for p in ready {
        command
            .arg(p.request.address.to_string())
            .arg(p.request.port.to_string())
            .arg(&p.request.root)
            .arg(&p.request.grant);
    }
    Err(command.stdin(Stdio::from(theirs)).exec())
}
