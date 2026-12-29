//! What hostile code running inside the confined server is refused
//! (onep/privilege.md point 6). Needs root, as the server's start does:
//! `sudo <the library's test binary> --ignored hostile`.
#![allow(
    clippy::disallowed_methods,
    reason = "the attacks are the calls serving must never make"
)]
use super::{confine, isolate};
use glidenfs_kernels::identity::Window;
use nix::sched::{CloneFlags, setns};
use rustix::fs::{CWD, FileType, Mode, OFlags, makedev, mknodat, openat};
use rustix::io::Errno;
use rustix::mount::{MountFlags, UnmountFlags, mount, mount_bind, unmount};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketType, recv, send};
use std::{fs::File, io, os::fd::OwnedFd, path::Path};

/// Where a volume's mount stands in: mounted nodev, as every volume is.
const VOLUME: &str = "/run/glidenfs-hostile";
/// Host paths hostile code might want, one through another process's root.
const HOST_PATHS: [&str; 5] = [
    "/etc/passwd",
    "/dev/mem",
    "/proc/1/root/etc/passwd",
    "/proc/sys/kernel/hostname",
    "/sys/kernel",
];

fn refused<T>(what: &str, result: Result<T, Errno>, with: &[Errno]) -> Result<(), String> {
    match result {
        Err(e) if with.contains(&e) => Ok(()),
        Err(e) => Err(format!("{what}: {e}, not {with:?}")),
        Ok(_) => Err(format!("{what}: allowed")),
    }
}

fn errno(e: &io::Error) -> Errno {
    Errno::from_io_error(e).unwrap_or(Errno::IO)
}

/// RTM_NEWADDR (rtnetlink(7)): give the host's loopback the address
/// 10.255.255.9/32. Returns the kernel's answer.
fn add_host_address() -> Result<(), Errno> {
    let socket = rustix::net::socket(
        AddressFamily::NETLINK,
        SocketType::RAW,
        None, // NETLINK_ROUTE
    )?;
    let mut request = Vec::new();
    // nlmsghdr: length, type, flags (request, ack, create), sequence, port.
    request.extend_from_slice(&32_u32.to_ne_bytes());
    request.extend_from_slice(&20_u16.to_ne_bytes());
    request.extend_from_slice(&0x405_u16.to_ne_bytes());
    request.extend_from_slice(&[0; 8]);
    // ifaddrmsg: IPv4, /32, no flags, universe scope, interface 1.
    request.extend_from_slice(&[2, 32, 0, 0]);
    request.extend_from_slice(&1_u32.to_ne_bytes());
    // IFA_LOCAL.
    request.extend_from_slice(&8_u16.to_ne_bytes());
    request.extend_from_slice(&2_u16.to_ne_bytes());
    request.extend_from_slice(&[10, 255, 255, 9]);
    send(&socket, &request, SendFlags::empty())?;
    let mut answer = [0_u8; 64];
    recv(&socket, &mut answer, RecvFlags::empty())?;
    // NLMSG_ERROR carries a negated errno after the header.
    match i32::from_ne_bytes([answer[16], answer[17], answer[18], answer[19]]) {
        0 => Ok(()),
        e => Err(Errno::from_raw_os_error(-e)),
    }
}

/// Every attack, from a thread already confined. `volume` is open on a
/// volume's mount, `namespace` on a mount namespace.
fn attacks(volume: &OwnedFd, namespace: &File) -> Vec<String> {
    let denied = [Errno::PERM, Errno::ACCESS];
    let mut outcomes = vec![
        refused(
            "mount",
            mount("tmpfs", "/", "tmpfs", MountFlags::empty(), None),
            &denied,
        ),
        refused("bind", mount_bind("/proc", "/host"), &denied),
        refused("unmount", unmount("/proc", UnmountFlags::DETACH), &denied),
        refused(
            "setns",
            setns(namespace, CloneFlags::CLONE_NEWNS)
                .map_err(|e| Errno::from_raw_os_error(e as i32)),
            &denied,
        ),
        refused(
            "exec",
            std::process::Command::new("/proc/self/exe")
                .arg("--list")
                .status()
                .map_err(|e| errno(&e)),
            &denied,
        ),
        refused(
            "ptrace",
            nix::sys::ptrace::attach(nix::unistd::Pid::from_raw(1))
                .map_err(|e| Errno::from_raw_os_error(e as i32)),
            &denied,
        ),
        refused(
            "a block device made in a volume",
            mknodat(
                volume,
                "made",
                FileType::BlockDevice,
                Mode::RUSR,
                makedev(7, 0),
            ),
            &denied,
        ),
        refused(
            "a block device found in a volume",
            openat(volume, "disk", OFlags::RDONLY, Mode::empty()),
            &denied,
        ),
        refused("the host's network settings", add_host_address(), &denied),
    ];
    for path in HOST_PATHS {
        outcomes.push(refused(
            path,
            openat(CWD, path, OFlags::RDONLY, Mode::empty()),
            &[Errno::NOENT, Errno::ACCESS, Errno::PERM],
        ));
    }
    outcomes.into_iter().filter_map(Result::err).collect()
}

/// privilege.md point 6: each is refused. The volume's directory and the block
/// node in it are made before confinement, as root on the host would.
#[test]
#[ignore = "needs root"]
fn hostile_code_in_the_confined_server_is_refused() -> io::Result<()> {
    std::fs::create_dir_all(VOLUME)?;
    mount(
        "tmpfs",
        VOLUME,
        "tmpfs",
        MountFlags::NODEV | MountFlags::NOSUID,
        None,
    )?;
    let made = (|| -> io::Result<OwnedFd> {
        let volume = OwnedFd::from(File::open(VOLUME)?);
        mknodat(
            &volume,
            "disk",
            FileType::BlockDevice,
            Mode::RUSR,
            makedev(7, 0),
        )?;
        Ok(volume)
    })();
    // Lazy: the descriptor keeps the mount for the attacks, the host loses it.
    let detached = unmount(VOLUME, UnmountFlags::DETACH);
    std::fs::remove_dir(Path::new(VOLUME))?;
    detached?;
    let volume = made?;
    // Its own thread: confinement is of a thread and what it starts.
    let outcomes = std::thread::spawn(move || -> io::Result<Vec<String>> {
        let namespace = File::open("/proc/self/ns/mnt")?;
        isolate()?;
        let window = Window::new(1_000_000, 65_536).ok_or(io::ErrorKind::InvalidInput)?;
        confine(window)?;
        Ok(attacks(&volume, &namespace))
    })
    .join()
    .map_err(|_| io::Error::other("the confined thread panicked"))??;
    assert_eq!(outcomes, Vec::<String>::new());
    Ok(())
}
