//! The client that runs in a sandbox, unmodified, as a library: each process a world starts loads its own copy.

use glidenfs_client::{fuse::Device, mount, nfs::Route};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd as _, BorrowedFd, IntoRawFd as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// How long a call waits for a server that does not answer.
const PATIENCE: Duration = Duration::from_secs(120);

fn copy(fd: i32) -> std::io::Result<std::os::fd::OwnedFd> {
    // SAFETY: the callers' descriptors are open.
    unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()
}

/// Lay out a mount for the device `fuse`: the descriptor of its memory file, which outlives every process that serves it. -1: it failed.
///
/// # Safety
/// `fuse` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sim_client_lay_out(fuse: i32) -> i32 {
    let made = copy(fuse).and_then(mount::unmounted).and_then(|device| copy(std::os::fd::AsRawFd::as_raw_fd(&device.descriptors().1.as_fd())));
    match made {
        Ok(memory) => memory.into_raw_fd(),
        Err(e) => {
            eprintln!("sim: the mount could not be laid out: {e}");
            -1
        }
    }
}

/// Serve the mount of `fuse` and `memory` from the server on `port`, with its log in the folder of `machine`, until the device's other end goes. Returns the exit code.
///
/// # Safety
/// Both are open for as long as this runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sim_client_run(fuse: i32, memory: i32, port: u16, machine: u8) -> i32 {
    let run = || {
        let device = Arc::new(Device::kept(copy(fuse)?, copy(memory)?, None, None));
        let settings = mount::Settings {
            route: Route { server: SocketAddr::from((Ipv4Addr::LOCALHOST, port)), privileged_port: false, stall: Duration::from_secs(20) },
            folder: vec![b"v000".to_vec()],
            ring: PathBuf::from(format!("machine-{machine}/ring")),
            patience: PATIENCE,
            boot_id: PathBuf::from(format!("machine-{machine}/boot")),
            snapshots: mount::Snapshots::Told(PathBuf::from(format!("machine-{machine}/vmclock"))),
        };
        mount::serve(&device, &settings)
    };
    match run() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("sim: the client ended: {e}");
            1
        }
    }
}

/// Have `watch` hear what this copy's holder and owner link do, and `point` each point of a change's way.
///
/// # Safety
/// Both are of the same build as this library.
#[unsafe(no_mangle)]
#[allow(improper_ctypes_definitions, reason = "both ends are one build")]
pub unsafe extern "C" fn sim_client_watch(watch: glidenfs_client::probe::Lending, point: glidenfs_client::probe::Watch) {
    glidenfs_client::probe::lending(watch);
    glidenfs_client::probe::watch(point);
}

/// Write what this copy ran to `path`, in a build that counts it (`sim/exam/client.sh`). The world ends with `_exit`, which would lose it.
///
/// # Safety
/// `path` is a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sim_cover(path: *const std::ffi::c_char) {
    #[cfg(sim_cover)]
    {
        unsafe extern "C" {
            fn __llvm_profile_set_filename(name: *const std::ffi::c_char);
            fn __llvm_profile_write_file() -> i32;
        }
        // SAFETY: the counting runtime of this build; it keeps the name, which is used before this returns.
        unsafe {
            __llvm_profile_set_filename(path);
            __llvm_profile_write_file();
        }
    }
    #[cfg(not(sim_cover))]
    let _ = path;
}
