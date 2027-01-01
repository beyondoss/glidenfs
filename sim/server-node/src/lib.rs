//! GlideNFS, unmodified, as a library: each process a world starts loads its own copy.

use std::ffi::{OsString, c_char};
use std::os::unix::ffi::OsStringExt;
use std::sync::atomic::AtomicBool;

/// The library's one entry: the server's own `run` with these arguments until `stop` is set, under a lease of `lease` seconds (the fixture's
/// own way to shorten it; 0 keeps the real one). Returns the exit code.
///
/// # Safety
/// `args` is `len` bytes of NUL-separated words, and `stop` lives across the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sim_server_run(args: *const c_char, len: usize, stop: *const AtomicBool, lease: u32) -> i32 {
    // SAFETY: the caller's contract.
    let (args, stop) = unsafe { (std::slice::from_raw_parts(args.cast::<u8>(), len), &*stop) };
    let args: Vec<OsString> = args.split(|b| *b == 0).filter(|w| !w.is_empty()).map(|w| OsString::from_vec(w.to_vec())).collect();
    glidenfs::set_fixture_lease_seconds(lease);
    // A story's folders are small: a walk of one still takes more than a step.
    glidenfs::watch::set_walk_slice(1);
    match glidenfs::run(&args, stop) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("sim: the server ended: {e}");
            1
        }
    }
}

/// Have `watch` hear what this copy's lending table does.
///
/// # Safety
/// `watch` is of the same build as this library.
#[unsafe(no_mangle)]
#[allow(improper_ctypes_definitions, reason = "both ends are one build")]
pub unsafe extern "C" fn sim_server_watch(watch: glidenfs::watch::Watch) {
    glidenfs::watch::watch(watch);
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
