//! Calls on a descriptor already held that ask no permission, so need no
//! token: the same answer under any identity.
#![allow(
    clippy::disallowed_methods,
    reason = "no permission is asked: see above"
)]
use rustix::fs::{self, AtFlags, StatxFlags};
use std::{ffi::CString, fs::File, mem::MaybeUninit, os::fd::AsRawFd};

/// `statx` of what `file` pins.
pub(in crate::volume) fn statx(file: &File, want: StatxFlags) -> rustix::io::Result<fs::Statx> {
    fs::statx(file, c"", AtFlags::EMPTY_PATH, want)
}

/// The target of the symlink `pin` holds.
pub(in crate::volume) fn target(pin: &File) -> rustix::io::Result<CString> {
    fs::readlinkat(pin, "", Vec::new())
}

/// The kernel's live path of `file`, into `buf`. `None` when it does not fit,
/// so may be cut short.
pub(in crate::volume) fn path<'b>(
    file: &File,
    buf: &'b mut [MaybeUninit<u8>; 4096],
) -> rustix::io::Result<Option<&'b [u8]>> {
    use std::io::Write;
    let mut link = [0u8; 40];
    let mut w = &mut link[..39];
    if write!(w, "/proc/self/fd/{}", file.as_raw_fd()).is_err() {
        return Err(rustix::io::Errno::NAMETOOLONG);
    }
    let Ok(link) = std::ffi::CStr::from_bytes_until_nul(&link) else {
        return Err(rustix::io::Errno::NAMETOOLONG);
    };
    match fs::readlinkat_raw(fs::CWD, link, buf) {
        Ok((got, _)) => Ok((got.len() < 4096).then_some(&*got)),
        Err(rustix::io::Errno::NAMETOOLONG) => Ok(None),
        Err(e) => Err(e),
    }
}
