//! `sync_file_range` over a whole file. It writes pages out and no more: no
//! metadata is committed and no device cache flushed. A caller gets
//! durability only from a later commit that does both.
use std::{
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd},
};

/// Start writing out every dirty page of `file`, without waiting for it.
pub fn start(file: impl AsFd) -> io::Result<()> {
    range(file.as_fd(), libc::SYNC_FILE_RANGE_WRITE)
}

/// Write out every dirty page of `file` and wait until all have been written.
/// An error of an earlier write-out of the file is answered here too.
pub fn wait(file: impl AsFd) -> io::Result<()> {
    range(
        file.as_fd(),
        libc::SYNC_FILE_RANGE_WAIT_BEFORE
            | libc::SYNC_FILE_RANGE_WRITE
            | libc::SYNC_FILE_RANGE_WAIT_AFTER,
    )
}

#[allow(unsafe_code, reason = "no crate offers a safe sync_file_range")]
fn range(file: BorrowedFd<'_>, flags: libc::c_uint) -> io::Result<()> {
    // SAFETY: the call takes no pointer, and `file` is open while borrowed.
    // A length of 0 means up to the end of the file.
    let result = unsafe { libc::sync_file_range(file.as_raw_fd(), 0, 0, flags) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
