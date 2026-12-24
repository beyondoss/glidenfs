//! A shared mapping of a file, which a test cannot have without `unsafe`.
#![allow(unsafe_code)]
use rustix::mm::{MapFlags, MsyncFlags, ProtFlags};
use std::{fs::File, io, os::fd::AsFd};

/// The first `len` bytes of a file, mapped shared.
pub struct Map {
    at: *mut u8,
    len: usize,
}

impl Map {
    pub fn new(file: &File, len: usize, write: bool) -> io::Result<Self> {
        let protect = if write {
            ProtFlags::READ | ProtFlags::WRITE
        } else {
            ProtFlags::READ
        };
        // SAFETY: a new mapping at an address the kernel picks.
        let at = unsafe {
            rustix::mm::mmap(
                std::ptr::null_mut(),
                len,
                protect,
                MapFlags::SHARED,
                file.as_fd(),
                0,
            )
        }?;
        Ok(Self { at: at.cast(), len })
    }

    pub fn read(&self, at: usize, len: usize) -> Vec<u8> {
        assert!(at + len <= self.len);
        // SAFETY: inside the mapping, byte by byte and volatile: the kernel
        // may replace the page meanwhile.
        (at..at + len)
            .map(|i| unsafe { self.at.add(i).read_volatile() })
            .collect()
    }

    pub fn write(&self, at: usize, bytes: &[u8]) {
        assert!(at + bytes.len() <= self.len);
        for (i, byte) in bytes.iter().enumerate() {
            // SAFETY: inside the mapping, which is writable or this faults.
            unsafe { self.at.add(at + i).write_volatile(*byte) }
        }
    }

    pub fn sync(&self) -> io::Result<()> {
        // SAFETY: the whole of the mapping made in `new`.
        Ok(unsafe { rustix::mm::msync(self.at.cast(), self.len, MsyncFlags::SYNC) }?)
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `new`, used by nothing else.
        let _ = unsafe { rustix::mm::munmap(self.at.cast(), self.len) };
    }
}
