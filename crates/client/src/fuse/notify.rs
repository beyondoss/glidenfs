//! What the server tells the kernel to forget.
//!
//! Each call returns when the kernel has done it, and doing it can need this
//! server: dirty pages are written back first, and pages a program is reading
//! are waited for. So call these only while other threads are free to answer,
//! and hold no lock of your own.
//!
//! [`Notifier::entry`] also waits for every request on the same folder, so
//! never call it on the way to answering one. And an [`Notifier::inode`] that
//! runs while a GETATTR or LOOKUP of that file is unanswered makes the kernel
//! drop the attributes in that answer (6.1 `attr_version`): it cannot be used
//! to make such an answer take effect.
use super::{Device, abi};
use rustix::io::Errno;
use std::{io, os::fd::AsFd, os::fd::OwnedFd};

/// The sending end.
pub struct Notifier(OwnedFd);

/// ENOENT: the kernel does not know the node, so there is nothing to forget.
fn told(result: rustix::io::Result<()>) -> io::Result<()> {
    match result {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

impl Notifier {
    /// For the mount behind `device`.
    pub fn new(device: &Device) -> io::Result<Self> {
        Ok(Self(device.fuse.try_clone()?))
    }

    /// Forget `node`'s attributes and every page of it, writing dirty ones
    /// back first.
    pub fn inode(&self, node: u64) -> io::Result<()> {
        // ino, off and len: 0 and 0 mean every page.
        let body: [u8; 24] = abi::packed(&[&node.to_ne_bytes(), &[0; 16]]);
        self.send(abi::NOTIFY_INVAL_INODE, &body)
    }

    /// Forget `node`'s attributes, and its pages over the `len` bytes from
    /// `from`: every one from there with a `len` of 0.
    pub fn range(&self, node: u64, from: u64, len: u64) -> io::Result<()> {
        let body: [u8; 24] =
            abi::packed(&[&node.to_ne_bytes(), &from.to_ne_bytes(), &len.to_ne_bytes()]);
        self.send(abi::NOTIFY_INVAL_INODE, &body)
    }

    /// Forget what `name` in the folder `parent` names.
    pub fn entry(&self, parent: u64, name: &[u8]) -> io::Result<()> {
        let len = u32::try_from(name.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let head: [u8; 16] = abi::packed(&[&parent.to_ne_bytes(), &len.to_ne_bytes(), &[0; 4]]);
        let mut body = head.to_vec();
        body.extend_from_slice(name);
        body.push(0);
        self.send(abi::NOTIFY_INVAL_ENTRY, &body)
    }

    /// Put `data` into the kernel's pages of `node` at `offset`. If that ends
    /// past the length the kernel holds, the length moves there: the one
    /// message that moves it, and only up (6.1 `dev.c:1600`). Like
    /// [`Notifier::inode`] it waits for pages a program is reading.
    pub fn store(&self, node: u64, offset: u64, data: &[u8]) -> io::Result<()> {
        let len = u32::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let head: [u8; 24] = abi::packed(&[
            &node.to_ne_bytes(),
            &offset.to_ne_bytes(),
            &len.to_ne_bytes(),
            &[0; 4],
        ]);
        let mut body = head.to_vec();
        body.extend_from_slice(data);
        self.send(abi::NOTIFY_STORE, &body)
    }

    fn send(&self, code: i32, body: &[u8]) -> io::Result<()> {
        let mut out = vec![0; abi::OUT_HEADER + body.len()];
        told(abi::notify(self.0.as_fd(), &mut out, code, body))
    }
}
