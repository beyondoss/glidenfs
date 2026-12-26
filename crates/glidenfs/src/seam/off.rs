//! `seam.rs` as production builds it: no state, and every call empty.
use std::fs::File;

#[derive(Default)]
pub(crate) struct Clock;

impl Clock {
    #[inline]
    pub(crate) fn read(&self, now: u64) -> u64 {
        now
    }
}

#[derive(Default)]
pub(crate) struct Barriers;

impl Barriers {
    #[inline]
    pub(crate) fn before_fsync(&self, _: &File) -> Option<File> {
        None
    }

    #[inline]
    pub(crate) fn before_syncfs(&self) {}
}

#[derive(Default)]
pub(crate) struct CommitFault;

impl CommitFault {
    #[inline]
    pub(crate) fn take(&self) -> crate::xdr::Result<Option<rustix::io::Errno>> {
        Ok(None)
    }
}

pub(crate) struct Reader;

impl Reader {
    #[inline]
    pub(crate) fn new(_: Option<crate::ids::ClientId>) -> Self {
        Self
    }

    #[inline]
    pub(crate) fn uncached(&self) -> bool {
        false
    }
}

#[inline]
pub(crate) fn before(_: u32) {}

#[inline]
pub(crate) fn before_operations(_: &glidenfs_state::SessionId, _: u32, _: u32) -> Option<()> {
    None
}

#[inline]
pub(crate) fn before_record() {}

#[inline]
pub(crate) fn before_settle() {}

#[inline]
pub(crate) fn during_rename() {}

#[inline]
pub(crate) fn during_recovery() {}

#[inline]
pub(crate) fn before_log() {}

#[inline]
pub(crate) fn mid_anonymous_io() {}

#[inline]
pub(crate) fn under_setattr_lock() {}
