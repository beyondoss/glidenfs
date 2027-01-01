//! Linux reports writeback errors to file descriptions open at the time of
//! failure, once each. A flush through one that was open before the write is
//! the only way to hear of it; State keeps that witness and fences the export
//! when a flush fails.

use super::*;
use crate::account::Account;
use crate::pool::{Permit, Shape, Share};
use std::{sync::Arc, time::Instant};

/// Most writeback permits one export may hold.
pub(in crate::volume) const PER_EXPORT: usize = 128;
/// Writeback permits in the process: each holds a file descriptor.
const PROCESS: usize = 1024;
/// The pool all volumes draw on (`PER_EXPORT` each at most).
pub(crate) const SHAPE: Shape = Shape {
    name: "writeback_permits_refused",
    total: PROCESS,
    ceiling: PER_EXPORT,
    reserve: 64,
};

pub(crate) struct Writeback {
    /// The witnesses this export may hold, out of the process's.
    share: Share,
    failed: AtomicBool,
    /// Whose disk syncs are timed, for an operator.
    account: Option<Arc<Account>>,
    /// What a test counts and breaks at each barrier.
    seam: crate::seam::Barriers,
}

impl Writeback {
    pub(crate) fn new(share: Share) -> Self {
        Self {
            share,
            failed: AtomicBool::new(false),
            account: None,
            seam: Default::default(),
        }
    }

    /// Time this volume's syncs.
    pub(crate) fn timed(mut self, account: Arc<Account>) -> Self {
        self.account = Some(account);
        self
    }

    fn sync_timed(&self, sync: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let began = Instant::now();
        let result = sync();
        if let Some(account) = &self.account {
            account.stats.fsync.observe(began.elapsed());
        }
        result
    }

    /// A place for one more witness; none makes the write stable.
    pub(in crate::volume) fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// A flush failed before this process: nothing is committed after it.
    pub(in crate::volume) fn fail(&self) {
        self.failed.store(true, Ordering::Release);
    }

    pub(in crate::volume) fn permit(&self) -> Option<Permit> {
        self.share.acquire()
    }

    /// Whether no flush of this instance has failed.
    pub(in crate::volume) fn ready(&self) -> Result<()> {
        if self.failed.load(Ordering::Acquire) {
            Err(IO)
        } else {
            Ok(())
        }
    }

    /// The data and metadata barrier for whole-file and range requests
    /// (RFC 8881 §18.3.4; quoted at COMMIT).
    pub(super) fn sync(&self, file: &File) -> std::result::Result<(), Failure> {
        let other = self.seam.before_fsync(file);
        let file = other.as_ref().unwrap_or(file);
        self.finish(self.sync_timed(|| file.sync_all()))
    }

    pub(crate) fn sync_filesystem(&self, on: &File) -> std::result::Result<(), Failure> {
        self.seam.before_syncfs();
        self.finish(self.sync_timed(|| fs::syncfs(on).map_err(Into::into)))
    }

    // fsync can consume an error just once. No success follows a failed
    // durability barrier under this instance's write verifier.
    pub(in crate::volume) fn finish(
        &self,
        result: io::Result<()>,
    ) -> std::result::Result<(), Failure> {
        if let Err(err) = result {
            if !self.failed.swap(true, Ordering::AcqRel) {
                crate::report::report(format_args!(
                    "export writeback failed, recovery required: {err}"
                ));
            }
            return Err(Failure::flush());
        }
        // Another flush may have failed while this one ran.
        if self.failed.load(Ordering::Acquire) {
            return Err(Failure::flush());
        }
        Ok(())
    }
}

#[cfg(test)]
impl Writeback {
    /// Arm `hook` for the next fsync of one file.
    pub(in crate::volume) fn hook_next_sync(&self, hook: crate::seam::SyncHook) {
        self.seam.arm(hook);
    }

    /// Permits this export may still take, below its ceiling.
    pub(in crate::volume) fn available(&self) -> usize {
        PER_EXPORT - self.share.held()
    }
}

#[cfg(test)]
impl Volume {
    /// (fsyncs of one file, syncfs of the export) taken so far.
    pub(crate) fn barriers_for_test(&self) -> (usize, usize) {
        self.writeback.seam.taken()
    }

    /// Arm `hook` for the next fsync of one file.
    pub(crate) fn hook_next_sync_for_test(&self, hook: crate::seam::SyncHook) {
        self.writeback.hook_next_sync(hook);
    }
}

impl Volume {
    /// Write out the pages of the files `witnesses` speak for and wait for
    /// them. Metadata and the device's cache are left to their flush, which
    /// hears nothing of an error seen here: the export fails as a flush does.
    pub(crate) fn write_out(&self, witnesses: &[Arc<data::Descriptor>]) {
        let mut result = Ok(());
        for witness in witnesses {
            result = result.and(glidenfs_writeout::start(&***witness));
        }
        for witness in witnesses {
            result = result.and(glidenfs_writeout::wait(&***witness));
        }
        if result.is_err() {
            // What it answers is the COMPOUND's to say at its next operation.
            drop(self.writeback.finish(result));
        }
    }

    /// Flush what the witnesses still speak for, then the filesystem: what
    /// an earlier process of this export left in the page cache is on disk
    /// too. All workers have joined.
    pub(crate) fn drain(&self, witnesses: Vec<Arc<data::Descriptor>>) -> io::Result<()> {
        let mut failed = false;
        for witness in witnesses {
            failed |= self.writeback.sync(&witness).is_err();
        }
        failed |= self.writeback.sync_filesystem(&self.root.file).is_err();
        if failed || self.writeback.ready().is_err() {
            return Err(io::Error::other(
                "export writeback failed during service or shutdown",
            ));
        }
        Ok(())
    }
}
