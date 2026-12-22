//! Linux reports writeback errors to file descriptions open at the time of
//! failure, once each. A flush through one that was open before the write is
//! the only way to hear of it; State keeps that witness and fences the export
//! when a flush fails.

use super::*;
use crate::pool::{Permit, Shape, Share};

/// Most writeback permits one export may hold.
pub(in crate::volume) const PER_EXPORT: usize = 128;
/// Writeback permits in the process: each holds a file descriptor.
const PROCESS: usize = 1024;
/// How the process pool is divided (floor per export, `PER_EXPORT` ceiling).
pub(crate) const SHAPE: Shape = Shape {
    name: "writeback_permits_refused",
    total: PROCESS,
    ceiling: PER_EXPORT,
    min_floor: 1,
};

pub(crate) struct Writeback {
    /// The witnesses this export may hold, out of the process's.
    share: Share,
    failed: AtomicBool,
    /// Barriers taken so far, per kind (a test reads how a change was made durable).
    #[cfg(test)]
    pub(super) barriers: Barriers,
    /// What a test does with the descriptor of the next fsync.
    #[cfg(test)]
    next_sync: Mutex<Option<SyncHook>>,
}

/// Runs before an fsync, which then flushes the file it returns, if any: a
/// test holds a flush here, or makes it fail on a descriptor of its own.
#[cfg(test)]
pub(super) type SyncHook = Box<dyn FnOnce(&File) -> Option<File> + Send>;

/// Durability barriers a test counts: `file` is an fsync of one descriptor,
/// `filesystem` a syncfs of the whole export.
#[cfg(test)]
#[derive(Default)]
pub(super) struct Barriers {
    file: std::sync::atomic::AtomicUsize,
    filesystem: std::sync::atomic::AtomicUsize,
}

impl Writeback {
    pub(crate) fn new(share: Share) -> Self {
        Self {
            share,
            failed: AtomicBool::new(false),
            #[cfg(test)]
            barriers: Barriers::default(),
            #[cfg(test)]
            next_sync: Mutex::default(),
        }
    }

    /// A place for one more witness; none makes the write stable.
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
        #[cfg(test)]
        self.barriers.file.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        let other = match crate::sync::lock(&self.next_sync) {
            Ok(mut armed) => armed.take(),
            Err(_) => None,
        }
        .and_then(|hook| hook(file));
        #[cfg(test)]
        let file = other.as_ref().unwrap_or(file);
        self.finish(file.sync_all())
    }

    pub(crate) fn sync_filesystem(&self, on: &File) -> std::result::Result<(), Failure> {
        #[cfg(test)]
        self.barriers.filesystem.fetch_add(1, Ordering::Relaxed);
        self.finish(fs::syncfs(on).map_err(Into::into))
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
    pub(in crate::volume) fn hook_next_sync(&self, hook: SyncHook) {
        let Ok(mut armed) = crate::sync::lock(&self.next_sync) else {
            return;
        };
        assert!(armed.replace(hook).is_none(), "a hook is already armed");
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
        let load = |n: &std::sync::atomic::AtomicUsize| n.load(Ordering::Relaxed);
        (
            load(&self.writeback.barriers.file),
            load(&self.writeback.barriers.filesystem),
        )
    }
}

impl Volume {
    /// Flush what the witnesses still speak for. All workers have joined.
    pub(crate) fn drain(&self, witnesses: Vec<Arc<data::Descriptor>>) -> io::Result<()> {
        let mut failed = false;
        for witness in witnesses {
            failed |= self.writeback.sync(&witness).is_err();
        }
        if failed || self.writeback.ready().is_err() {
            return Err(io::Error::other(
                "export writeback failed during service or shutdown",
            ));
        }
        Ok(())
    }
}
