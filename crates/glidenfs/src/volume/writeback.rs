//! Linux reports writeback errors to file descriptions open at the time
//! of failure. Keep an independent one from before the first UNSTABLE
//! write until a whole-file sync. A duplicate FD shares the error cursor.
use super::*;
use crate::pool::{self, Shape, Share};
use crate::status::{FBIG, IO, ISDIR};
use glidenfs_kernels::commit::{Batch, Target, observe, select};
use std::sync::MutexGuard;

const MAX_WRITE: usize = 65536;

/// Whether `offset + len` fits under the export's maximum file size.
fn extent_fits(offset: u64, len: usize, max: u64) -> bool {
    offset.checked_add(len as u64).is_some_and(|end| end <= max)
}
/// Most writeback permits one export may hold.
const PER_EXPORT: usize = 128;
/// Writeback permits in the process: each holds a file descriptor.
const PROCESS: usize = 1024;
/// How the process pool is divided (floor per export, `PER_EXPORT` ceiling).
pub(super) const SHAPE: Shape = Shape {
    name: "writeback_permits_refused",
    total: PROCESS,
    ceiling: PER_EXPORT,
    min_floor: 1,
};

pub(super) struct Writeback {
    share: Share,
    failed: AtomicBool,
    #[cfg(test)]
    reopen_error: Mutex<Option<rustix::io::Errno>>,
    /// Barriers taken so far, per kind (a test reads how a change was made durable).
    #[cfg(test)]
    barriers: Barriers,
}

/// Durability barriers a test counts: `file` is an fsync of one descriptor,
/// `filesystem` a syncfs of the whole export.
#[cfg(test)]
#[derive(Default)]
struct Barriers {
    file: std::sync::atomic::AtomicUsize,
    filesystem: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl Default for Writeback {
    fn default() -> Self {
        Self::new(Share::solo(SHAPE))
    }
}

impl Writeback {
    /// Permits this export may still take, below its ceiling.
    #[cfg(test)]
    fn available(&self) -> usize {
        PER_EXPORT - self.share.held()
    }

    pub(super) fn new(share: Share) -> Self {
        Self {
            share,
            failed: AtomicBool::new(false),
            #[cfg(test)]
            reopen_error: Mutex::new(None),
            #[cfg(test)]
            barriers: Barriers::default(),
        }
    }
}

impl Writeback {
    pub(super) fn ready(&self) -> Result<()> {
        if self.failed.load(Ordering::Acquire) {
            Err(IO)
        } else {
            Ok(())
        }
    }

    fn commit_error(&self, error: Status) -> Status {
        Status(glidenfs_kernels::commit::storage_error(
            error.0,
            self.failed.load(Ordering::Acquire),
        ))
    }

    // fsync can consume an error just once. Never return a new success
    // under this export's write verifier after a failed durability barrier.
    pub(super) fn sync(&self, file: &File) -> Result<()> {
        // Use the same data and metadata barrier for whole-file and range requests.
        //= rfc8881.txt#section-18.3.4
        //# The server implementation of COMMIT is reasonably simple.  If the
        //# server receives a full file COMMIT request, that is, starting at
        //# offset zero and count zero, it should do the equivalent of applying
        //# fsync() to the entire file.  Otherwise, it should arrange to have the
        //# modified data in the range specified by offset and count to be
        //# flushed to stable storage.  In both cases, any metadata associated
        //# with the file must be flushed to stable storage before returning.  It
        //# is not an error for there to be nothing to flush on the server.  This
        //# means that the data and metadata that needed to be flushed have
        //# already been flushed or lost during the last server failure.
        #[cfg(test)]
        self.barriers
            .file
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.finish_sync(file.sync_all())
    }

    pub(super) fn sync_filesystem(&self, parent: &File) -> Result<()> {
        #[cfg(test)]
        self.barriers
            .filesystem
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.finish_sync(fs::syncfs(parent).map_err(Into::into))
    }

    fn finish_sync(&self, result: io::Result<()>) -> Result<()> {
        if let Err(err) = result {
            if !self.failed.swap(true, Ordering::AcqRel) {
                crate::server::report(format_args!(
                    "export writeback failed, recovery required: {err}"
                ));
            }
            return Err(err.into());
        }
        self.ready()
    }
}

/// One writeback permit, one retained descriptor.
struct Permit {
    _held: pool::Permit,
}
impl Permit {
    fn acquire(export: &Writeback) -> Option<Self> {
        export.share.acquire().map(|_held| Self { _held })
    }
}

struct Witness {
    file: File,
    _permit: Permit,
}

impl Witness {
    fn open(node: &Node, export: &Writeback) -> Option<Self> {
        let permit = Permit::acquire(export)?;
        // The writer can already hold a valid OPEN despite a later chmod.
        // An unavailable extra descriptor forces a synchronous write.
        let file = reopen(node, 2).ok()?;
        Some(Self {
            file,
            _permit: permit,
        })
    }
}

#[derive(Default)]
pub(super) struct Pending {
    witness: Option<Witness>,
    taken: u64,
    flushing: Option<u64>,
}

enum Commit {
    Covered,
    Empty(File),
    Flush(Witness),
}

impl Pending {
    pub(super) fn is_empty(&self) -> bool {
        self.witness.is_none()
    }
    fn drain(&mut self, export: &Writeback) -> Result<()> {
        if let Some(witness) = self.witness.take() {
            export.sync(&witness.file)?;
        }
        Ok(())
    }
}

impl Node {
    // Never hold pending while waiting for sync. A new write always
    // wins over an active flush. LINK and RENAME can also advance the
    // inode generation while that flush is running.
    fn commit_target(&self) -> Result<Target> {
        let pending = lock(&self.pending)?;
        let dirty = !pending.is_empty();
        let generations = match (dirty, pending.flushing) {
            (false, Some(active)) => Some((active, self.change()?)),
            _ => None,
        };
        Ok(observe(dirty, pending.taken, generations))
    }

    // Lock order: the table on `Volume` (volume.rs).
    // Hold sync from detach until the flush succeeds or fences the export.
    // The next UNSTABLE write gets its own independent error cursor.
    fn begin_commit(
        &self,
        export: &Writeback,
        target: Target,
    ) -> Result<(MutexGuard<'_, ()>, Commit)> {
        let serial = lock(&self.sync)?;
        let mut pending = lock(&self.pending)?;
        export.ready()?;
        // COMMIT has no open stateid. A retained error cursor or a
        // completed flush cannot authorize a fresh request. Check before
        // detaching anything so a denial leaves pending errors observable.
        #[cfg(test)]
        if let Some(errno) = lock(&export.reopen_error)?.take() {
            return Err(io::Error::from(errno).into());
        }
        let access = reopen(self, 2)?;
        let batch = match select(target, pending.taken, !pending.is_empty()) {
            Batch::Covered => Commit::Covered,
            Batch::Detach(next) => {
                pending.flushing = Some(self.change()?);
                let witness = pending.witness.take().ok_or(IO)?;
                pending.taken = next;
                Commit::Flush(witness)
            }
            Batch::Sync => Commit::Empty(access),
        };
        Ok((serial, batch))
    }

    fn sync_batch(&self, export: &Writeback, witness: Witness) -> Result<()> {
        export.sync(&witness.file)?;
        lock(&self.pending)?.flushing = None;
        Ok(())
    }

    // Every offset and count takes the same whole-inode path, including to EOF.
    //= rfc8881.txt#section-18.3.3
    //# The offset specifies the position within the file where the flush is
    //# to begin.  An offset value of zero means to flush data starting at
    //# the beginning of the file.  The count specifies the number of bytes
    //# of data to flush.  If the count is zero, a flush from the offset to
    //# the end of the file is done.
    fn flush_commit(&self, export: &Writeback, target: Target) -> Result<()> {
        // Pending writes belong to the selected inode across all clients.
        //= rfc8881.txt#section-18.3.3
        //# The COMMIT operation forces or flushes uncommitted, modified data to
        //# stable storage for the file specified by the current filehandle.  The
        //# flushed data is that which was previously written with one or more
        //# WRITE operations that had the "committed" field of their results
        //# field set to UNSTABLE4.
        self.finish_commit(export, self.begin_commit(export, target)?)
    }

    fn finish_commit(
        &self,
        export: &Writeback,
        (_serial, batch): (MutexGuard<'_, ()>, Commit),
    ) -> Result<()> {
        match batch {
            Commit::Covered => export.ready(),
            //= rfc8881.txt#section-18.3.4
            //# The COMMIT operation is similar in operation and semantics to the
            //# POSIX fsync() [22] system interface that synchronizes a file's state
            //# with the disk (file data and metadata is flushed to disk or stable
            //# storage).  COMMIT performs the same operation for a client, flushing
            //# any unsynchronized data and metadata on the server to the server's
            //# disk or stable storage for the specified file.  Like fsync(), it may
            //# be that there is some modified data or no modified data to
            //# synchronize.  The data may have been synchronized by the server's
            //# normal periodic buffer synchronization activity.  COMMIT should
            //# return NFS4_OK, unless there has been an unexpected error.
            Commit::Empty(file) => export.sync(&file),
            // A whole-file flush covers the requested range. Eviction is up to the client.
            //= rfc8881.txt#section-18.3.4
            //# COMMIT differs from fsync() in that it is possible for the client to
            //# flush a range of the file (most likely triggered by a buffer-
            //# reclamation scheme on the client before the file has been completely
            //# written).
            Commit::Flush(witness) => self.sync_batch(export, witness),
        }
    }

    // Once pending is held, no new commit can take a batch. Release
    // this barrier before retire() takes the open table again.
    pub(super) fn barrier(&self, export: &Writeback) -> Result<MutexGuard<'_, Pending>> {
        let _serial = lock(&self.sync)?;
        let mut pending = lock(&self.pending)?;
        export.ready()?;
        pending.drain(export)?;
        Ok(pending)
    }
}

impl Volume {
    // All connection workers have joined. No mutex is held over storage I/O.
    pub(crate) fn drain(&self) -> io::Result<()> {
        let handles = crate::session::lock_io(&self.handles)?;
        let nodes: Vec<_> = handles.objects.values().cloned().collect();
        drop(handles);
        let mut failed = false;
        for node in nodes {
            let pending = lock(&node.pending).map(|mut p| p.witness.take());
            match pending {
                Ok(Some(w)) => failed |= self.writeback.sync(&w.file).is_err(),
                Ok(None) => {}
                Err(_) => failed = true,
            }
        }
        if failed || self.writeback.ready().is_err() {
            return Err(io::Error::other(
                "export writeback failed during service or shutdown",
            ));
        }
        Ok(())
    }
}

impl Files<'_> {
    //= rfc8881.txt#section-16.2.3.1.2
    //# The current stateid may only be changed by an
    //# operation that modifies the current filehandle or returns a stateid.
    pub(super) fn commit(&self, out: &mut Output, budget: Budget) -> Result<()> {
        budget.check(8)?;
        // The pseudo-root is a directory. COMMIT has no ROFS error arm.
        //= rfc8881.txt#section-18.3.3
        //# On success, the current filehandle retains its value.
        let Handle::Real(node) = self.handle()? else {
            return Err(ISDIR);
        };
        let export = &self.volume.writeback;
        // Server side only. Finish the flush before appending the verifier.
        //= rfc8881.txt#section-18.3.4
        //# The client implementation of COMMIT is a little more complex.  There
        //# are two reasons for wanting to commit a client buffer to stable
        //# storage.  The first is that the client wants to reuse a buffer.  In
        //# this case, the offset and count of the buffer are sent to the server
        //# in the COMMIT request.  The server then flushes any modified data
        //# based on the offset and count, and flushes any modified metadata
        //# associated with the file.  It then returns the status of the flush
        //# and the write verifier.  The second reason for the client to generate
        //# a COMMIT is for a full file flush, such as may be done at close.  In
        //# this case, the client would gather all of the buffers for this file
        //# that contain uncommitted data, do the COMMIT operation with an offset
        //# of zero and count of zero, and then free all of those buffers.  Any
        //# other dirty buffers would be sent to the server in the normal
        //# fashion.
        node.commit_target()
            .and_then(|target| node.flush_commit(export, target))
            .map_err(|error| export.commit_error(error))?;
        //= rfc8881.txt#section-18.3.2
        //# struct COMMIT4resok {
        //#     verifier4 writeverf;
        //# };
        glidenfs_kernels::commit::append_verifier(&mut out.0, &self.volume.verifier);
        Ok(())
    }

    pub(super) fn write(
        &self,
        args: &args::WriteArgs<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let fd = self.fd(args.stateid, 2)?;
        let (offset, requested) = (args.offset, args.stable);
        // The session already bounds the request. Writing fewer bytes than
        // sent is allowed (§18.32.3), so an oversize payload is cut to the
        // advertised maxwrite instead of failing as BADXDR.
        let bytes = args.data.get(..MAX_WRITE).unwrap_or(args.data);
        budget.check(16)?;
        // FBIG is decided here, not by pwrite: an offset above i64::MAX would
        // reach the kernel as a negative offset and come back as EINVAL.
        if !extent_fits(offset, bytes.len(), self.volume.max_file_size) {
            return Err(FBIG);
        }
        let node = self.node()?;
        let export = &self.volume.writeback;
        export.ready()?;
        let store = || -> Result<u32> {
            if bytes.is_empty() {
                return Ok(0);
            }
            let mut generation = lock(&node.generation)?;
            let next = next_change(*generation)?;
            let n = fd.write_at(bytes, offset)?;
            if n == 0 {
                return Err(IO);
            }
            *generation = next;
            // discard: TryFromIntError carries no information; the size is the caller's
            u32::try_from(n).map_err(|_| BAD_XDR)
        };
        let unstable = if requested == 0 {
            let mut pending = lock(&node.pending)?;
            export.ready()?;
            if bytes.is_empty() || !pending.is_empty() {
                Some(store()?)
            } else if !node.detached()
                && let Some(witness) = Witness::open(&node, export)
            {
                let n = store()?;
                pending.witness = Some(witness);
                Some(n)
            } else {
                None
            }
        } else {
            None
        };
        let (count, committed) = if let Some(n) = unstable {
            (n, 0)
        } else {
            // A failed reservation falls back before any write. Recheck
            // the export after waiting for earlier batches to complete.
            let _serial = lock(&node.sync)?;
            let mut pending = lock(&node.pending)?;
            export.ready()?;
            let n = store()?;
            export.sync(&fd)?;
            pending.drain(export)?;
            (n, 2)
        };
        export.ready()?;
        out.words(&[count, committed]);
        glidenfs_kernels::commit::append_verifier(&mut out.0, &self.volume.verifier);
        Ok(())
    }
}

#[cfg(test)]
impl Volume {
    /// (fsyncs of one file, syncfs of the export) taken so far.
    pub(crate) fn barriers_for_test(&self) -> (usize, usize) {
        let load =
            |n: &std::sync::atomic::AtomicUsize| n.load(std::sync::atomic::Ordering::Relaxed);
        (
            load(&self.writeback.barriers.file),
            load(&self.writeback.barriers.filesystem),
        )
    }
}

#[cfg(test)]
mod tests;
