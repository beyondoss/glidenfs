//! WRITE, COMMIT and SETATTR: what State is asked, and the reply. State keeps
//! what writes still owe a flush and answers a COMMIT that needs none.
use super::*;
use crate::budget::Budget;
use crate::status::{ACCESS, ISDIR, SERVERFAULT, WRONG_TYPE};
use crate::{core::Core, owner::Ownership};
use execute::{Args, Setting};
use glidenfs_state::Stable;

/// A storage failure as COMMIT answers it.
pub(super) fn commit_error(status: Status, fenced: bool) -> Status {
    Status(glidenfs_kernels::commit::storage_error(status.0, fenced))
}

impl Files<'_> {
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
    // One whole-file flush serves every offset and count, including to EOF.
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
    // The offset and count name where to begin; the flush is the whole file.
    //= rfc8881.txt#section-18.3.3
    //# The offset specifies the position within the file where the flush is
    //# to begin.  An offset value of zero means to flush data starting at
    //# the beginning of the file.  The count specifies the number of bytes
    //# of data to flush.  If the count is zero, a flush from the offset to
    //# the end of the file is done.
    // Pending writes belong to the file, across all clients: State holds
    // its one witness.
    //= rfc8881.txt#section-18.3.3
    //# The COMMIT operation forces or flushes uncommitted, modified data to
    //# stable storage for the file specified by the current filehandle.  The
    //# flushed data is that which was previously written with one or more
    //# WRITE operations that had the "committed" field of their results
    //# field set to UNSTABLE4.
    // With nothing pending the file is opened and flushed all the same.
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
    // A whole-file flush covers the requested range. Eviction is up to the
    // client.
    //= rfc8881.txt#section-18.3.4
    //# COMMIT differs from fsync() in that it is possible for the client to
    //# flush a range of the file (most likely triggered by a buffer-
    //# reclamation scheme on the client before the file has been completely
    //# written).
    // COMMIT leaves the current stateid as it was.
    //= rfc8881.txt#section-16.2.3.1.2
    //# The current stateid may only be changed by an
    //# operation that modifies the current filehandle or returns a stateid.
    pub(super) fn commit(&self, out: &mut Output, budget: Budget) -> Result<()> {
        let who = self.caller();
        budget.check(8)?;
        // The pseudo-root is a directory. COMMIT has no ROFS error arm.
        //= rfc8881.txt#section-18.3.3
        //# On success, the current filehandle retains its value.
        let Handle::Real(file) = *self.handle()? else {
            return Err(ISDIR);
        };
        let view = self.view(file)?;
        let storage_error = |status| commit_error(status, self.core.fenced());
        // What the flush will cover, of the volume's unwritten bytes.
        let unwritten = self.volume.account().unwritten();
        let seen = unwritten.seen(&file);
        // COMMIT has no open stateid: its access check comes before the flush
        // takes anything, so a refusal leaves the pending errors observable.
        if let Some(errno) = self.volume.commit_fault.take()? {
            return Err(storage_error(errno.into()));
        }
        match self.volume.permit_commit(&who, &view.pin) {
            Ok(()) => {}
            // A file made with a mode that admits no writer: the open that
            // made it may commit what it wrote through it.
            Err(ACCESS) if self.core.wrote_read_only(self.running, file) => {}
            Err(e) => return Err(storage_error(e)),
        }
        // Server side only: the flush finishes before the verifier is appended.
        let mut request = Args::Commit;
        self.run(Op::Commit { file }, |work| {
            self.volume.execute(&who, work, &mut request)
        })
        .map_err(storage_error)?;
        unwritten.flushed(&file, seen);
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
        let who = self.caller();
        let file = self.io_object()?;
        self.view(file)?;
        let op = Op::Write {
            file,
            stateid: self.stateid(args.stateid, false)?,
            stable: if args.stable == 0 {
                Stable::Unstable
            } else {
                Stable::FileSync
            },
        };
        budget.check(16)?;
        let mut request = Args::Write {
            bytes: args.data,
            at: args.at,
            count: 0,
        };
        let unwritten = self.volume.account().unwritten();
        let seen = unwritten.seen(&file);
        let Res::Written { committed } =
            self.run(op, |work| self.volume.execute(&who, work, &mut request))?
        else {
            return Err(SERVERFAULT);
        };
        let Args::Write { count, .. } = request else {
            return Err(SERVERFAULT);
        };
        let committed = match committed {
            Stable::Unstable => {
                unwritten.wrote(&file, count);
                hold_back(self.volume, self.core, self.owners);
                0
            }
            // The flush covered what was written before it.
            Stable::FileSync => {
                unwritten.flushed(&file, seen);
                2
            }
        };
        // discard: TryFromIntError carries no information; the size is the caller's
        let count = u32::try_from(count).map_err(|_| crate::xdr::BAD_XDR)?;
        out.words(&[count, committed]);
        glidenfs_kernels::commit::append_verifier(&mut out.0, &self.volume.verifier);
        Ok(())
    }

    pub(super) fn setattrs(
        &self,
        args: &args::SetattrArgs,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let who = self.caller();
        let object = self.object()?;
        let attrs = args.attrs.as_ref().map_err(|e| *e)?;
        budget.setattr(attrs.bits)?;
        // Validate before any mode change. SETATTR's error set includes
        // WRONG_TYPE, but neither ISDIR nor SYMLINK (RFC 8881 §15.2).
        if attrs.size.is_some() && self.view(object)?.kind != ObjectKind::File {
            return Err(WRONG_TYPE);
        }
        self.view(object)?;
        attrs.check_size(self.volume.max_file_size)?;
        let sets = attrs.sets();
        // Only a size change goes under a stateid (§18.30.3).
        let stateid = if sets != state::Sets::Attributes {
            self.stateid(args.stateid, false)?
        } else {
            state::StateId::ANONYMOUS
        };
        let op = Op::SetAttr {
            object,
            stateid,
            sets,
        };
        let mut request = Args::SetAttr(Setting {
            attrs,
            applied: 0,
            failed: None,
        });
        let mut ran = false;
        let result = self.run(op, |work| {
            ran = true;
            self.volume.execute(&who, work, &mut request)
        });
        let Args::SetAttr(Setting {
            applied, failed, ..
        }) = request
        else {
            return Err(SERVERFAULT);
        };
        // SETATTR4res names what was set whether or not the rest was.
        if ran {
            let all = result.is_ok() && failed.is_none();
            attrs::bitmap(out, if all { attrs.bits } else { applied })?;
        }
        result?;
        failed.map_or(Ok(()), Err)
    }
}

/// Before a write is answered: a volume past its share waits for its own
/// files, the ones plain writes and owners' changes left unwritten.
pub(crate) fn hold_back(volume: &Volume, core: &Core, owners: Option<&Ownership>) {
    volume.account().unwritten().hold_back(|| {
        volume.write_out(&core.unflushed());
        if let Some(owners) = owners {
            owners.write_out_pages();
        }
    });
}

#[cfg(test)]
mod tests;
